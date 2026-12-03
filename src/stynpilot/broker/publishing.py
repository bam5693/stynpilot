"""Dev62: publish reviewed work from any authorized project to GitHub, GitLab or Forgejo.

Two owner decisions, both on the phone:

* ``publish_destination`` (YELLOW, fingerprint + the token typed on the approval page): registers ONE remote
  repository for ONE project: provider, exact https URL, and whether routine publishing is allowed. The token is
  stored root-private by the installer, never shown to an assistant, and only ever loaded into the one-push sandbox.
* ``project_publish`` (YELLOW, fingerprint; batchable): one exact commit from an authorized workspace of that project
  to one branch, non-force, with the remote's old value pinned (compare-and-swap).

Routine publishing (GREEN): when the owner registered the destination with ``routine=true``, an authorized assistant
may push to its own ``work/...`` or ``test/...`` branches without a fingerprint. "Its own" (Dev62 review): a branch it
creates through StyNpilot is recorded as its branch; it may then keep pushing it. A branch another assistant created,
or any branch that already existed on the remote without being created here (a default or protected branch included,
whatever its name), needs the fingerprint. Never force, never delete, never tags.

Registrations expire (``days``, 1-365, chosen at registration and shown to the owner); an expired destination is
refused for publishing and importing until it is registered again. That is StyNpilot's own authorization; the
provider's token may expire earlier, which shows up as a failed push.

StyNpilot and DeckPlay HQ keep their own stricter release / publication flows for GitHub. Dev64: they may also be
registered here, but ONLY to this computer's own Forgejo (``forgejo-local``), from their shared checkout or an
assistant's private copy; the same routine/fingerprint rules apply.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from pathlib import Path

from .. import project_workspaces, vault

DESTINATION = "publish_destination"
REMOVE = "publish_destination_remove"
PUBLISH = "project_publish"
FOLDER = "publish-destinations"
PROVIDERS = {
    # provider: (fixed host or None for any https host, token pattern, basic-auth user name)
    "github": ("github.com", r"^github_pat_[A-Za-z0-9_]{20,244}$", "x-access-token"),
    "gitlab": ("gitlab.com", r"^glpat-[A-Za-z0-9_-]{16,244}(?:\.[A-Za-z0-9_-]{1,32}){0,2}$", "oauth2"),
    "forgejo": (None, r"^[0-9a-f]{40}$", "x-access-token"),
    # Dev64: this computer's own Forgejo (the primary local repository server). Plain http, but ONLY to this exact
    # loopback address; the push/fetch sandbox for it can reach nothing but loopback (repo_push.Transport).
    "forgejo-local": ("127.0.0.1:3000", r"^[0-9a-f]{40}$", "x-access-token"),
}
LOCAL = "forgejo-local"
LOCAL_ORIGIN = "http://127.0.0.1:3000/"
# One pattern the approval page can check before sending (any of the three shapes); the installer re-checks the exact
# provider pattern when it stores the token.
TOKEN_PATTERN = ("^(?:github_pat_[A-Za-z0-9_]{20,244}|glpat-[A-Za-z0-9_-]{16,244}(?:\\.[A-Za-z0-9_-]{1,32}){0,2}"
                 "|[0-9a-f]{40})$")
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,23}\Z")
_HOST = re.compile(r"(?=.{1,253}(?::|\Z))[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
                   r"(?::[0-9]{2,5})?\Z")
_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
ROUTINE_BRANCH = re.compile(r"(?:work|test)/[a-z0-9][a-z0-9._-]{0,47}(?:/[a-z0-9][a-z0-9._-]{0,47}){0,2}\Z")
BUILT_IN = project_workspaces.PROJECTS            # stynpilot, deckplay-hq: their own flows, plus the local Forgejo
DEST_KEYS = frozenset({"client", "project", "destination", "provider", "url", "routine", "days"})
BRANCHES = "publish-branches"
MAX_DAYS = 365
REMOVE_KEYS = frozenset({"client", "project", "destination"})
PUBLISH_KEYS = frozenset({"client", "project", "workspace", "destination", "url", "branch", "commit", "expected",
                          "generation"})
ZERO = "0" * 40


class PublishRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def token_digest(token):
    """Approval-page check (any provider shape) + binding digest."""
    from ..repo_git import WorkspaceError
    if type(token) is not str or not re.fullmatch(TOKEN_PATTERN, token):
        raise WorkspaceError("repository_credential_invalid")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def check_url(provider, url):
    if provider not in PROVIDERS or type(url) is not str or len(url) > 300:
        raise PublishRefused("publish_destination_invalid")
    scheme = "http" if provider == LOCAL else "https"           # the scheme is bound to the provider, never chosen
    match = re.fullmatch(scheme + r"://([^/@?#\s]+)/([^?#\s@]+?)(?:\.git)?", url)
    if not match:
        raise PublishRefused("publish_destination_url_invalid")
    host, path = match.group(1), match.group(2)
    fixed = PROVIDERS[provider][0]
    if (fixed is not None and host != fixed) or not _HOST.fullmatch(host):
        raise PublishRefused("publish_destination_url_invalid")
    parts = path.split("/")
    if not 2 <= len(parts) <= (5 if provider == "gitlab" else 2) or not all(_SEGMENT.fullmatch(p) for p in parts) \
            or any(p in (".", "..") or p.endswith(".") for p in parts):
        raise PublishRefused("publish_destination_url_invalid")
    return "%s://%s/%s.git" % (scheme, host, path)


def valid_project(project):
    return project_workspaces.valid_project(project)


def provider_allowed(project, provider):
    """Dev64: StyNpilot and DeckPlay HQ only ever publish here to this computer's own Forgejo."""
    return valid_project(project) and provider in PROVIDERS and (project not in BUILT_IN or provider == LOCAL)


def workspace_in_project(workspace, project):
    """An assistant's private copy of the project, or (built-in projects) their shared checkout of the same name."""
    return type(workspace) is str and (project_workspaces.project_for(workspace) == project
                                       or (project in BUILT_IN and workspace == project))


def _body(payload):
    return {k: v for k, v in payload.items() if k not in ("kind", "action", "name", "owner", "device", "expires_at")}


def check_destination(payload):
    """``publish_destination`` (token typed on the phone) or ``publish_destination_remove`` (no token)."""
    body = _body(payload)
    keys = REMOVE_KEYS if payload.get("action") == REMOVE else DEST_KEYS
    if set(body) != keys or payload.get("name") != "%s.%s" % (body.get("project"), body.get("destination")):
        raise PublishRefused("publish_destination_invalid")
    if (not valid_project(body["project"]) or type(body["destination"]) is not str
            or not NAME.fullmatch(body["destination"]) or type(body["client"]) is not str):
        raise PublishRefused("publish_destination_invalid")
    if keys is DEST_KEYS and (type(body["routine"]) is not bool
                              or check_url(body["provider"], body["url"]) != body["url"]):
        raise PublishRefused("publish_destination_url_invalid")
    if keys is DEST_KEYS and not provider_allowed(body["project"], body["provider"]):
        raise PublishRefused("publish_project_local_forgejo_only")
    if keys is DEST_KEYS and (type(body["days"]) is not int or not 1 <= body["days"] <= MAX_DAYS):
        raise PublishRefused("publish_destination_days_invalid")
    return body


def _folder(state):
    return Path(state) / FOLDER


def _file(project, destination):
    return "%s--%s.json" % (project, destination)


def record(state, project, destination):
    """The registered destination (token included: installer side only) or None."""
    if not valid_project(project) or type(destination) is not str or not NAME.fullmatch(destination):
        return None
    try:
        data = json.loads(vault._read_private(_folder(state) / _file(project, destination), 8192))
    except (OSError, vault.VaultError, ValueError):
        return None
    if (type(data) is not dict or set(data) != {"project", "destination", "provider", "url", "token", "generation",
                                                "routine", "registered_by", "expires_at"}
            or type(data["expires_at"]) is not int
            or data["project"] != project or data["destination"] != destination
            or not provider_allowed(project, data["provider"]) or type(data["token"]) is not str
            or not re.fullmatch(PROVIDERS[data["provider"]][1], data["token"])):
        return None
    try:
        if check_url(data["provider"], data["url"]) != data["url"]:
            return None
    except PublishRefused:
        return None
    return data


def expired(data, now=None):
    import time
    return (time.time() if now is None else now) >= data["expires_at"]


def require_current(data):
    """A registered, unexpired destination, or the reason it cannot be used."""
    if data is None:
        raise PublishRefused("publish_destination_not_registered")
    if expired(data):
        raise PublishRefused("publish_destination_expired_register_again")
    return data


def public(data):
    """What an assistant may see: never the token."""
    return dict({k: data[k] for k in ("project", "destination", "provider", "url", "generation", "routine",
                                      "expires_at")}, expired=expired(data))


def listing(state, project=None):
    folder = _folder(state)
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return []
    out = []
    for name in names:
        match = re.fullmatch(r"([a-z0-9][a-z0-9_-]{0,10})--([a-z0-9][a-z0-9_-]{0,23})\.json", name)
        if match and (project is None or match.group(1) == project):
            data = record(state, match.group(1), match.group(2))
            if data:
                out.append(public(data))
    return out


def remove(state, body):
    _forget_branches(state, body["project"], body["destination"])
    try:
        (_folder(state) / _file(body["project"], body["destination"])).unlink()
        return True
    except FileNotFoundError:
        return False


# -- which assistant created which routine branch (per destination) ---------------------------------------------------
def _branches_path(state, project, destination):
    return Path(state) / BRANCHES / _file(project, destination)


def branch_owners(state, project, destination):
    try:
        data = json.loads(vault._read_private(_branches_path(state, project, destination), 262144))
    except (OSError, vault.VaultError, ValueError):
        return {}
    return data if type(data) is dict and all(type(k) is str and type(v) is str for k, v in data.items()) else {}


def claim_branch(state, project, destination, branch, client):
    """Record ``client`` as the creator of ``branch`` (first push through StyNpilot). Never changes an existing owner."""
    owners = branch_owners(state, project, destination)
    if branch in owners or not ROUTINE_BRANCH.fullmatch(branch) or len(owners) >= 2000:
        return
    owners[branch] = client
    folder = Path(state) / BRANCHES
    folder.mkdir(mode=0o700, exist_ok=True)
    vault._write_atomic(folder, _file(project, destination), json.dumps(owners, sort_keys=True).encode(), mode=0o600)


def _forget_branches(state, project, destination):
    try:
        _branches_path(state, project, destination).unlink()
    except FileNotFoundError:
        pass


def save(state, body, token):
    """Owner-approved registration (installer, after the fingerprint). Returns the new generation."""
    if type(token) is not str or not re.fullmatch(PROVIDERS[body["provider"]][1], token):
        raise PublishRefused("publish_token_does_not_match_provider")
    import time
    folder = _folder(state)
    folder.mkdir(mode=0o700, exist_ok=True)
    previous = record(state, body["project"], body["destination"])
    if previous is None or previous["url"] != body["url"]:
        _forget_branches(state, body["project"], body["destination"])   # another repository: no inherited owners
    data = {"project": body["project"], "destination": body["destination"], "provider": body["provider"],
            "url": body["url"], "token": token, "generation": secrets.token_hex(32), "routine": body["routine"],
            "registered_by": body["client"], "expires_at": int(time.time()) + body["days"] * 86400}
    vault._write_atomic(folder, _file(body["project"], body["destination"]),
                        json.dumps(data, sort_keys=True).encode(), mode=0o600)
    return data["generation"]


def check_publish(payload, state):
    """Shape and binding of one publication. Returns the destination record."""
    from .. import repo_git
    body = _body(payload)
    if set(body) != PUBLISH_KEYS or not valid_project(body["project"]):
        raise PublishRefused("project_publish_invalid")
    if not workspace_in_project(body["workspace"], body["project"]):
        raise PublishRefused("project_publish_workspace_not_in_project")
    try:
        repo_git.validate_publish(body["branch"], body["commit"], body["expected"])
    except repo_git.WorkspaceError as error:
        raise PublishRefused(error.code) from None
    data = require_current(record(state, body["project"], body["destination"]))
    if data["generation"] != body["generation"] or data["url"] != body["url"]:
        raise PublishRefused("publish_destination_changed")
    return data


def import_branch(destination, branch):
    """The local work/ branch a fetched remote branch lands on: a readable part plus a short hash of the EXACT
    destination and branch, so different remote branches never share one local branch (review: work/foo-bar and
    work/foo/bar, case, truncation). github + main -> work/import-github-main-<8 hex>."""
    digest = hashlib.sha256(("%s\0%s" % (destination, branch)).encode("utf-8")).hexdigest()[:8]
    readable = re.sub(r"[^a-z0-9_-]+", "-", ("import-%s-%s" % (destination, branch)).lower()).strip("-")[:55]
    return "work/%s-%s" % (readable.rstrip("-_"), digest)


def routine_allowed(data, branch, client=None, expected=None, state=None):
    """GREEN only for: routine ON, a work/ or test/ branch, and either the caller's own branch (it created it through
    StyNpilot) or a NEW branch (expected 40 zeros) nobody created yet. An existing remote branch StyNpilot did not create
    (default or protected branches included, whatever their name) always needs the owner."""
    if not (bool(data.get("routine")) and type(branch) is str and ROUTINE_BRANCH.fullmatch(branch)):
        return False
    if state is None:
        return False
    owner = branch_owners(state, data["project"], data["destination"]).get(branch)
    if owner is not None:
        return owner == client
    return expected == ZERO


def destination_summary(payload):
    if payload.get("action") == REMOVE:
        return ["Remove the publishing destination '%s' of project %s (asked by %s). Its stored token is deleted."
                % (payload["destination"], payload["project"], payload["client"])]
    where = "this computer's own Forgejo" if payload["provider"] == LOCAL else payload["provider"]
    lines = ["Let project %s publish to %s: %s (asked by %s)." % (payload["project"], where,
                                                                  payload["url"], payload["client"]),
             "Paste a token below that can push to THIS repository only. It is stored on this computer, readable "
             "only by StyNpilot's installer; no assistant ever sees it."]
    if payload["routine"]:
        lines.append("Routine publishing ON: authorized assistants may create their own NEW work/... and test/... "
                     "branches and keep pushing them without asking you. Every other branch (main, releases, anything "
                     "already on the repository or created by the other assistant) still needs your fingerprint.")
    else:
        lines.append("Every push to this repository will need your fingerprint.")
    lines.append("This permission lasts %d days; after that it must be registered again." % payload["days"])
    lines.append("Pushes are never forced: no history is ever overwritten or deleted.")
    return lines


def publish_summary(payload):
    where = payload["url"]
    old = "a new branch" if payload["expected"] == ZERO else "currently " + payload["expected"][:12]
    return ["Publish project %s to %s (asked by %s)." % (payload["project"], where, payload["client"]),
            "Branch %s (%s) becomes commit %s from workspace %s." % (payload["branch"], old, payload["commit"][:12],
                                                                    payload["workspace"]),
            "Fast-forward only: if the branch moved in the meantime, nothing is pushed."]
