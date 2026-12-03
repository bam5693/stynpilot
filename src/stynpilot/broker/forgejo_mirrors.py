"""Dev64-D: private GitHub / GitLab copies of a project, made by this computer's Forgejo itself.

Forgejo already has "push mirrors" (it pushes every branch and tag to another repository on each commit and on a
timer); StyNpilot only sets them up safely and watches them:

* ``forgejo_mirror_add`` (YELLOW, passkey; the target's token is typed on the approval page): the project's
  owner-registered local Forgejo repository (Dev64-A2 destination ``local``) gets a push mirror to ONE exact
  https://github.com/<owner>/<repo>.git or https://gitlab.com/<group...>/<repo>.git. Before Forgejo is told anything,
  the target is checked with that token: it must exist, be PRIVATE, and the token must be able to push to it.
* ``forgejo_mirror_remove`` (YELLOW, passkey): delete that push mirror (Forgejo's copy of the token goes with it).
* ``mirrors`` (GREEN read): each mirror's last sync and error as Forgejo reports them, and the target's privacy,
  checked again with the stored token. If a target has become PUBLIC, its push mirror is removed at once (a
  protective step, no approval needed) and reported: private source never keeps flowing to a public repository.
* ``mirror_sync`` (GREEN): ask Forgejo to push now, only after the same privacy check.

Tokens: the target token is given to Forgejo (which needs it to push) and kept root-private here for the privacy
re-checks; never shown to an assistant. Forgejo API calls use release_local.loopback_http (fixed 127.0.0.1:3000,
no proxy, no redirect); GitHub/GitLab checks go only to their fixed API hosts over HTTPS, no redirects.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .. import vault
from . import publishing

ADD, REMOVE = "forgejo_mirror_add", "forgejo_mirror_remove"
TARGETS = ("github", "gitlab")
ADD_KEYS = frozenset({"client", "project", "target", "url", "interval_hours"})
REMOVE_KEYS = frozenset({"client", "project", "target"})
FOLDER = "forgejo-mirrors"
MIN_HOURS, MAX_HOURS = 1, 168
USERNAMES = {"github": "x-access-token", "gitlab": "oauth2"}
_API = {"github": "api.github.com", "gitlab": "gitlab.com"}
_REMOTE_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")


class MirrorError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _body(payload):
    return {k: v for k, v in payload.items() if k not in ("kind", "action", "name", "owner", "device", "expires_at")}


def check(payload):
    """Shape of an add or remove request. Returns the body."""
    body = _body(payload)
    keys = ADD_KEYS if payload.get("action") == ADD else REMOVE_KEYS
    if (set(body) != keys or payload.get("name") != "%s.%s" % (body.get("project"), body.get("target"))
            or not publishing.valid_project(body.get("project")) or body.get("target") not in TARGETS
            or type(body.get("client")) is not str):
        raise MirrorError("forgejo_mirror_request_invalid")
    if keys is ADD_KEYS:
        try:
            exact = publishing.check_url(body["target"], body["url"])
        except publishing.PublishRefused:
            exact = None
        if exact != body["url"]:
            raise MirrorError("forgejo_mirror_url_invalid")
        if type(body["interval_hours"]) is not int or not MIN_HOURS <= body["interval_hours"] <= MAX_HOURS:
            raise MirrorError("forgejo_mirror_interval_invalid")
    return body


def token_shape(target, token):
    if type(token) is not str or not re.fullmatch(publishing.PROVIDERS[target][1], token):
        raise MirrorError("forgejo_mirror_token_does_not_match_target")


# -- the target (GitHub / GitLab) ---------------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def https_api(target, path, token, timeout=30):
    """(status, json or None) from the target's fixed API host over HTTPS. Redirects are never followed, so the token
    goes nowhere else."""
    headers = {"Accept": "application/json", "User-Agent": "stynpilot-mirror-check", "Authorization": "Bearer " + token}
    request = urllib.request.Request("https://%s%s" % (_API[target], path), headers=headers)
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as reply:
            return reply.status, json.loads(reply.read(1_000_000).decode())
    except urllib.error.HTTPError as err:
        return err.code, None
    except (urllib.error.URLError, OSError, ValueError):
        raise MirrorError("mirror_target_unreachable") from None


def _path(url):
    return re.fullmatch(r"https://[^/]+/(.+)\.git", url).group(1)


def target_private(target, url, token, *, api=None):
    """True if the target exists, is PRIVATE and the token can push; False if it is reachable but public. Raises on
    anything that cannot be decided (unknown is never treated as private)."""
    api = api or https_api
    path = _path(url)
    if target == "github":
        status, info = api(target, "/repos/%s" % path, token)
        if status != 200 or type(info) is not dict:
            raise MirrorError("mirror_target_not_found_or_no_access")
        if str(info.get("full_name", "")).lower() != path.lower():
            raise MirrorError("mirror_target_identity_differs")
        if not (info.get("permissions") or {}).get("push"):
            raise MirrorError("mirror_target_token_cannot_push")
        return info.get("private") is True and info.get("visibility", "private") == "private"
    status, info = api(target, "/api/v4/projects/%s" % urllib.parse.quote(path, safe=""), token)
    if status != 200 or type(info) is not dict:
        raise MirrorError("mirror_target_not_found_or_no_access")
    if str(info.get("path_with_namespace", "")).lower() != path.lower():
        raise MirrorError("mirror_target_identity_differs")
    perms = info.get("permissions") or {}
    level = max(((perms.get("project_access") or {}).get("access_level") or 0),
                ((perms.get("group_access") or {}).get("access_level") or 0))
    if level < 30:                                                 # developer or above can push
        raise MirrorError("mirror_target_token_cannot_push")
    return info.get("visibility") == "private"


# -- the local side -------------------------------------------------------------------------------------------------
def _local(state, project):
    """(owner, repo, token) of the project's registered local Forgejo repository."""
    try:
        data = publishing.require_current(publishing.record(state, project, "local"))
    except publishing.PublishRefused as error:
        raise MirrorError("local_repository_" + error.code) from None
    match = re.fullmatch(r"http://127\.0\.0\.1:3000/([^/]+)/([^/]+)\.git", data["url"])
    if data["provider"] != publishing.LOCAL or not match:
        raise MirrorError("local_repository_not_registered")
    return match.group(1), match.group(2), data["token"]


def _forgejo(state, project, method, rest, body=None, http=None):
    from .release_local import loopback_http, AuthorityError
    owner, repo, token = _local(state, project)
    data = json.dumps(body).encode() if body is not None else None
    try:
        status, reply = (http or loopback_http)(method, "/api/v1/repos/%s/%s%s" % (
            urllib.parse.quote(owner, safe=""), urllib.parse.quote(repo, safe=""), rest), token, data,
            "application/json" if data is not None else None)
    except AuthorityError as error:
        raise MirrorError(error.code) from None
    return status, reply


def _list(state, project, http=None):
    status, reply = _forgejo(state, project, "GET", "/push_mirrors?limit=50", http=http)
    try:
        listed = json.loads(reply.decode()) if status == 200 else None
    except (ValueError, UnicodeDecodeError):
        listed = None
    if type(listed) is not list:
        raise MirrorError("local_forgejo_status_%d" % status)
    return listed


def _record_path(state, project, target):
    return Path(state) / FOLDER / ("%s--%s.json" % (project, target))


def record(state, project, target):
    try:
        data = json.loads(vault._read_private(_record_path(state, project, target), 8192))
    except (OSError, vault.VaultError, ValueError):
        return None
    if type(data) is not dict or set(data) != {"project", "target", "url", "token", "remote_name", "created"}:
        return None
    return data


def add(state, body, token, *, api=None, http=None):
    """After the owner's passkey approval: check the target, then have Forgejo create the push mirror."""
    token_shape(body["target"], token)
    if record(state, body["project"], body["target"]) is not None:
        raise MirrorError("forgejo_mirror_already_exists_remove_it_first")
    if not target_private(body["target"], body["url"], token, api=api):
        raise MirrorError("mirror_target_is_not_private")
    if any(m.get("remote_address") == body["url"] for m in _list(state, body["project"], http)):
        raise MirrorError("forgejo_already_mirrors_to_that_address")
    status, reply = _forgejo(state, body["project"], "POST", "/push_mirrors", {
        "remote_address": body["url"], "remote_username": USERNAMES[body["target"]], "remote_password": token,
        "interval": "%dh0m0s" % body["interval_hours"], "sync_on_commit": True}, http=http)
    try:
        created = json.loads(reply.decode()) if status in (200, 201) else None
    except (ValueError, UnicodeDecodeError):
        created = None
    name = created.get("remote_name") if type(created) is dict else None
    if type(name) is not str or not _REMOTE_NAME.fullmatch(name):
        raise MirrorError("forgejo_mirror_create_unverified")
    folder = Path(state) / FOLDER
    folder.mkdir(mode=0o700, exist_ok=True)
    vault._write_atomic(folder, _record_path(state, body["project"], body["target"]).name, json.dumps({
        "project": body["project"], "target": body["target"], "url": body["url"], "token": token,
        "remote_name": name, "created": int(time.time())}, sort_keys=True).encode(), mode=0o600)
    return {"project": body["project"], "target": body["target"], "url": body["url"], "remote_name": name,
            "private_verified": True}


def remove(state, project, target, *, http=None):
    data = record(state, project, target)
    if data is None:
        raise MirrorError("forgejo_mirror_not_found")
    status, _ = _forgejo(state, project, "DELETE", "/push_mirrors/%s" % urllib.parse.quote(data["remote_name"], safe=""),
                         http=http)
    if status not in (204, 404):                                  # 404: already gone in Forgejo
        raise MirrorError("forgejo_mirror_remove_unverified_status_%d" % status)
    _record_path(state, project, target).unlink(missing_ok=True)
    return {"project": project, "target": target, "removed": True}


def status(state, project=None, *, api=None, http=None):
    """GREEN: every recorded mirror, its privacy re-checked; a target that turned public loses its mirror at once."""
    out = []
    folder = Path(state) / FOLDER
    names = sorted(folder.iterdir()) if folder.is_dir() else []
    for path in names:
        match = re.fullmatch(r"([a-z0-9][a-z0-9_-]{0,10})--(github|gitlab)\.json", path.name)
        if not match or (project is not None and match.group(1) != project):
            continue
        data = record(state, match.group(1), match.group(2))
        if data is None:
            continue
        row = {"project": data["project"], "target": data["target"], "url": data["url"]}
        try:
            private = target_private(data["target"], data["url"], data["token"], api=api)
        except MirrorError as error:
            row.update(private="unknown", check_error=error.code)
            private = None
        if private is False:
            try:
                remove(state, data["project"], data["target"], http=http)
                row.update(private=False, mirror="removed_target_became_public")
            except MirrorError as error:
                row.update(private=False, mirror="TARGET_IS_PUBLIC_REMOVE_FAILED", remove_error=error.code)
            out.append(row)
            continue
        if private:
            row["private"] = True
        try:
            live = [m for m in _list(state, data["project"], http) if m.get("remote_name") == data["remote_name"]]
        except MirrorError as error:
            row.update(mirror="unknown", forgejo_error=error.code)
        else:
            if not live:
                row["mirror"] = "missing_in_forgejo"
            else:
                m = live[0]
                row.update(mirror="present", last_update=m.get("last_update"),
                           last_error=(str(m.get("last_error") or "")[:300] or None),
                           interval=m.get("interval"), sync_on_commit=m.get("sync_on_commit"))
        out.append(row)
    return out


def sync_now(state, project, target, *, api=None, http=None):
    data = record(state, project, target)
    if data is None:
        raise MirrorError("forgejo_mirror_not_found")
    if not target_private(target, data["url"], data["token"], api=api):
        remove(state, project, target, http=http)
        raise MirrorError("mirror_target_became_public_mirror_removed")
    code, _ = _forgejo(state, project, "POST", "/push_mirrors-sync", http=http)
    if code != 200:
        raise MirrorError("forgejo_mirror_sync_status_%d" % code)
    return {"project": project, "target": target, "sync_requested": True}


def summary(payload):
    expires = "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")
    if payload.get("action") == REMOVE:
        return ["Stop the automatic %s copy of project %s (asked by %s). This computer's Forgejo forgets that copy's "
                "token; the copy itself on %s is not deleted." % (payload["target"], payload["project"],
                                                                  payload["client"], payload["target"]), expires]
    return ["Keep an automatic private copy of project %s on %s: %s (asked by %s)." % (
                payload["project"], payload["target"], payload["url"], payload["client"]),
            "This computer's Forgejo will push every branch and tag there after each change and every %d hours. "
            "That repository becomes an exact copy (what is removed here is removed there), so use a repository "
            "kept only for this copy. Nothing is ever deleted on this computer." % payload["interval_hours"],
            "Paste a token below that can push to THAT repository only. Before anything is set up it is used to check "
            "that the repository is PRIVATE; if it ever becomes public, the copying stops automatically.",
            expires]
