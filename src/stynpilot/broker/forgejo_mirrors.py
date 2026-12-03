"""Dev64-D: private GitHub / GitLab copies of a project, pushed by this computer's Forgejo, supervised by StyNpilot.

Forgejo's built-in "push mirror" does the copying (all branches and tags; an exact replica: refs removed here are
removed there). Its own timer and on-commit pushing are switched OFF (interval 0, sync_on_commit false): every push
happens only when StyNpilot asks for it, right after checking BOTH repositories (review 5-6). So:

* ``forgejo_mirror_add`` (YELLOW, passkey; the target's token is typed on the approval page): binds the source
  (the registered local repository's exact URL and Forgejo id, which must be private) and ONE exact target
  https://github.com/<owner>/<repo>.git or https://gitlab.com/<group...>/<repo>.git. The target must be PRIVATE, the
  token must be able to push, and it must be EMPTY (a new repository kept only for this copy): an existing repository
  is never overwritten. Its stable id is recorded.
* ``forgejo_mirror_remove`` (YELLOW, passkey): delete that push mirror and its record.
* The broker supervises: every 5 minutes it looks for projects whose repository changed or whose copy is due (every
  ``interval_hours``); for those only, it asks Forgejo to push ONLY if every copy of that project is still the same
  private repository, the source is still the same private repository, and Forgejo's complete list of push mirrors for
  the repository is exactly the approved ones (same names, same destinations, own pushing still off). Forgejo's sync
  is per repository, so an extra, missing or changed mirror holds every push (nothing unrelated is deleted). A copy
  found public loses its mirror; anything that cannot be checked means no push for that project. Asking Forgejo to
  push queues it; whether a copy succeeded is what Forgejo later reports (last_update / last_error).
* Add, remove, the supervisor and "push now" for one project never run at the same time (a per-project lock).
* ``mirrors`` (GREEN read) and ``mirror_sync`` (GREEN: the same supervised push, now).

What this does not promise: a copy made public in the seconds between the check and Forgejo's push still receives
that push, and what was already copied stays wherever the copy went. The check stops further copying; only the provider's own settings
(e.g. an organisation that forbids public repositories) can prevent a repository from being made public.

Tokens: the target token is given to Forgejo (which pushes) and kept root-private here for the checks; never shown to
an assistant; Forgejo's error text is redacted before it is shown. Forgejo API calls use release_local.loopback_http
(fixed 127.0.0.1:3000, no proxy, no redirect); GitHub/GitLab checks go only to their fixed API hosts over HTTPS.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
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
ADD_KEYS = frozenset({"client", "project", "target", "url", "interval_hours", "source_url"})
REMOVE_KEYS = frozenset({"client", "project", "target"})
FOLDER = "forgejo-mirrors"
MIN_HOURS, MAX_HOURS = 1, 168
SUPERVISE_SECONDS = 300
USERNAMES = {"github": "x-access-token", "gitlab": "oauth2"}
_API = {"github": "api.github.com", "gitlab": "gitlab.com"}
_REMOTE_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")
_SOURCE = re.compile(r"http://127\.0\.0\.1:3000/([A-Za-z0-9][A-Za-z0-9._-]{0,99})/([A-Za-z0-9][A-Za-z0-9._-]{0,99})\.git\Z")
RECORD_KEYS = frozenset({"project", "target", "url", "token", "remote_name", "created", "source_url", "source_id",
                         "target_id", "interval_hours", "last_sync", "source_updated"})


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
        if type(body["source_url"]) is not str or not _SOURCE.fullmatch(body["source_url"]):
            raise MirrorError("forgejo_mirror_source_invalid")
    return body


def token_shape(target, token):
    if type(token) is not str or not re.fullmatch(publishing.PROVIDERS[target][1], token):
        raise MirrorError("forgejo_mirror_token_does_not_match_target")


def redact_error(text):
    """Forgejo's mirror error text may quote the remote address or a credential: never show either."""
    text = str(text or "")[:300]
    text = re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://\S+", "<address>", text)
    text = re.sub(r"github_pat_\w+|glpat-[\w.-]+|\b[0-9a-f]{40}\b|(?i:(?:password|token)\S*\s*[:=]\s*)\S+", "<secret>", text)
    return text or None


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


def target_state(target, url, token, *, api=None, want_empty=False):
    """{"id", "private", "can_push", "empty"} of the target, read live. Privacy is decided on visibility alone (a public
    repository is public whatever the token may do). Raises when it cannot be decided: unknown is never private."""
    api = api or https_api
    path = _path(url)
    if target == "github":
        status, info = api(target, "/repos/%s" % path, token)
        if status != 200 or type(info) is not dict:
            raise MirrorError("mirror_target_not_found_or_no_access")
        if str(info.get("full_name", "")).lower() != path.lower() or type(info.get("id")) is not int:
            raise MirrorError("mirror_target_identity_differs")
        out = {"id": info["id"], "private": info.get("private") is True and info.get("visibility", "private") == "private",
               "can_push": bool((info.get("permissions") or {}).get("push")), "empty": None}
        if want_empty:
            status, branches = api(target, "/repos/%s/branches?per_page=1" % path, token)
            if status != 200 or type(branches) is not list:
                raise MirrorError("mirror_target_contents_unknown")
            out["empty"] = branches == [] and info.get("size", 0) == 0
        return out
    status, info = api(target, "/api/v4/projects/%s" % urllib.parse.quote(path, safe=""), token)
    if status != 200 or type(info) is not dict:
        raise MirrorError("mirror_target_not_found_or_no_access")
    if str(info.get("path_with_namespace", "")).lower() != path.lower() or type(info.get("id")) is not int:
        raise MirrorError("mirror_target_identity_differs")
    perms = info.get("permissions") or {}
    level = max(((perms.get("project_access") or {}).get("access_level") or 0),
                ((perms.get("group_access") or {}).get("access_level") or 0))
    return {"id": info["id"], "private": info.get("visibility") == "private", "can_push": level >= 30,
            "empty": info.get("empty_repo") is True}


def target_private(target, url, token, *, api=None):
    return target_state(target, url, token, api=api)["private"]


# -- the local side -------------------------------------------------------------------------------------------------
def _local(state, project):
    """(owner, repo, token, url) of the project's registered local Forgejo repository."""
    try:
        data = publishing.require_current(publishing.record(state, project, "local"))
    except publishing.PublishRefused as error:
        raise MirrorError("local_repository_" + error.code) from None
    match = _SOURCE.fullmatch(data["url"])
    if data["provider"] != publishing.LOCAL or not match:
        raise MirrorError("local_repository_not_registered")
    return match.group(1), match.group(2), data["token"], data["url"]


def _source(state, project, http=None):
    """The live source repository (private, exactly the registered name): (url, info)."""
    from .release_local import AuthorityError
    url = _local(state, project)[3]
    try:
        info = _source_info(state, project, http)
    except AuthorityError as error:
        raise MirrorError("source_" + error.code) from None
    return url, info


def _source_info(state, project, http=None):
    from .release_local import AuthorityError
    owner, repo, _, _ = _local(state, project)
    status, reply = _forgejo(state, project, "GET", "", http=http)
    try:
        info = json.loads(reply.decode()) if status == 200 else None
    except (ValueError, UnicodeDecodeError):
        info = None
    if (type(info) is not dict or str(info.get("full_name", "")).lower() != ("%s/%s" % (owner, repo)).lower()
            or type(info.get("id")) is not int):
        raise AuthorityError("local_repository_identity_differs")
    if info.get("private") is not True:
        raise AuthorityError("local_repository_not_private")
    return info


def _forgejo(state, project, method, rest, body=None, http=None):
    from .release_local import loopback_http, AuthorityError
    owner, repo, token, _ = _local(state, project)
    data = json.dumps(body).encode() if body is not None else None
    try:
        status, reply = (http or loopback_http)(method, "/api/v1/repos/%s/%s%s" % (
            urllib.parse.quote(owner, safe=""), urllib.parse.quote(repo, safe=""), rest), token, data,
            "application/json" if data is not None else None)
    except AuthorityError as error:
        raise MirrorError(error.code) from None
    return status, reply


def _list(state, project, http=None, max_pages=10):
    """Forgejo's COMPLETE list of push mirrors for the repository (all pages, or raise)."""
    out = []
    for page in range(1, max_pages + 1):
        status, reply = _forgejo(state, project, "GET", "/push_mirrors?limit=50&page=%d" % page, http=http)
        try:
            listed = json.loads(reply.decode()) if status == 200 else None
        except (ValueError, UnicodeDecodeError):
            listed = None
        if type(listed) is not list:
            raise MirrorError("local_forgejo_status_%d" % status)
        out.extend(listed)
        if len(listed) < 50:
            return out
    raise MirrorError("forgejo_mirror_list_incomplete")


_SUPERVISED_INTERVALS = ("0", "0s", "")


def _exactly_approved(live, rows):
    """Forgejo's live push mirrors are exactly the approved copies: same names, same destinations, own pushing off."""
    want = {d["remote_name"]: d["url"] for d in rows}
    have = {}
    for m in live:
        name = m.get("remote_name")
        if type(name) is not str or name in have:
            raise MirrorError("forgejo_mirror_list_unexpected")
        have[name] = m
    if set(have) != set(want):
        raise MirrorError("forgejo_has_unapproved_or_missing_mirrors_no_push")
    for name, m in have.items():
        if (str(m.get("remote_address") or "").rstrip("/") != want[name]
                or str(m.get("interval") if m.get("interval") is not None else "") not in _SUPERVISED_INTERVALS
                or m.get("sync_on_commit") is not False):
            raise MirrorError("forgejo_mirror_changed_outside_stynpilot_no_push")


@contextlib.contextmanager
def _locked(state, project):
    """One add/remove/sync per project at a time (also across threads of the broker)."""
    folder = Path(state) / FOLDER
    folder.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(folder / (".%s.lock" % project), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _record_path(state, project, target):
    return Path(state) / FOLDER / ("%s--%s.json" % (project, target))


def record(state, project, target):
    try:
        data = json.loads(vault._read_private(_record_path(state, project, target), 8192))
    except (OSError, vault.VaultError, ValueError):
        return None
    if type(data) is not dict or set(data) != RECORD_KEYS:
        return None
    return data


def _save(state, data):
    folder = Path(state) / FOLDER
    folder.mkdir(mode=0o700, exist_ok=True)
    vault._write_atomic(folder, _record_path(state, data["project"], data["target"]).name,
                        json.dumps(data, sort_keys=True).encode(), mode=0o600)


def records(state, project=None):
    folder = Path(state) / FOLDER
    out = []
    for path in (sorted(folder.iterdir()) if folder.is_dir() else []):
        match = re.fullmatch(r"([a-z0-9][a-z0-9_-]{0,10})--(github|gitlab)\.json", path.name)
        if match and (project is None or match.group(1) == project):
            data = record(state, match.group(1), match.group(2))
            if data is not None:
                out.append(data)
    return out


def add(state, body, token, *, api=None, http=None):
    """After the owner's passkey approval: check source and target, then have Forgejo create a SUPERVISED push mirror
    (no timer, no on-commit push of its own)."""
    token_shape(body["target"], token)
    with _locked(state, body["project"]):
        return _add(state, body, token, api=api, http=http)


def _add(state, body, token, *, api=None, http=None):
    if record(state, body["project"], body["target"]) is not None:
        raise MirrorError("forgejo_mirror_already_exists_remove_it_first")
    url, source = _source(state, body["project"], http)
    if url != body["source_url"]:
        raise MirrorError("local_repository_changed_since_the_request")
    target = target_state(body["target"], body["url"], token, api=api, want_empty=True)
    if not target["private"]:
        raise MirrorError("mirror_target_is_not_private")
    if not target["can_push"]:
        raise MirrorError("mirror_target_token_cannot_push")
    if not target["empty"]:
        raise MirrorError("mirror_target_not_empty_use_a_new_repository_kept_only_for_this_copy")
    if any(m.get("remote_address") == body["url"] for m in _list(state, body["project"], http)):
        raise MirrorError("forgejo_already_mirrors_to_that_address")
    try:
        status, reply = _forgejo(state, body["project"], "POST", "/push_mirrors", {
            "remote_address": body["url"], "remote_username": USERNAMES[body["target"]], "remote_password": token,
            "interval": "0", "sync_on_commit": False}, http=http)
        created = json.loads(reply.decode()) if status in (200, 201) else None
    except (MirrorError, ValueError, UnicodeDecodeError):           # lost reply or transport error: reconcile below
        created = None
    name = created.get("remote_name") if type(created) is dict else None
    if type(name) is not str or not _REMOTE_NAME.fullmatch(name):
        # Ambiguous reply: look at what Forgejo actually has before anything else (never a second, orphan mirror).
        found = [m for m in _list(state, body["project"], http) if m.get("remote_address") == body["url"]]
        name = found[0].get("remote_name") if len(found) == 1 else None
        if type(name) is not str or not _REMOTE_NAME.fullmatch(name):
            raise MirrorError("forgejo_mirror_create_unverified")
    data = {"project": body["project"], "target": body["target"], "url": body["url"], "token": token,
            "remote_name": name, "created": int(time.time()), "source_url": url, "source_id": source["id"],
            "target_id": target["id"], "interval_hours": body["interval_hours"], "last_sync": 0, "source_updated": ""}
    try:
        _save(state, data)
    except (OSError, vault.VaultError):
        try:
            code, _ = _forgejo(state, body["project"], "DELETE", "/push_mirrors/%s" % urllib.parse.quote(name, safe=""),
                               http=http)
        except MirrorError:
            code = None
        raise MirrorError("forgejo_mirror_record_failed_mirror_deleted" if code in (204, 404)
                          else "forgejo_mirror_record_failed_cleanup_unverified") from None
    return {"project": body["project"], "target": body["target"], "url": body["url"], "remote_name": name,
            "private_verified": True, "empty_verified": True, "supervised": True}


def remove(state, project, target, *, http=None):
    """Owner-approved removal: only the bound mirror of the bound source repository."""
    with _locked(state, project):
        data = record(state, project, target)
        if data is None:
            raise MirrorError("forgejo_mirror_not_found")
        url, info = _source(state, project, http)
        if url != data["source_url"] or info["id"] != data["source_id"]:
            raise MirrorError("source_repository_changed_since_approval_nothing_removed")
        return _remove(state, data, http=http)


def _remove(state, data, *, http=None):
    """Delete exactly this record's Forgejo mirror (its name AND destination must match), then the record."""
    project, target = data["project"], data["target"]
    live = [m for m in _list(state, project, http) if m.get("remote_name") == data["remote_name"]]
    if live and str(live[0].get("remote_address") or "").rstrip("/") != data["url"]:
        raise MirrorError("forgejo_mirror_identity_differs_nothing_removed")
    if not live:
        _record_path(state, project, target).unlink(missing_ok=True)
        return {"project": project, "target": target, "removed": True, "already_gone_in_forgejo": True}
    status, _ = _forgejo(state, project, "DELETE", "/push_mirrors/%s" % urllib.parse.quote(data["remote_name"], safe=""),
                         http=http)
    if status not in (204, 404):                                  # 404: already gone in Forgejo
        raise MirrorError("forgejo_mirror_remove_unverified_status_%d" % status)
    _record_path(state, project, target).unlink(missing_ok=True)
    return {"project": project, "target": target, "removed": True}


def _verify(state, data, *, api=None, source=None):
    """'ok', 'public' or raise: the bound source and target are still the same private repositories."""
    url, info = source
    if url != data["source_url"] or info["id"] != data["source_id"]:
        raise MirrorError("source_repository_changed_since_approval")
    target = target_state(data["target"], data["url"], data["token"], api=api)
    if target["id"] != data["target_id"]:
        raise MirrorError("mirror_target_identity_changed")
    return "ok" if target["private"] else "public"


def sync_project(state, project, *, api=None, http=None, now=None):
    """Ask Forgejo to push ALL of the project's copies (its sync is per repository), only if every one is still the bound
    private repository, so is the source, and Forgejo's live mirror list is exactly the approved one. A public copy
    loses its mirror first; anything unknown = no push. The push is QUEUED; Forgejo reports the outcome later."""
    with _locked(state, project):
        return _sync_project(state, project, api=api, http=http, now=now)


def _sync_project(state, project, *, api=None, http=None, now=None):
    rows = records(state, project)
    if not rows:
        raise MirrorError("forgejo_mirror_not_found")
    try:
        source = _source(state, project, http)
    except MirrorError as error:
        raise MirrorError("no_push_" + error.code) from None
    removed = []
    for data in rows:
        try:
            verdict = _verify(state, data, api=api, source=source)
        except MirrorError as error:
            raise MirrorError("no_push_%s_%s" % (data["target"], error.code)) from None
        if verdict == "public":
            _remove(state, data, http=http)
            removed.append(data["target"])
    live = [d for d in rows if d["target"] not in removed]
    if live:
        _exactly_approved(_list(state, project, http), live)         # right before the repository-wide sync
        code, _ = _forgejo(state, project, "POST", "/push_mirrors-sync", http=http)
        if code != 200:
            raise MirrorError("forgejo_mirror_sync_status_%d" % code)
        stamp = int(now if now is not None else time.time())
        for data in live:
            _save(state, dict(data, last_sync=stamp, source_updated=str(source[1].get("updated_at") or "")))
    return {"project": project, "push_queued": [d["target"] for d in live], "removed_public_copies": removed,
            "note": "Forgejo pushes in the background; see mirror.copies (last_update / last_error) for the outcome."}


def sync_now(state, project, target, *, api=None, http=None):
    if record(state, project, target) is None:
        raise MirrorError("forgejo_mirror_not_found")
    done = sync_project(state, project, api=api, http=http)
    if target in done["removed_public_copies"]:
        raise MirrorError("mirror_target_became_public_mirror_removed")
    return dict(done, target=target, sync_requested=True)          # queued, not yet a confirmed copy


def supervise(state, *, api=None, http=None, now=None):
    """One pass of the broker's supervisor: push projects whose repository changed or whose copies are due."""
    now = now if now is not None else time.time()
    out = []
    for project in sorted({d["project"] for d in records(state)}):
        rows = records(state, project)
        try:
            updated = str(_source(state, project, http)[1].get("updated_at") or "")
        except MirrorError as error:
            out.append({"project": project, "pushed": False, "why": error.code})
            continue
        due = any(now >= d["last_sync"] + d["interval_hours"] * 3600 or updated != d["source_updated"] for d in rows)
        if not due:
            continue
        try:
            out.append(dict(sync_project(state, project, api=api, http=http, now=now), pushed=True))
        except MirrorError as error:
            out.append({"project": project, "pushed": False, "why": error.code})
    return out


def status(state, project=None, *, api=None, http=None):
    """GREEN: check current records under their project lock, including protective removal."""
    out = []
    for candidate in records(state, project):
        with _locked(state, candidate["project"]):
            # The initial enumeration is only a hint: another operation may have removed or
            # replaced this mirror before we acquired the lock. Never act on a stale record.
            data = record(state, candidate["project"], candidate["target"])
            if data is None:
                continue
            out.append(_status_one(state, data, api=api, http=http))
    return out


def _status_one(state, data, *, api=None, http=None):
    """Caller holds the project lock from record read through any protective removal."""
    row = {"project": data["project"], "target": data["target"], "url": data["url"], "supervised": True,
           "last_sync": data["last_sync"] or None, "interval_hours": data["interval_hours"]}
    try:
        verdict = _verify(state, data, api=api, source=_source(state, data["project"], http))
    except MirrorError as error:
        row.update(private="unknown", check_error=error.code, pushes="held_until_checks_pass")
        verdict = None
    if verdict == "public":
        try:
            _remove(state, data, http=http)
            row.update(private=False, mirror="removed_target_became_public")
        except MirrorError as error:
            row.update(private=False, mirror="TARGET_IS_PUBLIC_REMOVE_FAILED", remove_error=error.code)
        return row
    if verdict == "ok":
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
            row.update(mirror="present", last_update=m.get("last_update"), last_error=redact_error(m.get("last_error")))
    return row


def summary(payload):
    expires = "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")
    if payload.get("action") == REMOVE:
        return ["Stop the automatic %s copy of project %s (asked by %s). This computer's Forgejo forgets that copy's "
                "token; the copy itself on %s is not deleted." % (payload["target"], payload["project"],
                                                                  payload["client"], payload["target"]), expires]
    return ["Keep an automatic private copy of project %s on %s: %s (asked by %s)." % (
                payload["project"], payload["target"], payload["url"], payload["client"]),
            "Copied from this computer's repository %s." % payload["source_url"],
            "The copy must be a NEW, EMPTY repository kept only for this: it becomes an exact copy of this computer's "
            "(what is removed here is removed there). An existing repository with anything in it is refused, so "
            "nothing already on %s can be overwritten. Nothing is ever deleted on this computer." % payload["target"],
            "Paste a token below that can push to THAT repository only. StyNpilot asks Forgejo to copy only after checking "
            "that both repositories are still private and still the same ones: within about 5 minutes after a change, "
            "and every %d hours. If the copy is made public, copying to it stops at the next check, but a copy made "
            "public in the few seconds between a check and the copy still receives that copy, and what was already "
            "copied stays there. Only GitHub/GitLab settings can stop a repository being made public." % payload["interval_hours"],
            expires]
