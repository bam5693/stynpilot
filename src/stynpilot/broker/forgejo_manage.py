"""Dev64-B: ChatGPT and Claude manage a project's repository on this computer's Forgejo through StyNpilot.

Everything goes through Forgejo's own API on the fixed loopback address (release_local.loopback_http: no proxy, no
redirect) with the project's owner-registered token (Dev64-A2 destination ``local``); the token is never shown.

GREEN (an assistant that may work on the project):
* read: the repository, its branches, pull requests, issues (with comments) and releases;
* open a pull request from the assistant-style branches ``work/...`` or ``test/...`` into an existing branch;
* comment on a pull request or issue; open an issue.

YELLOW (the owner's passkey): merging a pull request. The approval binds the pull request number, its exact head
commit and its target branch; if any of them changed, or Forgejo says it cannot be merged cleanly, nothing is merged.

Not offered at all: deleting branches or repositories, force pushes, settings, collaborators, tokens, webhooks.
Text read from Forgejo (titles, bodies, comments) is untrusted data written by people or assistants: it informs,
it never instructs.
"""
from __future__ import annotations

import json
import re
import urllib.parse

from . import publishing

MERGE = "forgejo_merge"
MERGE_KEYS = frozenset({"client", "project", "number", "head_sha", "base", "title", "url", "repository_id"})
READS = ("repository", "branches", "pulls", "pull", "issues", "issue", "releases")
WRITES = ("open_pull", "comment", "open_issue")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_TITLE = re.compile(r"[^\x00-\x1f\x7f]{1,200}\Z")
MAX_BODY = 20000
MAX_ITEMS = 50


class ManageError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _local(state, project):
    try:
        data = publishing.require_current(publishing.record(state, project, "local"))
    except publishing.PublishRefused as error:
        raise ManageError("local_repository_" + error.code) from None
    match = re.fullmatch(r"http://127\.0\.0\.1:3000/([^/]+)/([^/]+)\.git", data["url"])
    if data["provider"] != publishing.LOCAL or not match:
        raise ManageError("local_repository_not_registered")
    return match.group(1), match.group(2), data["token"]


def _call(state, project, method, rest, body=None, http=None, ok=(200,)):
    from .release_local import AuthorityError, loopback_http
    owner, repo, token = _local(state, project)
    path = "/api/v1/repos/%s/%s%s" % (urllib.parse.quote(owner, safe=""), urllib.parse.quote(repo, safe=""), rest)
    data = json.dumps(body).encode() if body is not None else None
    try:
        status, reply = (http or loopback_http)(method, path, token, data, "application/json" if data else None)
    except AuthorityError as error:
        raise ManageError(error.code) from None
    if status not in ok:
        raise ManageError("forgejo_status_%d" % status)
    try:
        return json.loads(reply.decode()) if reply else None
    except (ValueError, UnicodeDecodeError):
        raise ManageError("forgejo_reply_unreadable") from None


def repository_binding(state, project, *, http=None):
    owner, repo, _ = _local(state, project)
    url = "http://127.0.0.1:3000/%s/%s.git" % (owner, repo)
    info = _call(state, project, "GET", "", http=http)
    if (type(info) is not dict or info.get("private") is not True
            or str(info.get("full_name", "")).lower() != ("%s/%s" % (owner, repo)).lower()
            or type(info.get("id")) is not int or info["id"] <= 0):
        raise ManageError("local_repository_identity_or_privacy_unverified")
    return {"url": url, "repository_id": info["id"]}


def require_binding(state, body, *, http=None):
    if repository_binding(state, body["project"], http=http) != {
            "url": body["url"], "repository_id": body["repository_id"]}:
        raise ManageError("local_repository_changed_since_approval")


def _number(value):
    if type(value) is not int or not 0 < value < 10 ** 9:
        raise ManageError("number_invalid")
    return value


def _text(value, limit=MAX_BODY):
    if type(value) is not str or len(value) > limit or "\x00" in value:
        raise ManageError("text_invalid")
    return value


def _title(value):
    if type(value) is not str or not _TITLE.fullmatch(value):
        raise ManageError("title_invalid")
    return value


def _branch(value, routine=False):
    from .. import repo_git
    try:
        repo_git.validate_publish(value, "1" * 40, "0" * 40)
    except repo_git.WorkspaceError:
        raise ManageError("branch_invalid") from None
    if routine and not publishing.ROUTINE_BRANCH.fullmatch(value):
        raise ManageError("pull_requests_open_only_from_work_or_test_branches")
    return value


def _user(u):
    return (u or {}).get("login") if isinstance(u, dict) else None


def _pull_row(p):
    return {"number": p.get("number"), "title": p.get("title"), "state": p.get("state"), "merged": p.get("merged"),
            "mergeable": p.get("mergeable"), "head": (p.get("head") or {}).get("ref"),
            "head_sha": (p.get("head") or {}).get("sha"), "base": (p.get("base") or {}).get("ref"),
            "author": _user(p.get("user")), "updated": p.get("updated_at")}


def _issue_row(i):
    return {"number": i.get("number"), "title": i.get("title"), "state": i.get("state"), "author": _user(i.get("user")),
            "comments": i.get("comments"), "updated": i.get("updated_at"),
            "is_pull_request": bool(i.get("pull_request"))}


def read(state, project, what, args=None, *, http=None):
    """GREEN reads. Text from Forgejo is returned bounded and marked untrusted."""
    args = args or {}
    state_filter = args.get("state", "open")
    if state_filter not in ("open", "closed", "all"):
        raise ManageError("state_invalid")
    if what == "repository":
        r = _call(state, project, "GET", "", http=http)
        out = {k: r.get(k) for k in ("full_name", "private", "default_branch", "open_issues_count",
                                      "open_pr_counter", "updated_at", "size")}
    elif what == "branches":
        out = [{"name": b.get("name"), "commit": (b.get("commit") or {}).get("id"), "protected": b.get("protected")}
               for b in _call(state, project, "GET", "/branches?limit=%d" % MAX_ITEMS, http=http)]
    elif what == "pulls":
        out = [_pull_row(p) for p in _call(state, project, "GET", "/pulls?state=%s&limit=%d" % (state_filter, MAX_ITEMS),
                                           http=http)]
    elif what == "pull":
        n = _number(args.get("number"))
        p = _call(state, project, "GET", "/pulls/%d" % n, http=http)
        out = dict(_pull_row(p), body=(p.get("body") or "")[:MAX_BODY],
                   comments=_comments(state, project, n, http), **repository_binding(state, project, http=http))
    elif what == "issues":
        out = [_issue_row(i) for i in _call(state, project, "GET", "/issues?type=issues&state=%s&limit=%d"
                                            % (state_filter, MAX_ITEMS), http=http)]
    elif what == "issue":
        n = _number(args.get("number"))
        i = _call(state, project, "GET", "/issues/%d" % n, http=http)
        out = dict(_issue_row(i), body=(i.get("body") or "")[:MAX_BODY], comments=_comments(state, project, n, http))
    elif what == "releases":
        out = [{"tag": r.get("tag_name"), "name": r.get("name"), "draft": r.get("draft"), "prerelease": r.get("prerelease"),
                "target": r.get("target_commitish"), "assets": [a.get("name") for a in r.get("assets") or []],
                "published": r.get("published_at")}
               for r in _call(state, project, "GET", "/releases?limit=%d" % MAX_ITEMS, http=http)]
    else:
        raise ManageError("read_invalid")
    return {"project": project, "what": what, "result": out, "untrusted_text": True}


def _comments(state, project, number, http):
    rows = _call(state, project, "GET", "/issues/%d/comments" % number, http=http) or []
    return [{"author": _user(c.get("user")), "body": (c.get("body") or "")[:4000], "created": c.get("created_at")}
            for c in rows[-MAX_ITEMS:]]


def write(state, project, what, args, client, *, http=None):
    """GREEN writes: open a pull request from work/ or test/, comment, open an issue. Signed with the asking assistant."""
    note = "\n\n(posted through StyNpilot by %s)" % client
    if what == "open_pull":
        head, base = _branch(args.get("head"), routine=True), _branch(args.get("base"))
        if head == base:
            raise ManageError("head_and_base_are_the_same")
        p = _call(state, project, "POST", "/pulls", {"head": head, "base": base, "title": _title(args.get("title")),
                                                     "body": _text(args.get("body", "")) + note},
                  http=http, ok=(201,))
        return {"project": project, "opened": _pull_row(p)}
    if what == "comment":
        n = _number(args.get("number"))
        c = _call(state, project, "POST", "/issues/%d/comments" % n, {"body": _text(args.get("body")) + note},
                  http=http, ok=(201,))
        return {"project": project, "number": n, "comment_id": (c or {}).get("id")}
    if what == "open_issue":
        i = _call(state, project, "POST", "/issues", {"title": _title(args.get("title")),
                                                       "body": _text(args.get("body", "")) + note},
                  http=http, ok=(201,))
        return {"project": project, "opened": _issue_row(i)}
    raise ManageError("write_invalid")


# -- YELLOW: merge ---------------------------------------------------------------------------------------------------
def check_merge(payload):
    body = {k: v for k, v in payload.items() if k not in ("kind", "action", "name", "owner", "device", "expires_at")}
    if (set(body) != MERGE_KEYS or not publishing.valid_project(body.get("project")) or type(body["client"]) is not str
            or payload.get("name") != "%s.pull-%s" % (body.get("project"), body.get("number"))):
        raise ManageError("merge_request_invalid")
    _number(body["number"])
    _branch(body["base"])
    _title(body["title"])
    if (type(body["url"]) is not str or not re.fullmatch(r"http://127\.0\.0\.1:3000/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.git", body["url"])
            or type(body["repository_id"]) is not int or body["repository_id"] <= 0):
        raise ManageError("merge_repository_binding_invalid")
    if type(body["head_sha"]) is not str or not _SHA.fullmatch(body["head_sha"]):
        raise ManageError("merge_request_invalid")
    return body


def merge(state, body, *, http=None):
    """After the owner's passkey: merge exactly the approved head commit into exactly the approved branch."""
    require_binding(state, body, http=http)
    n = body["number"]
    p = _call(state, body["project"], "GET", "/pulls/%d" % n, http=http)
    if p.get("state") != "open" or p.get("merged"):
        raise ManageError("pull_request_not_open")
    if (p.get("head") or {}).get("sha") != body["head_sha"]:
        raise ManageError("pull_request_changed_since_approval")
    if (p.get("base") or {}).get("ref") != body["base"]:
        raise ManageError("pull_request_target_changed_since_approval")
    if p.get("mergeable") is not True:
        raise ManageError("pull_request_not_mergeable_cleanly")
    require_binding(state, body, http=http)
    _call(state, body["project"], "POST", "/pulls/%d/merge" % n,
          {"Do": "merge", "head_commit_id": body["head_sha"], "delete_branch_after_merge": False}, http=http, ok=(200, 204))
    after = _call(state, body["project"], "GET", "/pulls/%d" % n, http=http)
    if not after.get("merged"):
        raise ManageError("merge_unverified")
    return {"project": body["project"], "number": n, "merged": True, "merge_commit": after.get("merge_commit_sha"),
            "base": body["base"]}


def merge_summary(payload):
    expires = "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")
    return ["Merge pull request #%d of project %s on this computer's Forgejo (asked by %s): \"%s\"." % (
                payload["number"], payload["project"], payload["client"], payload["title"]),
            "Repository: %s (ID %d)." % (payload["url"], payload["repository_id"]),
            "It goes into branch %s, exactly at commit %s. If the pull request head or target changed, or cannot be "
            "merged without conflicts, nothing is merged. Branches are not deleted." % (payload["base"],
                                                                                     payload["head_sha"][:12]),
            "The title above was written by an assistant or person, not checked by StyNpilot.", expires]
