"""Dev64-F: one assistant's verified review lets the OTHER assistant's pull request into an integration branch.

Owner decision (2026-12-03, board dev64-owner-approvals-decision): a merge into an ordinary ``work/...`` or
``test/...`` integration branch of this computer's Forgejo needs no fingerprint when a DIFFERENT assistant reviewed
exactly that change. Everything else keeps the owner's passkey (forgejo_manage.MERGE): the default branch, protected
branches, any branch that is not work/test, DeckPlay, pull requests StyNpilot did not open, and any mismatch.

The evidence is never text in Forgejo (one shared token writes every comment there). It is two records this installer
writes itself, from the identity the front door authenticated:

* author: written when ``forgejo_write open_pull`` opens the pull request (who opened it, which repository);
* review: written by ``review`` for the reviewing assistant, bound to the exact repository (registered URL + Forgejo
  id, private), pull request number, head commit, target branch and that branch's commit at review time.

``merge_reviewed`` re-reads everything live under the project lock and merges only if all of it still matches; the
head commit is pinned through Forgejo's head_commit_id and the target branch must still be at the reviewed commit
immediately before the merge. If anything is missing or different it changes nothing and says the owner must approve
(forgejo.request-merge).
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path

from .. import vault
from . import forgejo_manage as fm
from . import publishing

FOLDER = "forgejo-reviews"
REVIEW_VALID_SECONDS = 24 * 3600
NEVER = frozenset({"deckplay-hq"})               # DeckPlay stays owner-only (audit in progress)
AUTHOR_KEYS = frozenset({"project", "number", "author", "url", "repository_id", "head", "opened_at"})
REVIEW_KEYS = frozenset({"project", "number", "author", "reviewer", "url", "repository_id", "head", "head_sha",
                         "base", "base_sha", "reviewed_at"})
NEEDS_OWNER = "merge_needs_owner_approval"
_SHA = re.compile(r"[0-9a-f]{40}\Z")


class ReviewError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _owner(reason):
    """Not eligible for a reviewed merge: the owner's passkey route (forgejo.request-merge) still works."""
    return ReviewError("%s:%s" % (NEEDS_OWNER, reason))


# -- storage ------------------------------------------------------------------------------------------------------------
def _folder(state):
    folder = Path(state) / FOLDER
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder


def _name(kind, project, number):
    if not publishing.valid_project(project) or type(number) is not int or not 0 < number < 10 ** 9:
        raise ReviewError("pull_request_invalid")
    return "%s--pull-%d.%s.json" % (project, number, kind)


def _read(state, kind, project, number, keys):
    try:
        data = json.loads(vault._read_private(_folder(state) / _name(kind, project, number), 8192))
    except (OSError, vault.VaultError, ValueError):
        return None
    if type(data) is not dict or set(data) != keys or data["project"] != project or data["number"] != number:
        return None
    return data


def _write(state, kind, data):
    vault._write_atomic(_folder(state), _name(kind, data["project"], data["number"]),
                        json.dumps(data, sort_keys=True).encode(), mode=0o600)


def author_record(state, project, number):
    return _read(state, "author", project, number, AUTHOR_KEYS)


def review_record(state, project, number):
    return _read(state, "review", project, number, REVIEW_KEYS)


@contextmanager
def _locked(state, project):
    fd = os.open(_folder(state) / (".%s.lock" % project), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# -- live facts -----------------------------------------------------------------------------------------------------------
def binding(state, project, *, http=None):
    """The exact registered repository: URL (from the owner's registration) and Forgejo's own id. Must be private."""
    try:
        url = publishing.require_current(publishing.record(state, project, "local"))["url"]
        repo = fm._call(state, project, "GET", "", http=http)
    except (publishing.PublishRefused, fm.ManageError) as error:
        raise ReviewError("local_repository_unavailable_%s" % error.code) from None
    if type(repo) is not dict or type(repo.get("id")) is not int or type(repo.get("default_branch")) is not str:
        raise ReviewError("forgejo_reply_unreadable")
    if repo.get("private") is not True:
        raise ReviewError("local_repository_is_not_private")
    return {"url": url, "repository_id": repo["id"], "default_branch": repo["default_branch"]}


def _branch(state, project, name, http):
    b = fm._call(state, project, "GET", "/branches/%s" % urllib.parse.quote(name, safe="/"), http=http)
    sha = ((b or {}).get("commit") or {}).get("id")
    if type(sha) is not str or not _SHA.fullmatch(sha):
        raise ReviewError("forgejo_reply_unreadable")
    return sha, (b or {}).get("protected")


def _pull(state, project, number, http):
    p = fm._call(state, project, "GET", "/pulls/%d" % number, http=http)
    if type(p) is not dict:
        raise ReviewError("forgejo_reply_unreadable")
    head, base = p.get("head") or {}, p.get("base") or {}
    return {"state": p.get("state"), "merged": p.get("merged"), "mergeable": p.get("mergeable"),
            "head": head.get("ref"), "head_sha": head.get("sha"), "base": base.get("ref"),
            "merge_commit": p.get("merge_commit_sha")}


def _eligible_target(project, base, bound):
    if project in NEVER:
        raise _owner("deckplay_is_owner_only")
    if type(base) is not str or not publishing.ROUTINE_BRANCH.fullmatch(base):
        raise _owner("target_is_not_a_work_or_test_branch")
    if base == bound["default_branch"]:
        raise _owner("target_is_the_default_branch")


# -- author: recorded when StyNpilot opens the pull request ---------------------------------------------------------------
def record_opened(state, project, opened, client, *, http=None, clock=time.time):
    """Called by the installer right after forgejo_write open_pull succeeded for ``client``. Best effort for the record
    only: a missing author record means the owner approves that merge, nothing more."""
    number = opened.get("number")
    if type(number) is not int or project in NEVER:
        return False
    bound = binding(state, project, http=http)
    with _locked(state, project):
        if author_record(state, project, number) is not None:
            return False                                 # first record wins; never rewritten
        _write(state, "author", {"project": project, "number": number, "author": client, "url": bound["url"],
                                 "repository_id": bound["repository_id"], "head": opened.get("head"),
                                 "opened_at": int(clock())})
    return True


# -- review (GREEN, the other assistant) -------------------------------------------------------------------------------
def review(state, project, number, reviewer, *, head_sha, base_sha, comment="", http=None, clock=time.time):
    """Record that ``reviewer`` reviewed exactly this pull request as it is now. Refused for the author itself."""
    if type(comment) is not str or len(comment) > 4000:
        raise ReviewError("text_invalid")
    with _locked(state, project):
        author = author_record(state, project, number)
        if author is None:
            raise _owner("pull_request_was_not_opened_through_stynpilot")
        if author["author"] == reviewer:
            raise ReviewError("an_assistant_cannot_review_its_own_pull_request")
        bound = binding(state, project, http=http)
        if (author["url"], author["repository_id"]) != (bound["url"], bound["repository_id"]):
            raise _owner("repository_changed_since_the_pull_request_was_opened")
        live = _pull(state, project, number, http)
        if live["state"] != "open" or live["merged"]:
            raise ReviewError("pull_request_not_open")
        if live["head"] != author["head"] or type(live["head_sha"]) is not str or not _SHA.fullmatch(live["head_sha"]):
            raise _owner("pull_request_head_branch_changed")
        _eligible_target(project, live["base"], bound)
        actual_base, protected = _branch(state, project, live["base"], http)
        if live["head_sha"] != head_sha or actual_base != base_sha:
            raise _owner("reviewed_commits_changed_before_recording")
        if protected is not False:
            raise _owner("target_branch_is_protected_or_unknown")
        data = {"project": project, "number": number, "author": author["author"], "reviewer": reviewer,
                "url": bound["url"], "repository_id": bound["repository_id"], "head": live["head"],
                "head_sha": live["head_sha"], "base": live["base"], "base_sha": base_sha, "reviewed_at": int(clock())}
        _write(state, "review", data)
    note = ("Reviewed by %s at head %s onto %s at %s. Recorded by StyNpilot (not this comment) as the merge evidence."
            % (reviewer, data["head_sha"][:12], data["base"], base_sha[:12]))
    try:                                                 # visibility only; the record above is the evidence
        fm.write(state, project, "comment", {"number": number, "body": (comment + "\n\n" if comment else "") + note},
                 reviewer, http=http)
    except fm.ManageError:
        pass
    return {"project": project, "number": number, "reviewed": True, "head_sha": data["head_sha"],
            "base": data["base"], "base_sha": base_sha, "author": data["author"],
            "valid_hours": REVIEW_VALID_SECONDS // 3600}


# -- reviewed merge (GREEN for either assistant of the pair) ------------------------------------------------------------
def merge_reviewed(state, project, number, client, *, is_member, http=None, clock=time.time):
    """Merge only if a different assistant's current review matches the live pull request exactly. ``is_member(name)``
    is the installer's project membership check (author and reviewer must both still work on this project)."""
    with _locked(state, project):
        author, rv = author_record(state, project, number), review_record(state, project, number)
        if author is None:
            raise _owner("pull_request_was_not_opened_through_stynpilot")
        if rv is None:
            raise _owner("no_review_from_the_other_assistant")
        if rv["author"] != author["author"] or rv["reviewer"] == author["author"]:
            raise _owner("review_is_not_independent")
        if client not in (author["author"], rv["reviewer"]):
            raise _owner("only_the_author_or_reviewer_may_merge")
        for name in (author["author"], rv["reviewer"]):
            if not is_member(name):
                raise _owner("author_or_reviewer_no_longer_on_this_project")
        if not 0 <= clock() - rv["reviewed_at"] <= REVIEW_VALID_SECONDS:
            raise _owner("review_expired")
        bound = binding(state, project, http=http)
        if (rv["url"], rv["repository_id"]) != (bound["url"], bound["repository_id"]) or (
                author["url"], author["repository_id"]) != (bound["url"], bound["repository_id"]):
            raise _owner("repository_changed_since_the_review")
        live = _pull(state, project, number, http)
        if live["state"] != "open" or live["merged"]:
            raise ReviewError("pull_request_not_open")
        if (live["head"], live["head_sha"], live["base"]) != (rv["head"], rv["head_sha"], rv["base"]):
            raise _owner("pull_request_changed_since_the_review")
        _eligible_target(project, live["base"], bound)
        base_sha, protected = _branch(state, project, live["base"], http)
        if protected is not False:
            raise _owner("target_branch_is_protected_or_unknown")
        if base_sha != rv["base_sha"]:
            raise _owner("target_branch_moved_since_the_review")
        if live["mergeable"] is not True:
            raise ReviewError("pull_request_not_mergeable_cleanly")
        try:
            fm._call(state, project, "POST", "/pulls/%d/merge" % number,
                     {"Do": "merge", "head_commit_id": rv["head_sha"], "delete_branch_after_merge": False},
                     http=http, ok=(200, 204))
        except fm.ManageError as error:
            raise ReviewError(error.code) from None
        after = _pull(state, project, number, http)
        if not after["merged"]:
            raise ReviewError("merge_unverified")
        parents = None
        if type(after["merge_commit"]) is str and _SHA.fullmatch(after["merge_commit"]):
            try:
                commit = fm._call(state, project, "GET", "/git/commits/%s" % after["merge_commit"], http=http)
                parents = [p.get("sha") for p in (commit or {}).get("parents") or []]
            except fm.ManageError:
                parents = None
        try:
            (_folder(state) / _name("review", project, number)).unlink()       # one review, one merge
        except FileNotFoundError:
            pass
    return {"project": project, "number": number, "merged": True, "merge_commit": after["merge_commit"],
            "base": rv["base"], "head_sha": rv["head_sha"], "author": author["author"], "reviewer": rv["reviewer"],
            # The target cannot be pinned inside Forgejo's merge call; this proves (or not) it had not moved.
            "base_was_the_reviewed_commit": None if parents is None else bool(parents and parents[0] == rv["base_sha"])}
