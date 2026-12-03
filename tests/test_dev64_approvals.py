"""Dev64-F: fewer routine owner approvals (owner decision 2026-12-03, board dev64-owner-approvals-decision).

GREEN now: pausing automation (resume stays owner-only), removing a Forgejo mirror setting of one's project,
removing a publishing destination the caller registered itself (never this computer's own Forgejo), and merging a
pull request into a work/ or test/ integration branch on the OTHER assistant's installer-recorded review.
"""
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from stynpilot.broker import forgejo_review as fr, publishing  # noqa: E402

TOKEN = "c" * 40
HEAD, BASE, NEWER = "a" * 40, "b" * 40, "d" * 40
URL = "http://127.0.0.1:3000/coty/stynpilot.git"


class Forgejo:
    """Just enough of Forgejo's API for reviewed merges."""

    def __init__(self):
        self.calls, self.repo = [], {"id": 7, "private": True, "default_branch": "main", "full_name": "coty/stynpilot"}
        self.branches = {"main": [BASE, True], "work/dev64": [BASE, False], "release/1": [BASE, False]}
        self.pulls = {}

    def open(self, head="work/claude-x", base="work/dev64"):
        n = 1 + len(self.pulls)
        self.pulls[n] = {"number": n, "title": "T", "state": "open", "merged": False, "mergeable": True,
                         "head": {"ref": head, "sha": HEAD}, "base": {"ref": base}}
        return {"number": n, "head": head, "base": base}

    def __call__(self, method, path, token, body=None, content_type=None, max_bytes=2_000_000):
        assert token == TOKEN and path.startswith("/api/v1/repos/coty/stynpilot")
        rest = path[len("/api/v1/repos/coty/stynpilot"):]
        self.calls.append((method, rest, json.loads(body) if body else None))
        js = lambda obj, status=200: (status, json.dumps(obj).encode())
        if rest == "":
            return js(self.repo)
        m = re.fullmatch(r"/branches/(.+)", rest)
        if m:
            b = self.branches.get(m.group(1))
            return js({"name": m.group(1), "commit": {"id": b[0]}, "protected": b[1]}) if b else (404, b"{}")
        if rest == "/pulls" and method == "POST":
            data = json.loads(body)
            pr = self.open(data["head"], data["base"])
            return js(dict(self.pulls[pr["number"]], title=data["title"]), 201)
        m = re.fullmatch(r"/pulls/(\d+)", rest)
        if m:
            return js(self.pulls[int(m.group(1))])
        m = re.fullmatch(r"/pulls/(\d+)/merge", rest)
        if m and method == "POST":
            p = self.pulls[int(m.group(1))]
            p.update(merged=True, state="closed", merge_commit_sha="e" * 40)
            self.branches[p["base"]["ref"]][0] = "e" * 40
            return 200, b""
        m = re.fullmatch(r"/git/commits/([0-9a-f]{40})", rest)
        if m:
            return js({"sha": m.group(1), "parents": [{"sha": BASE}, {"sha": HEAD}]})
        m = re.fullmatch(r"/issues/(\d+)/comments", rest)
        if m and method == "POST":
            return js({"id": 9}, 201)
        return 404, b"{}"


class Base(unittest.TestCase):
    def setUp(self):
        self.state = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.state)
        publishing.save(self.state, {"client": "claude", "project": "stynpilot", "destination": "local",
                                     "provider": "forgejo-local", "url": URL, "routine": False, "days": 30}, TOKEN)
        self.forgejo = Forgejo()
        self.members = {"claude", "chatgpt"}

    def opened(self, author="claude", **kw):
        pr = self.forgejo.open(**kw)
        self.assertTrue(fr.record_opened(self.state, "stynpilot", pr, author, http=self.forgejo))
        return pr["number"]

    def review(self, n, reviewer="chatgpt"):
        return fr.review(self.state, "stynpilot", n, reviewer, head_sha=HEAD, base_sha=BASE, http=self.forgejo)

    def merge(self, n, client="claude", **kw):
        return fr.merge_reviewed(self.state, "stynpilot", n, client, is_member=lambda c: c in self.members,
                                 http=self.forgejo, **kw)

    def posts(self):
        return [c for c in self.forgejo.calls if c[0] == "POST" and c[1].endswith("/merge")]


class ReviewedMergeTests(Base):
    def test_other_assistants_review_merges_exactly_the_reviewed_commit(self):
        n = self.opened()
        got = self.review(n)
        self.assertEqual((got["head_sha"], got["base_sha"], got["author"]), (HEAD, BASE, "claude"))
        done = self.merge(n)
        self.assertTrue(done["merged"])
        self.assertTrue(done["base_was_the_reviewed_commit"])
        (post,) = self.posts()
        self.assertEqual(post[2], {"Do": "merge", "head_commit_id": HEAD, "delete_branch_after_merge": False})
        self.assertIsNone(fr.review_record(self.state, "stynpilot", n))       # one review, one merge

    def test_review_never_records_uninspected_commits(self):
        n = self.opened()
        for head, base in ((NEWER, BASE), (HEAD, NEWER)):
            with self.subTest(head=head, base=base), self.assertRaisesRegex(fr.ReviewError, "reviewed_commits_changed"):
                fr.review(self.state, "stynpilot", n, "chatgpt", head_sha=head, base_sha=base, http=self.forgejo)
            self.assertIsNone(fr.review_record(self.state, "stynpilot", n))
        self.assertEqual(self.posts(), [])

    def test_no_self_review_and_no_forged_author(self):
        n = self.opened()
        with self.assertRaisesRegex(fr.ReviewError, "cannot_review_its_own"):
            self.review(n, "claude")
        self.assertFalse(fr.record_opened(self.state, "stynpilot", {"number": n, "head": "work/claude-x"}, "chatgpt",
                                          http=self.forgejo))                 # first author record is never rewritten
        self.assertEqual(fr.author_record(self.state, "stynpilot", n)["author"], "claude")

    def test_pull_requests_not_opened_through_stynpilot_need_the_owner(self):
        n = self.forgejo.open()["number"]
        with self.assertRaisesRegex(fr.ReviewError, "merge_needs_owner_approval:pull_request_was_not_opened"):
            self.review(n)
        with self.assertRaisesRegex(fr.ReviewError, "merge_needs_owner_approval"):
            self.merge(n)

    def test_targets_that_keep_the_owners_fingerprint(self):
        for base in ("main", "release/1"):
            with self.subTest(base=base):
                n = self.opened(base=base)
                with self.assertRaisesRegex(fr.ReviewError, "merge_needs_owner_approval:target_is_not_a_work_or_test_branch"):
                    self.review(n)
        self.forgejo.repo["default_branch"] = "work/dev64"
        n = self.opened()
        with self.assertRaisesRegex(fr.ReviewError, "target_is_the_default_branch"):
            self.review(n)
        self.forgejo.repo["default_branch"] = "main"
        self.forgejo.branches["work/dev64"][1] = True
        with self.assertRaisesRegex(fr.ReviewError, "protected"):
            self.review(n)
        self.assertEqual(self.posts(), [])

    def test_deckplay_is_never_eligible(self):
        with self.assertRaisesRegex(fr.ReviewError, "deckplay_is_owner_only"):
            fr._eligible_target("deckplay-hq", "work/x", {"default_branch": "main"})
        self.assertFalse(fr.record_opened(self.state, "deckplay-hq", {"number": 1, "head": "work/x"}, "claude",
                                          http=self.forgejo))

    def test_any_change_after_the_review_falls_back_to_the_owner(self):
        cases = (
            (lambda: self.forgejo.pulls[1]["head"].update(sha=NEWER), "pull_request_changed_since_the_review"),
            (lambda: self.forgejo.pulls[1]["base"].update(ref="work/other"), "pull_request_changed_since_the_review"),
            (lambda: self.forgejo.branches["work/dev64"].__setitem__(0, NEWER), "target_branch_moved_since_the_review"),
            (lambda: self.forgejo.branches["work/dev64"].__setitem__(1, True), "protected"),
            (lambda: self.forgejo.repo.update(id=8), "repository_changed_since_the_review"),
            (lambda: self.forgejo.repo.update(private=False), "local_repository_is_not_private"),
            (lambda: self.members.discard("chatgpt"), "no_longer_on_this_project"),
        )
        for change, code in cases:
            with self.subTest(code=code):
                self.setUp()
                self.forgejo.branches["work/other"] = [BASE, False]
                n = self.opened()
                self.review(n)
                change()
                with self.assertRaisesRegex(fr.ReviewError, code):
                    self.merge(n)
                self.assertEqual(self.posts(), [])

    def test_review_expires_and_only_the_pair_may_merge(self):
        n = self.opened()
        self.review(n)
        with self.assertRaisesRegex(fr.ReviewError, "only_the_author_or_reviewer"):
            self.merge(n, "gemini")
        with self.assertRaisesRegex(fr.ReviewError, "review_expired"):
            self.merge(n, clock=lambda: time.time() + fr.REVIEW_VALID_SECONDS + 5)
        self.assertTrue(self.merge(n, "chatgpt")["merged"])

    def test_unmergeable_is_refused_without_owner_hint(self):
        n = self.opened()
        self.review(n)
        self.forgejo.pulls[n]["mergeable"] = False
        with self.assertRaisesRegex(fr.ReviewError, "^pull_request_not_mergeable_cleanly$"):
            self.merge(n)


try:
    import test_dev62_publishing as t62
except ImportError:          # pragma: no cover
    t62 = None


@unittest.skipIf(t62 is None, "executor fixtures unavailable")
class ExecutorTests(t62.ExecutorFlowTests if t62 else unittest.TestCase):
    def setUp(self):
        super().setUp()
        from stynpilot.broker import release_local
        self.jobs.workspace_allowed.side_effect = lambda path, client: client in ("claude", "chatgpt")
        publishing.save(self.state, {"client": "claude", "project": "stynpilot", "destination": "local",
                                     "provider": "forgejo-local", "url": URL, "routine": False, "days": 30}, TOKEN)
        self.forgejo = Forgejo()
        p = patch.object(release_local, "loopback_http", self.forgejo)
        p.start()
        self.addCleanup(p.stop)

    def call(self, call, **args):
        return self.service.handle({"op": "runner", "call": call, "args": args})

    def test_open_review_merge_through_the_installer(self):
        self.forgejo.branches["work/claude-x"] = [HEAD, False]
        opened = self.call("forgejo_write", client="claude", project="stynpilot", what="open_pull",
                           args={"head": "work/claude-x", "base": "work/dev64", "title": "X"})
        self.assertTrue(opened["ok"], opened)
        self.assertTrue(opened["result"]["recorded_author"], opened)
        n = opened["result"]["opened"]["number"]
        self.assertIn("cannot_review_its_own", str(self.call("forgejo_review", client="claude", project="stynpilot",
                                                             number=n, head_sha=HEAD, base_sha=BASE, comment="")))
        self.assertTrue(self.call("forgejo_review", client="chatgpt", project="stynpilot", number=n,
                                  head_sha=HEAD, base_sha=BASE, comment="Looks right")["ok"])
        done = self.call("forgejo_merge_reviewed", client="claude", project="stynpilot", number=n)
        self.assertTrue(done["ok"] and done["result"]["merged"], done)

    def test_pause_is_green_resume_is_not(self):
        got = self.call("automation_pause_now", client="claude")
        self.assertTrue(got["ok"] and got["result"]["paused"], got)
        self.assertTrue(self.call("automation_pause_now", client="claude")["result"]["already_paused"])
        status = self.service.handle({"op": "runner", "call": "automation_status", "args": {}})["result"]
        self.assertTrue(status["paused"])
        self.assertEqual(status["history"][0]["approval"], "green-pause:claude")
        self.assertFalse(self.call("automation_pause_now", client="claude", mode="resume")["ok"])

    def test_own_destination_removal_only(self):
        self.register()                                   # shop.github, registered by claude
        self.assertIn("needs_owner_approval", str(self.call("publish_destination_remove_own", client="chatgpt",
                                                            project="shop", destination="github")))
        self.assertIn("needs_owner_approval", str(self.call("publish_destination_remove_own", client="claude",
                                                            project="stynpilot", destination="local")))
        done = self.call("publish_destination_remove_own", client="claude", project="shop", destination="github")
        self.assertTrue(done["ok"] and done["result"]["removed"], done)
        self.assertIsNone(publishing.record(self.state, "shop", "github"))
        self.assertIsNotNone(publishing.record(self.state, "stynpilot", "local"))

    def test_mirror_removal_members_only(self):
        from stynpilot.broker import forgejo_mirrors
        self.jobs.workspace_allowed.side_effect = lambda path, client: client == "claude"
        self.assertIn("not_a_member", str(self.call("forgejo_mirror_remove_now", client="chatgpt",
                                                    project="stynpilot", target="github")))
        with patch.object(forgejo_mirrors, "remove", return_value={"removed": True}) as removed:
            got = self.call("forgejo_mirror_remove_now", client="claude", project="stynpilot", target="github")
        self.assertTrue(got["ok"], got)
        removed.assert_called_once_with(self.state, "stynpilot", "github")


def _only_own(cls):
    for klass in cls.__mro__[1:]:
        for name in vars(klass):
            if name.startswith("test") and name not in vars(cls):
                setattr(cls, name, None)
    return cls


if t62 is not None:
    _only_own(ExecutorTests)


if __name__ == "__main__":
    unittest.main()
