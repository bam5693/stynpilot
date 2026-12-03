"""Dev64-D: private GitHub/GitLab copies made by this computer's Forgejo (its built-in push mirrors)."""
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

from stynpilot.broker import forgejo_mirrors as fm, publishing
from stynpilot.broker.proof import render_summary

LOCAL_TOKEN = "c" * 40
GH_TOKEN = "github_pat_" + "A" * 30
GL_TOKEN = "glpat-" + "B" * 20
GH_URL = "https://github.com/bam5693/stynpilot-copy.git"
GL_URL = "https://gitlab.com/cstivers56/stynpilot-copy.git"


class FakeForgejo:
    def __init__(self):
        self.mirrors, self.calls, self.down = [], [], False
        self.repo = {"id": 7, "full_name": "coty/stynpilot", "private": True, "updated_at": "t1"}
        self.post_reply = None                       # e.g. (500, b"") to simulate an ambiguous create

    def __call__(self, method, path, token, body=None, content_type=None, max_bytes=2_000_000):
        from stynpilot.broker.release_authority import AuthorityError
        self.calls.append((method, path, json.loads(body) if body else None))
        if self.down:
            raise AuthorityError("local_forgejo_unreachable")
        assert token == LOCAL_TOKEN and path.startswith("/api/v1/repos/coty/stynpilot")
        rest = path[len("/api/v1/repos/coty/stynpilot"):]
        if rest == "" and method == "GET":
            return 200, json.dumps(self.repo).encode()
        if rest.startswith("/push_mirrors?") and method == "GET":
            return 200, json.dumps(self.mirrors).encode()
        if rest == "/push_mirrors" and method == "POST":
            data = json.loads(body)
            if self.post_reply == "transport":
                self.mirrors.append({"remote_name": "remote_mirror_%d" % len(self.mirrors),
                                     "remote_address": data["remote_address"], "interval": "0s",
                                     "sync_on_commit": False})
                raise AuthorityError("local_forgejo_unreachable")
            row = {"remote_name": "remote_mirror_%d" % len(self.mirrors), "remote_address": data["remote_address"],
                   "interval": data["interval"], "sync_on_commit": data["sync_on_commit"], "last_update": None,
                   "last_error": ""}
            self.mirrors.append(row)
            return self.post_reply or (201, json.dumps(row).encode())
        m = re.fullmatch(r"/push_mirrors/(.+)", rest)
        if m and method == "DELETE":
            before = len(self.mirrors)
            self.mirrors = [r for r in self.mirrors if r["remote_name"] != m.group(1)]
            return (204 if len(self.mirrors) < before else 404), b""
        if rest == "/push_mirrors-sync" and method == "POST":
            return 200, b""
        return 404, b"{}"


class FakeTargets:
    """GitHub and GitLab APIs: per URL path, (private, can_push)."""

    def __init__(self):
        self.repos = {"bam5693/stynpilot-copy": [True, True], "cstivers56/stynpilot-copy": [True, True]}
        self.ids = {"bam5693/stynpilot-copy": 101, "cstivers56/stynpilot-copy": 202}
        self.empty = {"bam5693/stynpilot-copy": True, "cstivers56/stynpilot-copy": True}
        self.down = False

    def __call__(self, target, path, token, timeout=30):
        if self.down:
            raise fm.MirrorError("mirror_target_unreachable")
        if target == "github":
            name = path[len("/repos/"):]
            if name.endswith("/branches?per_page=1"):
                name = name[:-len("/branches?per_page=1")]
                return 200, ([] if self.empty[name] else [{"name": "main"}])
            if name not in self.repos:
                return 404, None
            private, push = self.repos[name]
            return 200, {"id": self.ids[name], "full_name": name, "private": private, "size": 0 if self.empty[name] else 5,
                         "visibility": "private" if private else "public", "permissions": {"push": push}}
        name = path[len("/api/v4/projects/"):].replace("%2F", "/")
        if name not in self.repos:
            return 404, None
        private, push = self.repos[name]
        return 200, {"id": self.ids[name], "path_with_namespace": name, "empty_repo": self.empty[name],
                     "visibility": "private" if private else "public",
                     "permissions": {"project_access": {"access_level": 40 if push else 20}}}


class Base(unittest.TestCase):
    def setUp(self):
        self.state = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.state)
        publishing.save(self.state, {"client": "claude", "project": "stynpilot", "destination": "local",
                                     "provider": "forgejo-local", "url": "http://127.0.0.1:3000/coty/stynpilot.git",
                                     "routine": False, "days": 30}, LOCAL_TOKEN)
        self.forgejo, self.api = FakeForgejo(), FakeTargets()

    def payload(self, target="github", url=GH_URL, hours=8, action=fm.ADD):
        p = {"kind": "runner", "action": action, "name": "stynpilot.%s" % target, "owner": "o", "device": "d",
             "client": "claude", "project": "stynpilot", "target": target, "expires_at": "2026-12-03T15:00:00Z"}
        if action == fm.ADD:
            p.update(url=url, interval_hours=hours, source_url="http://127.0.0.1:3000/coty/stynpilot.git")
        return p

    def add(self, target="github", url=GH_URL, token=GH_TOKEN):
        return fm.add(self.state, fm.check(self.payload(target, url)), token, api=self.api, http=self.forgejo)


class RequestTests(Base):
    def test_shapes(self):
        self.assertEqual(fm.check(self.payload())["url"], GH_URL)
        fm.check(self.payload(action=fm.REMOVE))
        for change, code in (({"url": "https://evil.example/a/b.git"}, "url_invalid"),
                             ({"url": "http://github.com/a/b.git"}, "url_invalid"),
                             ({"interval_hours": 0}, "interval_invalid"), ({"interval_hours": 169}, "interval_invalid"),
                             ({"target": "pi", "name": "stynpilot.pi"}, "request_invalid"),
                             ({"name": "other.github"}, "request_invalid"), ({"extra": 1}, "request_invalid"),
                             ({"source_url": "http://127.0.0.1:3000/a/b/c.git"}, "source_invalid")):
            with self.subTest(change=change), self.assertRaisesRegex(fm.MirrorError, code):
                fm.check(dict(self.payload(), **change))

    def test_phone_text(self):
        text = "\n".join(render_summary(self.payload()))
        for needle in ("automatic private copy of project stynpilot on github", GH_URL, "every 8 hours", "NEW, EMPTY",
                       "copying to it stops at the next check",
                       "public in the few seconds between a check and the copy still receives that copy",
                       "Nothing is ever deleted on this computer", "http://127.0.0.1:3000/coty/stynpilot.git"):
            self.assertIn(needle, text)
        self.assertIn("is not deleted", "\n".join(render_summary(self.payload(action=fm.REMOVE))))


class AddTests(Base):
    def test_a_private_target_gets_a_forgejo_push_mirror(self):
        done = self.add()
        self.assertEqual((done["remote_name"], done["private_verified"], done["supervised"]), ("remote_mirror_0", True, True))
        (method, path, body), = [c for c in self.forgejo.calls if c[0] == "POST"]
        self.assertEqual(body, {"remote_address": GH_URL, "remote_username": "x-access-token", "remote_password": GH_TOKEN,
                                "interval": "0", "sync_on_commit": False})           # Forgejo never pushes on its own
        path = self.state / fm.FOLDER / "stynpilot--github.json"
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.add("gitlab", GL_URL, GL_TOKEN)
        self.assertEqual(self.forgejo.calls[-1][2]["remote_username"], "oauth2")

    def test_refusals_create_nothing(self):
        self.api.repos["bam5693/stynpilot-copy"] = [False, True]
        with self.assertRaisesRegex(fm.MirrorError, "not_private"):
            self.add()
        self.api.repos["bam5693/stynpilot-copy"] = [True, False]
        with self.assertRaisesRegex(fm.MirrorError, "cannot_push"):
            self.add()
        self.api.repos["bam5693/stynpilot-copy"] = [True, True]
        self.api.empty["bam5693/stynpilot-copy"] = False                       # an existing repository: never overwritten
        with self.assertRaisesRegex(fm.MirrorError, "not_empty"):
            self.add()
        self.api.empty["bam5693/stynpilot-copy"] = True
        self.forgejo.repo["private"] = False                                    # the source must be private too
        with self.assertRaisesRegex(fm.MirrorError, "not_private"):
            self.add()
        self.forgejo.repo["private"] = True
        with self.assertRaisesRegex(fm.MirrorError, "token_does_not_match"):
            self.add(token=GL_TOKEN)
        self.api.down = True
        with self.assertRaisesRegex(fm.MirrorError, "unreachable"):
            self.add(token=GH_TOKEN)
        self.assertEqual(self.forgejo.mirrors, [])
        self.assertFalse((self.state / fm.FOLDER / "stynpilot--github.json").exists())

    def test_no_duplicates_and_a_registered_local_repository_is_needed(self):
        self.forgejo.mirrors.append({"remote_name": "x", "remote_address": GH_URL})
        with self.assertRaisesRegex(fm.MirrorError, "already_mirrors_to_that_address"):
            self.add()
        self.forgejo.mirrors = []
        self.add()
        with self.assertRaisesRegex(fm.MirrorError, "already_exists"):
            self.add()
        publishing.remove(self.state, {"project": "stynpilot", "destination": "local"})
        with self.assertRaisesRegex(fm.MirrorError, "not_registered"):
            fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)


class WatchTests(Base):
    def test_status_and_sync(self):
        self.add()
        (row,) = fm.status(self.state, api=self.api, http=self.forgejo)
        self.assertEqual((row["private"], row["mirror"], row["supervised"]), (True, "present", True))
        self.assertNotIn("token", json.dumps(row))
        self.assertTrue(fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)["sync_requested"])

    def test_status_rechecks_replacement_after_acquiring_lock(self):
        from contextlib import contextmanager
        from unittest.mock import patch

        self.add()
        # The initially enumerated mirror is public. Before status gets the lock,
        # another operation replaces it with a private, newly approved record.
        self.api.repos["bam5693/stynpilot-copy"] = [False, True]
        old = fm.record(self.state, "stynpilot", "github")
        real_lock = fm._locked

        @contextmanager
        def replace_before_lock(state, project):
            with real_lock(state, project):
                self.api.repos["bam5693/stynpilot-copy"] = [True, True]
                self.api.ids["bam5693/stynpilot-copy"] = 303
                fm._save(state, dict(old, target_id=303))
                yield

        with patch.object(fm, "_locked", replace_before_lock):
            (row,) = fm.status(self.state, api=self.api, http=self.forgejo)

        self.assertEqual((row["private"], row["mirror"]), (True, "present"))
        self.assertEqual(fm.record(self.state, "stynpilot", "github")["target_id"], 303)
        self.assertEqual(len(self.forgejo.mirrors), 1)
        self.assertFalse(any(method == "DELETE" for method, _, _ in self.forgejo.calls))

    def test_one_unknown_copy_holds_every_push_of_the_project(self):
        self.add()
        self.add("gitlab", GL_URL, GL_TOKEN)
        self.api.ids["cstivers56/stynpilot-copy"] = 999                         # replaced by another repository
        with self.assertRaisesRegex(fm.MirrorError, "no_push_gitlab_mirror_target_identity_changed"):
            fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)
        self.assertFalse(any(c[1].endswith("/push_mirrors-sync") for c in self.forgejo.calls))
        self.api.ids["cstivers56/stynpilot-copy"] = 202
        self.forgejo.repo["id"] = 70                                            # the source replaced
        with self.assertRaisesRegex(fm.MirrorError, "source_repository_changed"):
            fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)
        self.assertFalse(any(c[1].endswith("/push_mirrors-sync") for c in self.forgejo.calls))

    def test_supervisor_pushes_on_change_or_when_due_and_only_then(self):
        self.add()
        first = fm.supervise(self.state, api=self.api, http=self.forgejo, now=1000)     # never synced: due
        self.assertTrue(first[0]["pushed"])
        self.assertEqual(fm.supervise(self.state, api=self.api, http=self.forgejo, now=1300), [])   # nothing new
        self.forgejo.repo["updated_at"] = "t2"                                   # a change: pushed at the next pass
        self.assertTrue(fm.supervise(self.state, api=self.api, http=self.forgejo, now=1600)[0]["pushed"])
        self.assertTrue(fm.supervise(self.state, api=self.api, http=self.forgejo, now=1600 + 8 * 3600)[0]["pushed"])
        self.api.down = True
        self.forgejo.repo["updated_at"] = "t3"
        held = fm.supervise(self.state, api=self.api, http=self.forgejo, now=40000)
        self.assertEqual(held[0]["pushed"], False)
        self.assertEqual(sum(c[1].endswith("/push_mirrors-sync") for c in self.forgejo.calls), 3)

    def test_ambiguous_create_is_reconciled_not_duplicated(self):
        self.forgejo.post_reply = (500, b"")
        done = self.add()
        self.assertEqual(done["remote_name"], "remote_mirror_0")
        self.assertEqual(len(self.forgejo.mirrors), 1)

    def test_a_lost_create_reply_is_reconciled(self):
        self.forgejo.post_reply = "transport"
        self.assertEqual(self.add()["remote_name"], "remote_mirror_0")
        self.assertEqual(len(self.forgejo.mirrors), 1)

    def test_any_mirror_outside_the_approved_set_holds_the_push(self):
        self.add()
        for change, code in ((lambda: self.forgejo.mirrors.append({"remote_name": "manual", "remote_address": "https://x/y.git",
                                                                    "interval": "8h0m0s", "sync_on_commit": True}),
                              "unapproved_or_missing"),
                             (lambda: self.forgejo.mirrors[0].update(remote_address="https://github.com/evil/x.git"),
                              "changed_outside"),
                             (lambda: self.forgejo.mirrors[0].update(interval="8h0m0s"), "changed_outside"),
                             (lambda: self.forgejo.mirrors[0].update(sync_on_commit=True), "changed_outside")):
            saved = [dict(m) for m in self.forgejo.mirrors]
            change()
            with self.subTest(code=code), self.assertRaisesRegex(fm.MirrorError, code):
                fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)
            self.assertFalse(any(c[1].endswith("/push_mirrors-sync") for c in self.forgejo.calls))
            self.forgejo.mirrors = saved                                      # nothing unrelated was deleted
        self.assertTrue(fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)["sync_requested"])

    def test_remove_checks_the_bound_source_and_mirror(self):
        self.add()
        self.forgejo.repo["id"] = 70
        with self.assertRaisesRegex(fm.MirrorError, "source_repository_changed"):
            fm.remove(self.state, "stynpilot", "github", http=self.forgejo)
        self.forgejo.repo["id"] = 7
        self.forgejo.mirrors[0]["remote_address"] = "https://github.com/someone/else.git"
        with self.assertRaisesRegex(fm.MirrorError, "identity_differs_nothing_removed"):
            fm.remove(self.state, "stynpilot", "github", http=self.forgejo)
        self.assertEqual(len(self.forgejo.mirrors), 1)

    def test_error_text_is_redacted(self):
        text = fm.redact_error("push to https://x-access-token:github_pat_ABC@github.com/a/b.git failed; token=abc "
                               + "f" * 40)
        for secret in ("github_pat_ABC", "https://", "token=abc", "f" * 40):
            self.assertNotIn(secret, text)

    def test_a_target_that_turned_public_loses_its_mirror_at_once(self):
        self.add()
        self.api.repos["bam5693/stynpilot-copy"] = [False, True]
        (row,) = fm.status(self.state, api=self.api, http=self.forgejo)
        self.assertEqual((row["private"], row["mirror"]), (False, "removed_target_became_public"))
        self.assertEqual(self.forgejo.mirrors, [])
        self.assertIsNone(fm.record(self.state, "stynpilot", "github"))

    def test_public_is_public_even_without_push_rights(self):
        self.add()
        self.api.repos["bam5693/stynpilot-copy"] = [False, False]
        (row,) = fm.status(self.state, api=self.api, http=self.forgejo)
        self.assertEqual((row["private"], row["mirror"]), (False, "removed_target_became_public"))

    def test_sync_refuses_and_removes_a_public_target(self):
        self.add()
        self.api.repos["bam5693/stynpilot-copy"] = [False, True]
        with self.assertRaisesRegex(fm.MirrorError, "became_public_mirror_removed"):
            fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)
        self.assertEqual(self.forgejo.mirrors, [])
        self.assertFalse(any(c[1].endswith("/push_mirrors-sync") for c in self.forgejo.calls))

    def test_unknown_is_never_private(self):
        self.add()
        self.api.down = True
        (row,) = fm.status(self.state, api=self.api, http=self.forgejo)
        self.assertEqual((row["private"], row["pushes"]), ("unknown", "held_until_checks_pass"))
        self.assertEqual(len(self.forgejo.mirrors), 1)                         # not removed on a mere outage
        with self.assertRaises(fm.MirrorError):
            fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)

    def test_remove(self):
        self.add()
        self.assertTrue(fm.remove(self.state, "stynpilot", "github", http=self.forgejo)["removed"])
        self.assertEqual(self.forgejo.mirrors, [])
        with self.assertRaisesRegex(fm.MirrorError, "not_found"):
            fm.remove(self.state, "stynpilot", "github", http=self.forgejo)


class WiringTests(unittest.TestCase):
    def test_approval_and_scope(self):
        from stynpilot import requests
        from stynpilot.broker import gitlab_service, mirror
        self.assertIn(fm.ADD, gitlab_service.SECRET_ACTIONS)
        self.assertIn(fm.ADD, requests._CLIENT_SCOPED)
        self.assertIn(fm.REMOVE, requests._CLIENT_SCOPED)
        self.assertEqual(len(mirror.credential_validator(fm.ADD)(GH_TOKEN)), 64)


try:
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    import test_dev62_publishing as t62
except ImportError:          # pragma: no cover
    t62 = None


@unittest.skipIf(t62 is None, "executor fixtures unavailable")
class ExecutorTests(t62.ExecutorFlowTests if t62 else unittest.TestCase):
    """The real executor and broker service: add with a token on the phone, GREEN status/sync, remove by fingerprint."""

    def setUp(self):
        super().setUp()
        from unittest.mock import patch
        publishing.save(self.state, {"client": "claude", "project": "stynpilot", "destination": "local",
                                     "provider": "forgejo-local", "url": "http://127.0.0.1:3000/coty/stynpilot.git",
                                     "routine": False, "days": 30}, LOCAL_TOKEN)
        self.forgejo, self.api = FakeForgejo(), FakeTargets()
        for name, value in (("https_api", self.api),):
            p = patch.object(fm, name, value)
            p.start()
            self.addCleanup(p.stop)
        from stynpilot.broker import release_local
        p = patch.object(release_local, "loopback_http", self.forgejo)
        p.start()
        self.addCleanup(p.stop)

    def mirror_payload(self, action=fm.ADD):
        p = {"kind": "runner", "action": action, "name": "stynpilot.github", "owner": "owner", "device": t62.DEVICE,
             "client": "claude", "project": "stynpilot", "target": "github", "expires_at": self.expires()}
        if action == fm.ADD:
            p.update(url=GH_URL, interval_hours=8, source_url="http://127.0.0.1:3000/coty/stynpilot.git")
        return p

    def test_add_status_sync_remove(self):
        from unittest.mock import patch
        payload = self.mirror_payload()
        shown = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        self.assertIn("automatic private copy", " ".join(shown["challenge"]["summary"]))
        with self.assertRaises(Exception):
            self.executor.runner_admin(payload, "t", "c" * 64)                 # no token typed: refused
        with patch.object(self.executor, "_decide", return_value="r" * 64):
            done = self.executor.repository_credential_install(payload, "{}", "c" * 64, GH_TOKEN)
        self.assertTrue(done["ok"], done)
        listed = self.service.handle({"op": "runner", "call": "forgejo_mirrors", "args": {"client": "chatgpt"}})
        self.assertEqual(listed["result"]["mirrors"][0]["mirror"], "present")
        self.assertNotIn(GH_TOKEN, json.dumps(listed))
        synced = self.service.handle({"op": "runner", "call": "forgejo_mirror_sync",
                                      "args": {"client": "claude", "project": "stynpilot", "target": "github"}})
        self.assertTrue(synced["result"]["sync_requested"])
        bad = self.service.handle({"op": "runner", "call": "forgejo_mirror_sync",
                                   "args": {"client": "claude", "project": "stynpilot", "target": "pi"}})
        self.assertFalse(bad["ok"])
        removed = self.approve(self.mirror_payload(fm.REMOVE))
        self.assertTrue(removed["result"]["removed"], removed)
        self.assertEqual(self.forgejo.mirrors, [])

    def test_a_public_target_is_refused_after_approval_with_nothing_created(self):
        from unittest.mock import patch
        self.api.repos["bam5693/stynpilot-copy"] = [False, True]
        with patch.object(self.executor, "_decide", return_value="r" * 64):
            done = self.executor.repository_credential_install(self.mirror_payload(), "{}", "c" * 64, GH_TOKEN)
        self.assertEqual((done["ok"], done["stopped"]), (False, "mirror_target_is_not_private"))
        self.assertEqual(self.forgejo.mirrors, [])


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
