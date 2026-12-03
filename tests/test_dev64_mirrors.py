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

    def __call__(self, method, path, token, body=None, content_type=None, max_bytes=2_000_000):
        from stynpilot.broker.release_authority import AuthorityError
        self.calls.append((method, path, json.loads(body) if body else None))
        if self.down:
            raise AuthorityError("local_forgejo_unreachable")
        assert token == LOCAL_TOKEN and path.startswith("/api/v1/repos/coty/stynpilot/")
        rest = path[len("/api/v1/repos/coty/stynpilot"):]
        if rest.startswith("/push_mirrors?") and method == "GET":
            return 200, json.dumps(self.mirrors).encode()
        if rest == "/push_mirrors" and method == "POST":
            data = json.loads(body)
            row = {"remote_name": "remote_mirror_%d" % len(self.mirrors), "remote_address": data["remote_address"],
                   "interval": data["interval"], "sync_on_commit": data["sync_on_commit"], "last_update": None,
                   "last_error": ""}
            self.mirrors.append(row)
            return 201, json.dumps(row).encode()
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
        self.down = False

    def __call__(self, target, path, token, timeout=30):
        if self.down:
            raise fm.MirrorError("mirror_target_unreachable")
        if target == "github":
            name = path[len("/repos/"):]
            if name not in self.repos:
                return 404, None
            private, push = self.repos[name]
            return 200, {"full_name": name, "private": private, "visibility": "private" if private else "public",
                         "permissions": {"push": push}}
        name = path[len("/api/v4/projects/"):].replace("%2F", "/")
        if name not in self.repos:
            return 404, None
        private, push = self.repos[name]
        return 200, {"path_with_namespace": name, "visibility": "private" if private else "public",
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
            p.update(url=url, interval_hours=hours)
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
                             ({"name": "other.github"}, "request_invalid"), ({"extra": 1}, "request_invalid")):
            with self.subTest(change=change), self.assertRaisesRegex(fm.MirrorError, code):
                fm.check(dict(self.payload(), **change))

    def test_phone_text(self):
        text = "\n".join(render_summary(self.payload()))
        for needle in ("automatic private copy of project stynpilot on github", GH_URL, "every 8 hours", "PRIVATE",
                       "stops automatically", "Nothing is ever deleted on this computer"):
            self.assertIn(needle, text)
        self.assertIn("is not deleted", "\n".join(render_summary(self.payload(action=fm.REMOVE))))


class AddTests(Base):
    def test_a_private_target_gets_a_forgejo_push_mirror(self):
        done = self.add()
        self.assertEqual((done["remote_name"], done["private_verified"]), ("remote_mirror_0", True))
        (method, path, body), = [c for c in self.forgejo.calls if c[0] == "POST"]
        self.assertEqual(body, {"remote_address": GH_URL, "remote_username": "x-access-token", "remote_password": GH_TOKEN,
                                "interval": "8h0m0s", "sync_on_commit": True})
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
        self.assertEqual((row["private"], row["mirror"], row["interval"]), (True, "present", "8h0m0s"))
        self.assertNotIn("token", json.dumps(row))
        self.assertTrue(fm.sync_now(self.state, "stynpilot", "github", api=self.api, http=self.forgejo)["sync_requested"])

    def test_a_target_that_turned_public_loses_its_mirror_at_once(self):
        self.add()
        self.api.repos["bam5693/stynpilot-copy"] = [False, True]
        (row,) = fm.status(self.state, api=self.api, http=self.forgejo)
        self.assertEqual((row["private"], row["mirror"]), (False, "removed_target_became_public"))
        self.assertEqual(self.forgejo.mirrors, [])
        self.assertIsNone(fm.record(self.state, "stynpilot", "github"))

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
        self.assertEqual(row["private"], "unknown")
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
            p.update(url=GH_URL, interval_hours=8)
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
