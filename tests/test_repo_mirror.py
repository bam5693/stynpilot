"""Dev40: GitHub -> GitLab -> Pi mirroring is creation/fast-forward only, exact and atomic (local bare repositories)."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import repo_git, repo_mirror
from stynpilot.repo_mirror import ZERO, MirrorError


class MirrorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        flag = patch.object(repo_mirror, "ALLOW_FILE", True)
        flag.start()
        self.addCleanup(flag.stop)
        self.work = self.root / "work"
        self.git(None, "init", "-q", "-b", "main", "--template=", str(self.work))
        self.base = self.commit("base")
        self.urls = {}
        for name in ("github", "gitlab", "pi"):
            path = self.root / (name + ".git")
            self.git(None, "init", "-q", "--bare", "--template=", str(path))
            self.urls[name] = str(path)
            self.git(path, "config", "receive.advertisePushOptions", "true")      # as GitLab does (ci.skip)
        self.git(self.work, "push", "-q", self.urls["github"], "main", "main:refs/heads/test/staging")

    def git(self, folder, *args):
        cwd = str(folder) if folder else str(self.root)
        return subprocess.check_output(["/usr/bin/git", "-c", "user.name=F", "-c", "user.email=f@example.invalid",
                                        "-c", "protocol.file.allow=always", *args], cwd=cwd, env=repo_git._ENV,
                                       stderr=subprocess.DEVNULL, text=True).strip()

    def commit(self, text):
        (self.work / "f.txt").write_text(text)
        self.git(self.work, "add", "f.txt")
        self.git(self.work, "commit", "-qm", text)
        return self.git(self.work, "rev-parse", "HEAD")

    def heads(self, name):
        out = self.git(None, "ls-remote", "--refs", self.urls[name])
        return {ref: oid for oid, ref in (line.split("\t") for line in out.splitlines())}

    def test_plan_then_sync_creates_and_fast_forwards_and_never_forces(self):
        self.git(self.work, "push", "-q", self.urls["gitlab"], "main")             # gitlab main behind? equal now
        new = self.commit("new on github")
        self.git(self.work, "push", "-q", self.urls["github"], "main")
        self.git(self.work, "checkout", "-q", "-b", "other", self.base)
        diverged = self.commit("gitlab-only recovery work")
        self.git(self.work, "push", "-q", self.urls["pi"], "other:refs/heads/main")  # pi main diverged
        planned = repo_mirror.plan(self.urls, {})
        self.assertEqual(planned["source"], {"refs/heads/main": new, "refs/heads/test/staging": self.base})
        gitlab, pi = planned["destinations"]["gitlab"], planned["destinations"]["pi"]
        self.assertEqual(gitlab["updates"], {"refs/heads/main": self.base, "refs/heads/test/staging": ZERO})
        self.assertEqual(pi["updates"], {"refs/heads/test/staging": ZERO})
        self.assertEqual(pi["diverged"], ["refs/heads/main"])
        done = repo_mirror.sync(self.urls, {}, planned["source"],
                                {"gitlab": gitlab["updates"], "pi": pi["updates"]})
        self.assertEqual(done, {"gitlab": "pushed", "pi": "pushed"})
        self.assertEqual(self.heads("gitlab"), planned["source"])
        self.assertEqual(self.heads("pi"), {"refs/heads/main": diverged, "refs/heads/test/staging": self.base})
        again = repo_mirror.sync(self.urls, {}, planned["source"], {"gitlab": gitlab["updates"]})
        self.assertEqual(again, {"gitlab": "already"})

    def test_a_changed_source_or_destination_refuses_and_pushes_nothing(self):
        planned = repo_mirror.plan(self.urls, {})
        updates = planned["destinations"]["gitlab"]["updates"]
        self.commit("moved after approval")
        self.git(self.work, "push", "-q", self.urls["github"], "main")
        with self.assertRaisesRegex(MirrorError, "mirror_source_changed"):
            repo_mirror.sync(self.urls, {}, planned["source"], {"gitlab": updates})
        self.assertEqual(self.heads("gitlab"), {})
        planned = repo_mirror.plan(self.urls, {})
        self.git(self.work, "push", "-q", self.urls["gitlab"], f"{self.base}:refs/heads/main")
        with self.assertRaisesRegex(MirrorError, "mirror_destination_changed"):
            repo_mirror.sync(self.urls, {}, planned["source"], {"gitlab": planned["destinations"]["gitlab"]["updates"]})
        self.assertNotIn("refs/heads/test/staging", self.heads("gitlab"))   # atomic: nothing else was pushed

    def test_rejects_malformed_requests_and_destinations(self):
        for refs, expected in (({}, {"gitlab": {}}), ({"refs/heads/main": ZERO}, {"gitlab": {}}),
                               ({"refs/heads/../x": "a" * 40}, {"gitlab": {}}),
                               ({"refs/heads/main": "a" * 40}, {"github": {"refs/heads/main": ZERO}}),
                               ({"refs/heads/main": "a" * 40}, {"gitlab": {"refs/heads/other": ZERO}})):
            with self.subTest(refs=refs), self.assertRaises(MirrorError):
                repo_mirror.sync(self.urls, {}, refs, expected)
        for url in ("http://pi.example/a/b.git", "https://pi.example/a/b", "file:///x/y.git",
                    "https://pi.example/--upload-pack=x/b.git", "https://-x.example/a/b.git"):
            with self.subTest(url=url), self.assertRaises(MirrorError):
                repo_mirror.remotes(url)
        self.assertEqual(repo_mirror.remotes("https://pi.tail4bc147.ts.net:3000/deckplay/deckplay-hq.git")["pi"],
                         "https://pi.tail4bc147.ts.net:3000/deckplay/deckplay-hq.git")


if __name__ == "__main__":
    unittest.main()


class InstallerMirrorTests(unittest.TestCase):
    """The installer binds the approved refs, old values, publisher generation and Pi URL; passkey only."""
    def setUp(self):
        import os
        from unittest.mock import Mock
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        jobs = Mock(projects_dir=str(self.root / "projects"))
        jobs.workspace_authority.return_value = {"revision": "0" * 64, "clients": ["assistant"]}
        jobs.reconcile.return_value = None
        self.executor = Executor(state_dir=self.root, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock(), jobs=jobs)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.executor.repositories = Mock()
        self.executor.repositories.service_status.return_value = {"configured": True, "generation": "9" * 64}
        self.executor.repositories.publisher_credential.return_value = "glpat-" + "F" * 20
        self.service = BrokerService(socket_path=self.root / "socket", executor=self.executor, allowed_uid=1)
        for target, value in (("stynpilot.broker.repo_push.Transport.ready", True),):
            p = patch(target, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        self.calls = []
        (self.root / "repository-github-deckplay-token").write_text("github_pat_" + "D" * 30 + "\n")

        def mirror(transport, request, files):
            self.calls.append((request, dict(files)))
            for path in files.values():
                self.assertTrue(Path(path).exists())
            if request["mode"] == "plan":
                return {"ok": True, "source": {"refs/heads/main": "a" * 40},
                        "destinations": {"gitlab": {"updates": {"refs/heads/main": ZERO}, "in_sync": 0,
                                                    "diverged": [], "destination_only": 0}}}
            return {"ok": True, "destinations": {"gitlab": "pushed"}}
        p = patch("stynpilot.broker.repo_push.Transport.mirror", mirror)
        p.start()
        self.addCleanup(p.stop)

    def payload(self, **change):
        from datetime import datetime, timedelta, timezone
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "repository_mirror_sync", "name": "deckplay-hq", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": "assistant", "repository": "deckplay-hq",
                "refs": {"refs/heads/main": "a" * 40}, "expected": {"gitlab": {"refs/heads/main": ZERO}},
                "generation": "9" * 64, "pi_url": None, "expires_at": expires, **change}

    def approve(self, payload, passkey=True):
        import os
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "fixture"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_plan_is_read_only_and_sync_needs_the_exact_passkey_approval(self):
        planned = self.service.handle({"op": "runner", "call": "mirror_plan", "args": {"client": "assistant"}})
        self.assertTrue(planned["ok"], planned)
        self.assertEqual(planned["result"]["generation"], "9" * 64)
        self.assertFalse(self.service.handle({"op": "runner", "call": "mirror_plan", "args": {"client": "other"}})["ok"])
        for bad in (self.payload(generation="8" * 64), self.payload(expected={"github": {"refs/heads/main": ZERO}}),
                    self.payload(refs={"refs/heads/main": "a" * 40, "refs/heads/x": "b" * 40}),
                    self.payload(pi_url="https://pi.example.ts.net/a/b.git"), self.payload(client="other"),
                    self.payload(expected={"gitlab": {"refs/heads/main": "nope"}}), self.payload(extra=1)):
            self.assertFalse(self.approve(bad)["ok"], bad)
        self.assertEqual(self.approve(self.payload(), passkey=False)["error"], "mirror_requires_passkey")
        self.assertEqual([c[0]["mode"] for c in self.calls], ["plan"])
        answer = self.approve(self.payload())
        self.assertTrue(answer["result"]["ok"], answer)
        self.assertIn("never a forced update", " ".join(answer["summary"]))
        request, files = self.calls[-1]
        self.assertEqual((request["mode"], request["expected"]), ("sync", {"gitlab": {"refs/heads/main": ZERO}}))
        self.assertEqual(set(files), {"github", "gitlab"})
        self.assertFalse(any(Path(p).exists() for n, p in files.items() if n == "gitlab"))   # temporary token removed
        self.assertFalse(self.approve(self.payload()).get("ok"))

    def test_pi_destination_registration_is_a_phone_typed_token(self):
        from datetime import datetime, timedelta, timezone
        from stynpilot.broker import mirror
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        url = "https://deckplayhq.tail4bc147.ts.net:3443/owner/deckplay-hq.git"
        payload = {"kind": "runner", "action": "mirror_destination", "name": "pi", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "assistant", "url": url, "expires_at": expires}
        for bad_url in ("http://pi/a/b.git", "https://pi.example/a/b"):
            self.assertFalse(self.service.handle({"op": "challenge", "payload": {**payload, "url": bad_url},
                                                  "decision": "approve"})["ok"])
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        self.assertTrue(answer["ok"], answer)
        with patch.object(self.executor, "_prove", return_value=("p1", {"kid": "fixture"})), \
                patch.object(self.executor, "_used_passkey"):
            with self.assertRaises(Exception):
                self.executor.repository_credential_install(payload, "{}", answer["challenge"]["challenge"],
                                                            "github_pat_" + "A" * 30)
            result = self.executor.repository_credential_install(payload, "{}", answer["challenge"]["challenge"], "c" * 40)
        self.assertTrue(result["ok"], result)
        self.assertEqual(mirror.pi_url(self.root), url)
        planned = self.service.handle({"op": "runner", "call": "mirror_plan", "args": {"client": "assistant"}})
        self.assertEqual(self.calls[-1][0]["pi_url"], url)
        self.assertEqual(set(self.calls[-1][1]), {"github", "gitlab", "pi"})
        self.assertTrue(planned["ok"])


class InstallerBoardEnrollmentTests(InstallerMirrorTests):
    test_plan_is_read_only_and_sync_needs_the_exact_passkey_approval = None
    test_pi_destination_registration_is_a_phone_typed_token = None

    def test_board_identity_needs_the_owners_passkey_for_exactly_that_identity(self):
        from datetime import datetime, timedelta, timezone
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "runner", "action": "board_enroll", "name": "task-board", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "claude-connector", "client_kind": "claude",
                   "client_name": "claude", "projects": ["deckplay-hq", "stynpilot"], "can_assign": False,
                   "expires_at": expires}
        for bad in ({**payload, "projects": ["stynpilot", "deckplay-hq"]}, {**payload, "client_kind": "root"},
                    {**payload, "can_assign": "yes"}, {**payload, "projects": []}, {**payload, "extra": 1}):
            self.assertFalse(self.approve(bad)["ok"], bad)
        self.assertEqual(self.approve(payload, passkey=False)["error"], "board_enrollment_requires_passkey")
        answer = self.approve(payload)
        self.assertEqual(answer["result"], {"ok": True, "action": "board_enroll", "client": "claude-connector",
                                            "state": "approved"})
        self.assertIn("grants no permission", " ".join(answer["summary"]))
        self.assertFalse(self.approve(payload).get("ok"))
