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

    def _answer_with_failing_readback(self, failure, expected_keys=("gitlab",)):
        from stynpilot.broker import mirror
        planned = repo_mirror.plan(self.urls, {})
        expected = {k: planned["destinations"][k]["updates"] for k in expected_keys}
        original = repo_mirror.Git.advertised
        calls = {"n": 0}

        def advertised(git, url):
            if url == self.urls["gitlab"]:
                calls["n"] += 1
                if calls["n"] == 2:                    # the read-back right after a successful push
                    raise failure
            return original(git, url)
        with patch.object(repo_mirror.Git, "advertised", advertised):
            out = repo_mirror.answer({"mode": "sync", "refs": planned["source"], "expected": expected},
                                     self.urls, {})
        return out, mirror.outcome(out, expected)

    def test_a_failed_read_back_after_a_real_push_is_never_retryable(self):
        from stynpilot.broker import batch
        for failure in (MirrorError("mirror_remote_listing_invalid"), MirrorError("mirror_too_many_refs"),
                        OSError("injected"), ValueError("injected")):
            with self.subTest(failure=failure):
                for name in ("gitlab", "pi"):
                    self.git(None, "init", "-q", "--bare", "--template=", "--", self.urls[name] + ".tmp")
                    import shutil
                    shutil.rmtree(self.urls[name])
                    Path(self.urls[name] + ".tmp").rename(self.urls[name])
                    self.git(Path(self.urls[name]), "config", "receive.advertisePushOptions", "true")
                out, result = self._answer_with_failing_readback(failure)
                self.assertEqual(self.heads("gitlab")["refs/heads/main"], self.base)      # the push really happened
                self.assertEqual(out["pushes_started"], ["gitlab"])
                self.assertIsNone(result["changed_anything"], result)
                self.assertEqual(batch.classify(result), "unverified")

    def test_partial_success_keeps_the_first_mirrors_evidence(self):
        from stynpilot.broker import mirror
        planned = repo_mirror.plan(self.urls, {})
        expected = {k: planned["destinations"][k]["updates"] for k in ("gitlab", "pi")}
        self.git(self.work, "push", "-q", self.urls["pi"], "main:refs/heads/test/staging")   # pi changed meanwhile
        self.commit("pi-only")
        self.git(self.work, "push", "-q", "-f", self.urls["pi"], "main:refs/heads/main")
        out = repo_mirror.answer({"mode": "sync", "refs": planned["source"], "expected": expected}, self.urls, {})
        result = mirror.outcome(out, expected)
        self.assertEqual((out["error"], out["destinations"], out["pushes_started"]),
                         ("mirror_destination_changed", {"gitlab": "pushed"}, ["gitlab"]))
        self.assertEqual((result["destinations"], result["changed_anything"]), ("gitlab:pushed", True))

    def test_refusal_before_any_push_stays_safely_retryable(self):
        from stynpilot.broker import batch, mirror
        planned = repo_mirror.plan(self.urls, {})
        expected = {"gitlab": planned["destinations"]["gitlab"]["updates"]}
        self.commit("moved")
        self.git(self.work, "push", "-q", self.urls["github"], "main")
        out = repo_mirror.answer({"mode": "sync", "refs": planned["source"], "expected": expected}, self.urls, {})
        result = mirror.outcome(out, expected)
        self.assertEqual((out["pushes_started"], result["changed_anything"]), ([], False))
        self.assertEqual(batch.classify(result), "failed")
        for broken in (None, {}, {"ok": False}, {**out, "pushes_started": "gitlab"}, {**out, "unverified": True},
                       {"ok": False, "pushes_started": [], "destinations": {"gitlab": "pushed"}}):
            self.assertIsNone(mirror.outcome(broken, expected)["changed_anything"], broken)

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
            return {"ok": True, "pushes_started": ["gitlab"], "destinations": {"gitlab": "pushed"}}
        p = patch("stynpilot.broker.repo_push.Transport.mirror", mirror)
        p.start()
        self.addCleanup(p.stop)

    def payload(self, **change):
        from datetime import datetime, timedelta, timezone
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "repository_mirror_sync", "name": "deckplay-hq", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": "assistant", "repository": "deckplay-hq",
                "refs": {"refs/heads/main": "a" * 40}, "expected": {"gitlab": {"refs/heads/main": ZERO}},
                "generation": "9" * 64, "pi_url": None, "pi_generation": None, "expires_at": expires, **change}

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
        self.assertIn("  new refs/heads/main: (none) -> aaaaaaaaaaaa", answer["summary"])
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
        self.assertEqual(mirror.pi_record(self.root)["url"], url)
        planned = self.service.handle({"op": "runner", "call": "mirror_plan", "args": {"client": "assistant"}})
        self.assertTrue(planned["ok"])
        self.assertEqual(self.calls[-1][0]["pi_url"], url)
        self.assertEqual(set(self.calls[-1][1]), {"github", "gitlab", "pi"})
        self.assertEqual(planned["result"]["pi_generation"], mirror.pi_record(self.root)["generation"])

    def test_an_unverified_mirror_step_stops_the_batch_for_good(self):
        from datetime import datetime, timedelta, timezone
        answers = [{"ok": False, "error": "mirror_remote_listing_invalid", "pushes_started": ["gitlab"],
                    "destinations": {}}]
        with patch("stynpilot.broker.repo_push.Transport.mirror", lambda t, request, files: answers[0]):
            steps = [{k: v for k, v in self.payload(refs={"refs/heads/%s" % b: c * 40},
                                                    expected={"gitlab": {"refs/heads/%s" % b: ZERO}}).items()
                      if k != "expires_at"} for b, c in (("main", "a"), ("test/x", "b"))]

            def batch(minutes):
                expires = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
                return {"kind": "runner", "action": "batch", "name": "batch", "owner": "owner",
                        "device": "dtdev_SYNTHETIC900", "expires_at": expires, "operations": steps, "supersedes": []}
            first = self.approve(batch(20))
            self.assertEqual([s["state"] for s in first["result"]["steps"]], ["unverified", "not_run"], first)
            self.assertFalse(first["result"]["resumable"])
            self.assertTrue(self.executor.needs_attention())                 # the owner is told first
            self.assertEqual(self.approve(batch(25))["error"], "batch_decision_unavailable")
            resolved = self.root / "attention-resolved"
            resolved.mkdir(exist_ok=True)
            for record in (self.root / "attention").glob("*.json"):           # owner checked the mirrors
                record.rename(resolved / record.name)
            self.assertEqual(self.approve(batch(26))["error"], "batch_step_outcome_unverified")   # never replayed

    def test_pi_url_and_token_are_one_atomic_registration(self):
        from stynpilot import vault
        from stynpilot.broker import mirror
        def capture(transport, request, files):
            pairs.append((request.get("pi_url"), Path(files["pi"]).read_text().strip() if "pi" in files else None))
            return {"ok": True, "source": {}, "destinations": {}}
        pairs = []
        old_url, new_url = "https://old.example.ts.net/o/deckplay-hq.git", "https://new.example.ts.net/o/deckplay-hq.git"
        mirror.save_pi(self.root, old_url, "a" * 40)
        first = mirror.pi_record(self.root)["generation"]
        real_write = vault._write_atomic

        def crash(state, name, data, mode=0o600):
            if name == mirror.PI_REGISTRY:
                raise OSError("power lost during the replacement")
            return real_write(state, name, data, mode=mode)
        with patch.object(vault, "_write_atomic", crash), self.assertRaises(OSError):
            mirror.save_pi(self.root, new_url, "b" * 40)
        with patch("stynpilot.broker.repo_push.Transport.mirror", capture):
            self.assertTrue(self.service.handle({"op": "runner", "call": "mirror_plan",
                                                 "args": {"client": "assistant"}})["ok"])
            self.assertEqual(pairs[-1], (old_url, "a" * 40))              # the old pair, intact; never mixed
            mirror.save_pi(self.root, new_url, "b" * 40)
            self.service.handle({"op": "runner", "call": "mirror_plan", "args": {"client": "assistant"}})
            self.assertEqual(pairs[-1], (new_url, "b" * 40))
        self.assertEqual(sorted(p.name for p in self.root.iterdir() if p.name.startswith("mirror-pi-")), [])
        # same URL, new token -> new generation; an approval prepared for the old one is refused
        mirror.save_pi(self.root, new_url, "c" * 40)
        stale = self.payload(expected={"pi": {"refs/heads/main": ZERO}}, generation=None, pi_url=new_url,
                             pi_generation=first)
        self.assertEqual(self.service.handle({"op": "challenge", "payload": stale, "decision": "approve"})["error"],
                         "mirror_destination_changed")
        current = self.payload(expected={"pi": {"refs/heads/main": ZERO}}, generation=None, pi_url=new_url,
                               pi_generation=mirror.pi_record(self.root)["generation"])
        self.assertTrue(self.service.handle({"op": "challenge", "payload": current, "decision": "approve"})["ok"])
        (self.root / mirror.PI_REGISTRY).write_text('{"url": "%s", "token": "%s"}' % (new_url, "d" * 40))
        self.assertIsNone(mirror.pi_record(self.root))                   # an incomplete record fails closed
        self.assertFalse(self.service.handle({"op": "challenge", "payload": current, "decision": "approve"})["ok"])


class InstallerBoardEnrollmentTests(InstallerMirrorTests):
    test_plan_is_read_only_and_sync_needs_the_exact_passkey_approval = None
    test_pi_destination_registration_is_a_phone_typed_token = None
    test_pi_url_and_token_are_one_atomic_registration = None
    test_an_unverified_mirror_step_stops_the_batch_for_good = None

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


class InstallerToolAndCodingTests(InstallerMirrorTests):
    test_plan_is_read_only_and_sync_needs_the_exact_passkey_approval = None
    test_pi_destination_registration_is_a_phone_typed_token = None
    test_pi_url_and_token_are_one_atomic_registration = None
    test_an_unverified_mirror_step_stops_the_batch_for_good = None

    def test_opencode_install_needs_the_owners_passkey_and_installs_once(self):
        from datetime import datetime, timedelta, timezone
        from stynpilot.broker import tools
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "runner", "action": "tool_install", "name": "opencode", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "assistant", "expires_at": expires}
        for bad in ({**payload, "name": "anything"}, {**payload, "url": "https://evil.example/x.tgz"}):
            self.assertFalse(self.approve(bad)["ok"], bad)
        self.assertEqual(self.approve(payload, passkey=False)["error"], "tool_install_requires_passkey")
        with patch.object(tools, "install_opencode", return_value={"version": "1.19.6", "sha256": "f" * 64}) as install:
            answer = self.approve(payload)
        self.assertTrue(answer["result"]["ok"], answer)
        install.assert_called_once_with()
        self.assertIn("pinned fingerprint", " ".join(answer["summary"]))
        self.assertFalse(self.approve(payload).get("ok"))

    def test_coding_run_requires_exactly_the_held_inference_claim(self):
        from stynpilot import managed_activity
        args = {"workspace": "app", "recipe": "opencode-run", "args": ["TASK.md"], "client": "assistant",
                "relay_id": "a" * 32}
        for claim in (None, {"kind": "inference", "job_id": "b" * 32}, {"kind": "lab", "job_id": "a" * 32}):
            with patch.object(managed_activity, "current", return_value=claim):
                answer = self.service.handle({"op": "runner", "call": "coding_run", "args": args})
            self.assertEqual(answer.get("error"), "coding_worker_needs_the_inference_claim", claim)


class InstallerDev43Tests(InstallerToolAndCodingTests):
    test_opencode_install_needs_the_owners_passkey_and_installs_once = None
    test_coding_run_requires_exactly_the_held_inference_claim = None

    def _expires(self):
        from datetime import datetime, timedelta, timezone
        return (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def test_local_worker_enrollment_is_fixed_and_can_never_assign(self):
        payload = {"kind": "runner", "action": "board_enroll", "name": "task-board", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "chatgpt-connector", "worker": "stynpilot-local-coder",
                   "client_kind": "local", "client_name": "local-coder", "projects": ["app"], "can_assign": False,
                   "expires_at": self._expires()}
        for bad in ({**payload, "can_assign": True}, {**payload, "worker": "chatgpt-connector"},
                    {**payload, "client_kind": "chatgpt"}, {**payload, "client_name": "other"}):
            self.assertFalse(self.approve(bad)["ok"], bad)
        self.assertEqual(self.approve(payload)["error"], "local_coding_requires_guest_confinement")
        with patch.object(self.service.executor, "_require_guest_confinement"):
            self.assertEqual(self.approve(payload, passkey=False)["error"], "board_enrollment_requires_passkey")
            answer = self.approve(payload)
        self.assertTrue(answer["result"]["ok"], answer)
        self.assertIn("never assign", " ".join(answer["summary"]))

    def test_browser_install_needs_the_owners_passkey(self):
        from stynpilot.broker import tools
        payload = {"kind": "runner", "action": "tool_install", "name": "browser", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "assistant", "expires_at": self._expires()}
        self.assertEqual(self.approve(payload, passkey=False)["error"], "tool_install_requires_passkey")
        with patch.object(tools, "install_browser", return_value={"playwright": "1.65.0", "chromium": "158.0.0",
                                                                  "files": 119}) as install, \
                patch.object(tools, "install_opencode") as other:
            answer = self.approve(payload)
        self.assertTrue(answer["result"]["ok"], answer)
        self.assertEqual(answer["result"]["tool"], "browser")
        install.assert_called_once_with()
        other.assert_not_called()

    def test_coding_run_passes_claimed_paths_and_refuses_bad_shapes(self):
        from stynpilot import managed_activity
        args = {"workspace": "app", "recipe": "opencode-run", "args": ["TASK.md"], "client": "assistant",
                "relay_id": "a" * 32, "writable": "src"}
        with patch.object(managed_activity, "current", return_value={"kind": "inference", "job_id": "a" * 32}):
            answer = self.service.handle({"op": "runner", "call": "coding_run", "args": args})
        self.assertEqual(answer.get("error"), "runner_call_invalid")


class InstallerDev43RecoveryTests(InstallerDev43Tests):
    test_local_worker_enrollment_is_fixed_and_can_never_assign = None
    test_browser_install_needs_the_owners_passkey = None
    test_coding_run_passes_claimed_paths_and_refuses_bad_shapes = None

    def test_exact_id_recovery_needs_no_client_and_takes_nothing_else(self):
        """Works for a job whose client lost access (also private DeckPlay jobs): no client is named or checked."""
        jobs = self.service.executor.jobs
        with patch.object(jobs, "settle", return_value={"job_id": "a" * 32, "state": "cancelled", "stopped": True}) as settle, \
                patch.object(jobs, "coding_state", return_value={"job_id": "a" * 32, "state": "running", "stopped": False}) as state:
            answer = self.service.handle({"op": "runner", "call": "coding_job_settle", "args": {"job_id": "a" * 32}})
            self.assertTrue(answer["result"]["stopped"], answer)
            settle.assert_called_once_with("a" * 32)
            answer = self.service.handle({"op": "runner", "call": "coding_job_state", "args": {"job_id": "a" * 32}})
            self.assertFalse(answer["result"]["stopped"])
            for bad in ({"job_id": "a" * 32, "client": "x"}, {}, {"job_id": 5}, {"job_id": "a" * 32, "workspace": "w"}):
                for call in ("coding_job_settle", "coding_job_state"):
                    self.assertEqual(self.service.handle({"op": "runner", "call": call, "args": bad}).get("error"),
                                     "runner_call_invalid", (call, bad))
            self.assertEqual(settle.call_count, 1)
            self.assertEqual(state.call_count, 1)
