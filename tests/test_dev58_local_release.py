"""Dev58 part 2: local-first release. The build uses a bundle the installer took from the owner's shared checkout
(no GitHub fetch), and the ONE release approval first pushes that exact commit (non-forced) before anything is signed
or published. Fakes stand in for git/pytest, GitHub and the push sandbox; the installer flow is the real one."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))
try:
    import test_release_authority as tra
    from test_release_authority import COMMIT, VERSION, FakeMachine
    from stynpilot.broker.release_authority import AuthorityError
    from stynpilot.broker import repo_push
    from stynpilot.repo_git import WorkspaceError
except ImportError:          # pragma: no cover
    tra = None

BRANCH = "work/dev58-installs"
BUNDLE = b"# v2 git bundle\nfixture full-history bundle of the shared checkout"
REMOTE = "e" * 40


@unittest.skipIf(tra is None, "release fixtures unavailable")
class LocalBuildTests(tra.AuthorityTests if tra else unittest.TestCase):
    def local(self, auth=None):
        self.machine.commit = COMMIT
        return (auth or self.auth).prepare(COMMIT, VERSION, "0.1.0~dev3", source={"branch": BRANCH, "bundle": BUNDLE})

    def test_local_source_build_never_fetches_from_github(self):
        seen = []

        def sandbox(job, argv, workspace, *, seconds, memory_mb, tasks, network):
            seen.append((argv, network))
            return ["env", "WORKSPACE=" + workspace] + argv
        auth = self.make(self.tmp / "local", self.machine, sandbox=sandbox, work_root=self.tmp / "localroot")
        record = self.local(auth)
        self.assertEqual(record["state"], "ready", record)
        self.assertEqual(record["source"]["branch"], BRANCH)
        git = [argv for argv, _ in seen if argv[0] == "/usr/bin/git"]
        self.assertFalse(any("remote" in argv for argv in git))
        fetch, = [argv for argv in git if "fetch" in argv]
        self.assertEqual(fetch[-2:], ["../source.bundle", "refs/heads/" + BRANCH])
        self.assertFalse([argv for argv, network in seen if network and argv[0] == "/usr/bin/git"])
        self.assertEqual(auth.source_bundle(COMMIT), BUNDLE)

    def test_push_binding_is_exact(self):
        self.local()
        intent = self.auth.intent(COMMIT, VERSION, "", push={"branch": BRANCH, "expected_remote": REMOTE})
        self.assertEqual(intent["push"]["branch"], BRANCH)
        for bad in ({"branch": "work/other", "expected_remote": REMOTE}, {"branch": BRANCH, "expected_remote": "x"},
                    {"branch": BRANCH, "expected_remote": COMMIT}, {"branch": BRANCH}):
            with self.subTest(bad=bad), self.assertRaisesRegex(AuthorityError, "release_push_binding_invalid"):
                self.auth.intent(COMMIT, VERSION, "", push=bad)
        (self.auth._dir(COMMIT) / "source.bundle").write_bytes(b"changed")
        with self.assertRaisesRegex(AuthorityError, "source_bundle_changed"):
            self.auth.intent(COMMIT, VERSION, "", push={"branch": BRANCH, "expected_remote": REMOTE})

    def test_a_github_build_cannot_carry_a_push(self):
        self.prepared()
        with self.assertRaisesRegex(AuthorityError, "release_push_binding_invalid"):
            self.auth.intent(COMMIT, VERSION, "", push={"branch": BRANCH, "expected_remote": REMOTE})


@unittest.skipIf(tra is None, "release fixtures unavailable")
class OneApprovalLocalTests(tra.OneApprovalTests if tra else unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.machine.commit = COMMIT
        self.auth.prepare(COMMIT, VERSION, "0.1.0~dev3", source={"branch": BRANCH, "bundle": BUNDLE})
        self.pushed = []
        ready = patch.object(repo_push.Transport, "ready", return_value=True)
        ready.start()
        self.addCleanup(ready.stop)

    def release_payload(self, note="reviewed", minutes=30):
        from datetime import datetime, timedelta, timezone
        intent = self.executor.release_intent(COMMIT, VERSION, note, push={"branch": BRANCH, "expected_remote": REMOTE})
        return {"kind": "release", "owner": tra.tu.OWNER, "device": tra.tu.DEVICE, "intent": intent,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def publish(self, outcomes):
        def fake(transport, bundle, branch, commit, expected):
            self.pushed.append((bundle, branch, commit, expected,
                                [c for c in self.http.calls if c[0] in ("POST", "PATCH", "PUT", "DELETE")]))
            outcome = outcomes.pop(0) if outcomes else None
            if outcome:
                raise WorkspaceError(outcome)
        return patch.object(repo_push.Transport, "publish", fake)

    def test_one_approval_pushes_first_then_publishes(self):
        payload = self.release_payload()
        text = "\n".join(self.executor.challenge(payload, "approve")["summary"])
        self.assertIn("pushes that exact commit to GitHub first", text)
        self.assertIn(BRANCH, text)
        payload, challenge, proof = self.go(payload)
        with self.publish([]):
            result = self.executor.release(payload, proof, challenge)
        self.assertTrue(result["pending"])
        (bundle, branch, commit, expected, written_before), = self.pushed
        self.assertEqual((bundle, branch, commit, expected), (BUNDLE, BRANCH, COMMIT, REMOTE))
        self.assertEqual(written_before, [])                          # nothing was written to GitHub before the push
        self.assertEqual(self.executor._tx_load(self.rid)["state"], "started")

    def test_a_push_that_already_landed_is_proven_not_forced(self):
        payload, challenge, proof = self.go()
        with self.publish(["git_push_refused_or_unverified"]):      # e.g. resumed after the push landed
            self.executor.release(payload, proof, challenge)
        self.assertEqual([p[3] for p in self.pushed], [REMOTE, COMMIT])
        self.assertEqual(self.executor._tx_load(self.rid)["state"], "started")

    def test_a_refused_push_stops_before_anything_is_signed_and_stays_resumable(self):
        payload, challenge, proof = self.go()
        with self.publish(["git_push_refused_or_unverified", "git_push_refused_or_unverified"]):
            with self.assertRaisesRegex(Exception, "stopped_after_reserved_resumable_yes"):
                self.executor.release(payload, proof, challenge)
        self.assertEqual(self.executor._tx_load(self.rid)["state"], "reserved")
        self.assertFalse([c for c in self.http.calls if c[0] in ("POST", "PATCH", "PUT", "DELETE")])
        with self.publish([]):
            self.executor.release_resume(self.rid)
        self.assertEqual(self.executor._tx_load(self.rid)["state"], "started")


def _only_own_tests(cls):
    """These classes reuse the release fixtures; the parents' own tests run in their own module, not again here."""
    for klass in cls.__mro__[1:]:
        for name in vars(klass):
            if name.startswith("test") and name not in vars(cls):
                setattr(cls, name, None)
    return cls


if tra is not None:
    _only_own_tests(LocalBuildTests)
    _only_own_tests(OneApprovalLocalTests)


if __name__ == "__main__":
    unittest.main()
