"""Dev64-C through the real installer flow: ONE approval with host forgejo-local pushes the exact commit to the
registered local Forgejo (A2 path), then signs, drafts, uploads, verifies and publishes THERE (not GitHub), and the
protected upgrade starts. Fakes: the build machine, GitHub (must stay untouched), the local Forgejo and the push sandbox."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))
try:
    import test_release_authority as tra
    import test_dev58_local_release as t58
    from test_release_authority import COMMIT, VERSION
    from test_dev64_local_release import FakeForgejo, TOKEN, URL
    from stynpilot.broker import publishing, release_local, repo_push
    from stynpilot.repo_git import WorkspaceError
except ImportError:          # pragma: no cover
    tra = None


@unittest.skipIf(tra is None, "release fixtures unavailable")
class LocalForgejoReleaseTests(t58.OneApprovalLocalTests if tra else unittest.TestCase):
    def setUp(self):
        super().setUp()
        publishing.save(self.executor.dir, {"client": "claude", "project": "stynpilot", "destination": "local",
                                            "provider": "forgejo-local", "url": URL, "routine": False, "days": 30}, TOKEN)
        self.forgejo = FakeForgejo()
        self.forgejo.commits.add(COMMIT)
        http = patch.object(release_local, "loopback_http", self.forgejo)
        http.start()
        self.addCleanup(http.stop)

    def release_payload(self, note="reviewed", minutes=30, host="forgejo-local"):
        from datetime import datetime, timedelta, timezone
        intent = self.executor.release_intent(COMMIT, VERSION, note, push={"branch": t58.BRANCH, "expected_remote": t58.REMOTE},
                                              host=host)
        return {"kind": "release", "owner": tra.tu.OWNER, "device": tra.tu.DEVICE, "intent": intent,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def local_push(self, outcomes):
        def fake(transport, bundle, data, branch, commit, expected):
            self.pushed.append((data["url"], branch, commit, expected, list(self.forgejo.calls)))
            outcome = outcomes.pop(0) if outcomes else None
            if outcome:
                raise WorkspaceError(outcome)
        return patch.object(repo_push.Transport, "publish_project", fake)

    def test_one_approval_publishes_to_the_local_forgejo_not_github(self):
        payload = self.release_payload()
        self.assertEqual(payload["intent"]["host"], "forgejo-local")
        text = "\n".join(self.executor.challenge(payload, "approve")["summary"])
        self.assertIn("THIS computer's own Forgejo", text)
        self.assertIn("pushes that exact commit to this computer's Forgejo first", text)
        payload, challenge, proof = self.go(payload)
        with self.local_push([]), patch.object(repo_push.Transport, "publish",
                                               lambda *a, **k: self.fail("GitHub push must not be used")):
            result = self.executor.release(payload, proof, challenge)
        self.assertTrue(result["pending"])
        (url, branch, commit, expected, before), = self.pushed
        self.assertEqual((url, branch, commit, expected), (URL, t58.BRANCH, COMMIT, t58.REMOTE))
        self.assertFalse([c for c in before if c[0] in ("POST", "PATCH", "DELETE")])   # pushed before any release write
        self.assertEqual([c for c in self.http.calls if c[0] in ("POST", "PATCH", "PUT", "DELETE")], [])  # GitHub untouched
        tx = self.executor._tx_load(self.rid)
        self.assertEqual(tx["state"], "started")
        self.assertEqual(tx["manifest"]["origin"], "forgejo-local:coty/stynpilot")
        (rel,) = self.forgejo.releases.values()
        self.assertFalse(rel["draft"])
        self.assertEqual(self.forgejo.tags[tx["manifest"]["tag"]], COMMIT)

    def test_unknown_host_and_tampered_host_are_refused(self):
        with self.assertRaisesRegex(Exception, "release_host_invalid"):
            self.release_payload(host="gitlab")
        payload = self.release_payload()
        payload["intent"]["host"] = "somewhere-else"
        with self.assertRaisesRegex(Exception, "plan_invalid_or_expired"):
            self.executor.challenge(payload, "approve")

    def test_the_phone_shows_the_exact_bound_repository(self):
        payload = self.release_payload()
        self.assertEqual(payload["intent"]["local"], {"origin": "forgejo-local:coty/stynpilot", "url": URL,
                                                      "repository_id": 7})
        text = "\n".join(self.executor.challenge(payload, "approve")["summary"])
        self.assertIn("Exact repository: %s (Forgejo repository id 7)" % URL, text)

    def reregister(self, url):
        publishing.save(self.executor.dir, {"client": "claude", "project": "stynpilot", "destination": "local",
                                            "provider": "forgejo-local", "url": url, "routine": False, "days": 30}, TOKEN)
        self.forgejo.full_name = url.rsplit("/", 2)[1] + "/" + url.rsplit("/", 1)[1][:-4]

    def test_another_repository_before_approval_is_refused_and_nothing_spent(self):
        payload, challenge, proof = self.go()
        self.reregister("http://127.0.0.1:3000/coty/other.git")
        with self.local_push([]), self.assertRaisesRegex(Exception, "local_destination_changed_since_the_request"):
            self.executor.release(payload, proof, challenge)
        self.assertEqual(self.executor.runs.status(self.rid)["state"], "not_started")
        self.assertEqual(self.pushed, [])

    def test_another_repository_mid_release_stops_resumable_until_the_approved_one_is_back(self):
        payload, challenge, proof = self.go()

        def push_then_swap(transport, bundle, data, branch, commit, expected):
            self.pushed.append(data["url"])
            self.forgejo.repo_id = 8                                    # replaced by a different repository
        with patch.object(repo_push.Transport, "publish_project", push_then_swap):
            with self.assertRaisesRegex(Exception, "stopped_after_pushed_resumable_yes_local_repository_changed"):
                self.executor.release(payload, proof, challenge)
        self.assertEqual(self.forgejo.releases, {})                     # nothing signed or published elsewhere
        self.reregister("http://127.0.0.1:3000/coty/other.git")
        with self.local_push([]), self.assertRaisesRegex(Exception, "local_destination_changed_since_approval"):
            self.executor.release_resume(self.rid)
        self.assertEqual(self.forgejo.releases, {})
        self.reregister(URL)
        self.forgejo.repo_id = 7                                        # the approved repository again: it finishes
        with self.local_push([]):
            self.executor.release_resume(self.rid)
        self.assertEqual(self.executor._tx_load(self.rid)["state"], "started")

    def test_abandon_wording_is_local(self):
        payload, challenge, proof = self.go()
        self.forgejo.down = False

        def then_down(*a, **k):
            self.forgejo.down = True
        with patch.object(repo_push.Transport, "publish_project", then_down):
            with self.assertRaises(Exception):
                self.executor.release(payload, proof, challenge)
        self.forgejo.down = False
        done = self.executor.release_abandon(self.rid)
        self.assertEqual(done["remote_check"], "local_release_is_still_a_private_draft"
                         if self.forgejo.releases else "no_local_release_was_created")
        self.assertIn("this computer's Forgejo", done["source_push"]["note"])

    def test_unregistered_local_destination_is_refused_before_approval(self):
        publishing.remove(self.executor.dir, {"project": "stynpilot", "destination": "local"})
        with self.assertRaisesRegex(Exception, "not_registered"):
            self.release_payload()

    def test_forgejo_down_before_approval_spends_nothing(self):
        payload, challenge, proof = self.go()
        self.forgejo.down = True
        with self.local_push([]), self.assertRaisesRegex(Exception, "local_forgejo_unreachable"):
            self.executor.release(payload, proof, challenge)
        self.assertEqual(self.executor.runs.status(self.rid)["state"], "not_started")     # preflight: approval unspent
        self.assertEqual(self.pushed, [])

    def test_forgejo_down_after_the_push_stops_resumable_and_publishes_nothing(self):
        payload, challenge, proof = self.go()
        push = self.local_push([])
        fake = repo_push.Transport.publish_project

        def then_down(*a, **k):
            self.forgejo.down = True
        with patch.object(repo_push.Transport, "publish_project", then_down):
            with self.assertRaisesRegex(Exception, "approval_spent_stopped_after_pushed_resumable_yes"):
                self.executor.release(payload, proof, challenge)
        self.assertEqual(self.forgejo.releases, {})
        self.forgejo.down = False
        with push:
            self.executor.release_resume(self.rid)
        self.assertEqual(self.executor._tx_load(self.rid)["state"], "started")
        self.assertEqual(len(self.forgejo.releases), 1)
        self.assertIs(fake, repo_push.Transport.publish_project)


if tra is not None:
    t58._only_own_tests(LocalForgejoReleaseTests)


if __name__ == "__main__":
    unittest.main()
