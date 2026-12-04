"""Dev68 SMOKE: direct local signed install. ONE approval with host direct-local signs the verified build, keeps the
release in the installer's own folder and starts the protected upgrade from there. No GitHub, GitLab or Forgejo call
and no push happen. Fakes: the build machine and GitHub (must stay untouched)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))
try:
    import test_release_authority as tra
    import test_dev58_local_release as t58
    from test_release_authority import COMMIT, VERSION
    from stynpilot import release
    from stynpilot.broker import release_direct, repo_push
    from stynpilot.broker.release_authority import AuthorityError
except ImportError:          # pragma: no cover
    tra = None


@unittest.skipIf(tra is None, "release fixtures unavailable")
class DirectReleaseFlowTests(t58.OneApprovalLocalTests if tra else unittest.TestCase):
    def release_payload(self, note="reviewed", minutes=30, host="direct-local"):
        from datetime import datetime, timedelta, timezone
        intent = self.executor.release_intent(COMMIT, VERSION, note, host=host)
        return {"kind": "release", "owner": tra.tu.OWNER, "device": tra.tu.DEVICE, "intent": intent,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def test_one_approval_installs_from_this_computer_without_any_git_host(self):
        payload = self.release_payload()
        self.assertEqual(payload["intent"]["host"], "direct-local")
        self.assertNotIn("push", payload["intent"])
        text = "\n".join(self.executor.challenge(payload, "approve")["summary"])
        self.assertIn("directly on this computer", text)
        self.assertIn("nothing is uploaded to GitHub, GitLab or Forgejo", text)
        payload, challenge, proof = self.go(payload)
        with patch.object(repo_push.Transport, "publish", lambda *a, **k: self.fail("no push")), \
                patch.object(repo_push.Transport, "publish_project", lambda *a, **k: self.fail("no push")):
            result = self.executor.release(payload, proof, challenge)
        self.assertTrue(result["pending"])
        self.assertEqual([c for c in self.http.calls if c[0] in ("POST", "PATCH", "PUT", "DELETE")], [])  # GitHub untouched
        tx = self.executor._tx_load(self.rid)
        self.assertEqual(tx["state"], "started")
        self.assertEqual(tx["manifest"]["origin"], release.DIRECT_ORIGIN)
        folder = Path(self.executor.dir) / "release" / "direct" / tx["manifest"]["tag"]
        self.assertEqual(sorted(os.listdir(folder)), sorted([tx["manifest"]["asset"], "record.json",
                                                             "release-manifest.json", "release-manifest.json.sig"]))
        self.assertTrue(release_direct.DirectPublisher(None, self.executor.dir)._record(tx["manifest"]["tag"])["published"])
        data = release_direct.download(self.executor.dir, tx["manifest"])
        self.assertEqual(len(data), tx["manifest"]["size"])

    def test_direct_never_pushes_and_cannot_be_retargeted(self):
        with self.assertRaisesRegex(Exception, "direct_install_does_not_push_mirror_separately"):
            self.executor.release_intent(COMMIT, VERSION, "x", push={"branch": t58.BRANCH, "expected_remote": t58.REMOTE},
                                         host="direct-local")
        payload = self.release_payload()
        payload["intent"]["local"] = {"origin": "forgejo-local:a/b", "url": "u", "repository_id": 1}
        with self.assertRaisesRegex(Exception, "plan_invalid_or_expired"):
            self.executor.challenge(payload, "approve")


if tra is not None:
    # Reuse only the base fixture (fake build machine, fake GitHub, owner proof): its own tests are about pushes.
    for _name in dir(t58.OneApprovalLocalTests):
        if _name.startswith("test_") and _name not in DirectReleaseFlowTests.__dict__:
            setattr(DirectReleaseFlowTests, _name, None)


class DirectManifestTests(unittest.TestCase):
    def manifest(self, **extra):
        m = {"schema": release.SCHEMA, "package": release.PACKAGE, "version": "0.1.0~dev68", "tag": "v0.1.0-dev68",
             "asset": release.asset_for_tag("v0.1.0-dev68"), "sha256": "a" * 64, "size": 4096, "git_commit": "b" * 40,
             "from_min": "", "created": "2026-12-04T18:00:00Z", "notes": [], "origin": release.DIRECT_ORIGIN}
        m.update(extra)
        return m

    def test_direct_origin_is_valid_never_downloaded_from_the_network(self):
        m = release.validate_manifest(self.manifest())
        self.assertTrue(release.is_direct(m))
        self.assertEqual(release.local_origin_parts(m), ())
        with self.assertRaises(release.ReleaseError):
            release.download_url(m)
        with self.assertRaises(release.ReleaseError):
            release.validate_manifest(self.manifest(repository_id=3))
        with self.assertRaises(release.ReleaseError):
            release.validate_manifest(self.manifest(origin="direct-local:elsewhere"))

    def test_store_refuses_other_commits_and_unpublished_downloads(self):
        with tempfile.TemporaryDirectory() as state:
            pub = release_direct.DirectPublisher(None, state)
            m = self.manifest()
            self.assertEqual(pub.draft(m, "b" * 40, "r" * 64), 1)
            self.assertEqual(pub.draft(m, "b" * 40, "r" * 64), 1)                   # resumable
            with self.assertRaises(AuthorityError) as caught:
                pub.draft(m, "c" * 40, "r" * 64)
            self.assertEqual(caught.exception.code, "tag_exists_for_a_different_commit")
            with self.assertRaises(AuthorityError) as caught:
                pub.draft(m, "b" * 40, "s" * 64)
            self.assertEqual(caught.exception.code, "existing_release_not_owned_by_this_transaction")
            self.assertTrue(pub.still_private(m))
            with self.assertRaises(AuthorityError) as caught:
                release_direct.download(state, m)
            self.assertEqual(caught.exception.code, "direct_release_not_published")
            with self.assertRaises(AuthorityError):
                pub.upload_and_verify(1, m, "sig", b"x" * 100, "b" * 40, "r" * 64)          # wrong bytes
            self.assertEqual(oct(os.stat(Path(state) / "release" / "direct").st_mode & 0o777), "0o700")


if __name__ == "__main__":
    unittest.main()
