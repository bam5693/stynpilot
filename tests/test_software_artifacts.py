import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from stynpilot.broker.executor import Runs
from stynpilot.broker.software_artifacts import Library, ProfileError
from stynpilot.broker.software_profiles import Profiles


class PortableSoftwareTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.runs = Runs(self.root / "runs.sqlite3", clock=lambda: 10000)
        Profiles(self.runs)
        self.library = Library(self.runs, self.root / "library")
        self.signer = Ed25519PrivateKey.generate()
        self.grant = {"mode": "grant", "name": "synthetic", "client": "test-client", "authority": "a" * 64,
                      "key": self.signer.public_key().public_bytes_raw().hex(), "host": "downloads.example.test",
                      "prefix": "/releases/", "formats": ["gguf"], "days": 1, "revision": 0}
        self.library.grant(self.grant, "b" * 64)

    def version(self, sequence, content):
        manifest = {"publisher": "synthetic", "name": "model", "version": str(sequence), "sequence": sequence,
                    "format": "gguf", "arch": "any", "url": f"https://downloads.example.test/releases/{sequence}.gguf",
                    "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        return manifest, self.signer.sign(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hex()

    def change(self, mode, **kwargs):
        return self.library.change(mode, "test-client", "synthetic", "model", lambda: "a" * 64, **kwargs)

    def install(self, sequence, content):
        manifest, signature = self.version(sequence, content)
        return self.change("install", manifest=manifest, signature=signature,
                           fetch=lambda data, target: self.store(target, content))

    @staticmethod
    def store(path, content):
        path.write_bytes(content)
        path.chmod(0o600)

    def test_signed_install_update_verify_remove_and_rollback(self):
        first = self.install(1, b"GGUF1")
        second = self.install(2, b"GGUF2")
        self.assertNotEqual(first["path"], second["path"])
        self.assertTrue(self.library.status("synthetic", "model")["can_rollback"])
        self.assertEqual(self.change("rollback")["manifest"]["version"], "1")
        self.assertFalse(self.change("remove")["installed"])
        self.assertEqual(self.change("rollback")["manifest"]["version"], "1")
        self.assertEqual(self.library.status("synthetic", "model")["history"][0]["mode"], "rollback")
        with self.assertRaisesRegex(ProfileError, "version_not_newer"):
            self.install(1, b"GGUF1-replay")
        path = Path(first["path"])
        path.chmod(0o600)
        path.write_bytes(b"GGUF9")
        with self.assertRaisesRegex(ProfileError, "digest_mismatch"):
            self.library.status("synthetic", "model")

    def test_signature_scope_integrity_and_revocation_precede_publication(self):
        original, signature = self.version(1, b"GGUF1")
        def never_fetch(*args):
            self.fail("Invalid manifests must be refused before downloading")
        with self.assertRaisesRegex(ProfileError, "source_outside_grant"):
            self.change("install", manifest={**original, "url": "https://other.example.test/releases/model"},
                        signature=signature, fetch=never_fetch)
        with self.assertRaisesRegex(ProfileError, "signature_invalid"):
            self.change("install", manifest={**original, "version": "other"}, signature=signature, fetch=never_fetch)
        with self.assertRaisesRegex(ProfileError, "digest_mismatch"):
            self.change("install", manifest=original, signature=signature, fetch=lambda data, path: self.store(path, b"GGUF9"))

        def revoke_while_fetching(_data, target):
            self.store(target, b"GGUF1")
            self.library.grant({"mode": "revoke", "name": "synthetic", "revision": 1}, "c" * 64)

        with self.assertRaisesRegex(ProfileError, "grant_inactive"):
            self.change("install", manifest=original, signature=signature, fetch=revoke_while_fetching)
        self.assertFalse(self.library.status("synthetic", "model")["installed"])
        self.assertEqual(list(self.library.root.iterdir()), [])
