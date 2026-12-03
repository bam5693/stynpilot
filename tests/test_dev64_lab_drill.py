"""Dev64: the disposable guest scenario that runs this computer's Forgejo through the StyNpilot drill."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import dev_lab_policy
from stynpilot.broker import lab_guest

SOURCE = b"candidate source archive"
DIGEST = hashlib.sha256(SOURCE).hexdigest()
COMMIT = "1" * 40
FORGEJO = b"\x7fELF forgejo 15.0.3"


class ForgejoDrillMediaTests(unittest.TestCase):
    def build(self, **kw):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        made = {}

        def run(argv, **kwargs):
            staged = Path(argv[-1])
            made[staged.name] = sorted(p.name for p in staged.iterdir())
            if staged.name == "seed":
                made["user-data"] = (staged / "user-data").read_text()
            else:
                made["sums"] = (staged / "sha256sums").read_text()
            Path(argv[argv.index("-output") + 1]).write_bytes(b"iso")
        options = dict(run=run, scenario=lab_guest.FORGEJO_SCENARIO, read_forgejo=lambda: FORGEJO,
                       fetch_archive=lambda name, folder, max_bytes: ("deb of " + name).encode())
        options.update(kw)
        seed, payload = lab_guest.media(SOURCE, COMMIT, DIGEST, folder, **options)
        self.assertFalse((folder / "media").exists())
        return made

    def test_payload_is_exactly_the_candidate_this_forgejo_and_verified_debs(self):
        made = self.build()
        self.assertEqual(made["payload"], ["commit", "forgejo", "python3-cffi-backend.deb",
                                           "python3-cryptography.deb", "sha256sums", "source.tar"])
        lines = made["sums"].splitlines()
        self.assertEqual(lines[:2], ["%s  source.tar" % DIGEST, "%s  forgejo" % hashlib.sha256(FORGEJO).hexdigest()])
        text = made["user-data"]
        for needle in ("STYNPILOT-DISPOSABLE", 'test "$(ls /sys/class/net)" = lo', "runuser -u drill",
                       "STYNPILOT_FORGEJO_DRILL_CYCLE=%d" % lab_guest.DRILL_CYCLE_SECONDS,
                       "python3 /srv/drill/candidate/tests/test_dev64_forgejo_drill.py -v", "^Ran 4 tests", "STYNPILOT_FORGEJO_DRILL_OK",
                       hashlib.sha256(FORGEJO).hexdigest()):
            self.assertIn(needle, text)
        self.assertIn(" \\\n", text)                     # shell line continuations survive formatting

    def test_refusals(self):
        def missing():
            raise lab_guest.GuestError("lab_guest_forgejo_binary_unavailable")
        with self.assertRaisesRegex(lab_guest.GuestError, "forgejo_binary_unavailable"):
            self.build(read_forgejo=missing)

        def unverified(name, folder, max_bytes):
            raise RuntimeError("package_not_from_the_ubuntu_archive")
        with self.assertRaisesRegex(lab_guest.GuestError, "drill_prerequisites_unverified"):
            self.build(fetch_archive=unverified)
        with self.assertRaisesRegex(lab_guest.GuestError, "digest_mismatch"):
            lab_guest.media(b"other", COMMIT, DIGEST, Path(tempfile.mkdtemp()), scenario=lab_guest.FORGEJO_SCENARIO,
                            read_forgejo=lambda: FORGEJO)

    def test_binary_must_be_root_owned_and_not_writable_by_others(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(FORGEJO)
        self.addCleanup(os.unlink, f.name)
        if os.geteuid() != 0:                             # owned by this (non-root) user: refused
            with self.assertRaisesRegex(lab_guest.GuestError, "forgejo_binary_unavailable"):
                lab_guest.forgejo_binary(Path(f.name))
        with self.assertRaisesRegex(lab_guest.GuestError, "forgejo_binary_unavailable"):
            lab_guest.forgejo_binary(Path(f.name + ".missing"))

    def test_scenario_vocabulary(self):
        self.assertEqual(dev_lab_policy.SCENARIOS["guest_forgejo_drill"][0], "guest")
        self.assertIn("guest_forgejo_drill", lab_guest.GUEST_SCENARIOS)


if __name__ == "__main__":
    unittest.main()
