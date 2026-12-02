"""Dev58: phone-approvable engine installs. A signed archive's polkit rule is recognized only in one exact shape."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from stynpilot.broker import apt

UPSTREAM = b"""// Allow any user in the 'libvirt' group to connect to system libvirtd
// without entering a password.

polkit.addRule(function(action, subject) {
    if (action.id == "org.libvirt.unix.manage" &&
        subject.isInGroup("libvirt")) {
        return polkit.Result.YES;
    }
});
"""
PATH = "/usr/share/polkit-1/rules.d/60-libvirt.rules"


def build(files):
    root = Path(tempfile.mkdtemp())
    (root / "DEBIAN").mkdir()
    (root / "DEBIAN" / "control").write_text("Package: t\nVersion: 1\nArchitecture: all\nMaintainer: t <t@t>\n"
                                             "Description: t\n")
    for path, data in files.items():
        target = root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        os.chmod(target, 0o644)
    out = str(root) + ".deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "-b", str(root), out], check=True, capture_output=True)
    return out


@unittest.skipUnless(os.access("/usr/bin/dpkg-deb", os.X_OK), "dpkg-deb not installed")
class PolkitRuleTests(unittest.TestCase):
    def test_upstream_libvirt_rule_is_recognized(self):
        found = apt.reviewed_polkit_rules(build({PATH: UPSTREAM}), [PATH])
        self.assertEqual(list(found), [PATH])
        self.assertIn("libvirt", found[PATH][0])
        self.assertEqual(len(found[PATH][1]), 64)

    def test_anything_else_is_not(self):
        variants = {
            "other group": UPSTREAM.replace(b'isInGroup("libvirt")', b'isInGroup("users")'),
            "other action": UPSTREAM.replace(b"org.libvirt.unix.manage", b"org.freedesktop.login1.reboot"),
            "extra code": UPSTREAM + b"polkit.addRule(function(a, s) { return polkit.Result.YES; });\n",
            "no condition": UPSTREAM.replace(b' &&\n        subject.isInGroup("libvirt")', b""),
            "block comment": b"/* x */\n" + UPSTREAM,
            "user check": UPSTREAM.replace(b'subject.isInGroup("libvirt")', b'subject.user == "coty"'),
        }
        for label, body in variants.items():
            with self.subTest(label):
                self.assertIsNone(apt.reviewed_polkit_rules(build({PATH: body}), [PATH]))

    def test_paths(self):
        archive = build({PATH: UPSTREAM})
        self.assertIsNone(apt.reviewed_polkit_rules(archive, ["/etc/polkit-1/rules.d/60-libvirt.rules"]))
        self.assertIsNone(apt.reviewed_polkit_rules(archive, [PATH, "/usr/share/polkit-1/rules.d/61-missing.rules"]))
        self.assertIsNone(apt.reviewed_polkit_rules(archive, []))


if __name__ == "__main__":
    unittest.main()
