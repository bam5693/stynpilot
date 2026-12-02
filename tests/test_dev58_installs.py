"""Dev58: phone-approvable engine installs. A signed archive's polkit rule is recognized only in one exact shape."""
import os
import tempfile
import unittest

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


def _tar(entries):
    """A gzip tar built in memory (root-owned entries): no directory walking, so it also works inside the job
    sandbox, whose syscall filter refuses some calls tar makes when it stats real folders."""
    import gzip
    import io
    import tarfile
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            if data is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            else:
                info.size, info.mode = len(data), 0o644
                tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def build(files):
    """A minimal, valid .deb (ar: debian-binary, control.tar.gz, data.tar.gz) written without dpkg-deb -b."""
    control = _tar([("./", None), ("./control", b"Package: t\nVersion: 1\nArchitecture: all\nMaintainer: t <t@t>\n"
                                               b"Description: t\n")])
    entries, folders = [("./", None)], set()
    for path in files:
        parts = path.strip("/").split("/")[:-1]
        for n in range(1, len(parts) + 1):
            folders.add("./" + "/".join(parts[:n]) + "/")
    entries += [(folder, None) for folder in sorted(folders)]
    entries += [("." + path, data) for path, data in files.items()]
    members = [(b"debian-binary", b"2.0\n"), (b"control.tar.gz", control), (b"data.tar.gz", _tar(entries))]
    out = b"!<arch>\n"
    for name, data in members:
        out += b"%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name, 0, 0, 0, b"100644", len(data)) + data
        if len(data) % 2:
            out += b"\n"
    fd, target = tempfile.mkstemp(suffix=".deb")
    with os.fdopen(fd, "wb") as stream:
        stream.write(out)
    return target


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
