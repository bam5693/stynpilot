"""Dev64 L2: the guest_release_rollback lab scenario (media built on the host; the drill that runs in the guest)."""
import hashlib
import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from stynpilot import debfile, dev_lab_policy
from stynpilot.broker import lab_guest

SOURCE = b"candidate source archive"
DIGEST = hashlib.sha256(SOURCE).hexdigest()
COMMIT = "2" * 40
FORGEJO = b"\x7fELF forgejo"
UNIT = "usr/lib/systemd/system/stynpilot-installer.service"


def tiny_deb(package="stynpilot", version="0.1.0~dev64", depends="python3 (>= 3.11), polkitd | policykit-1"):
    unit = b"[Service]\nExecStart=/usr/bin/stynpilot service installer --config /etc/stynpilot/installer.json\n"
    control = ("Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: x <x@invalid>\nDepends: %s\n"
               "Description: test\n" % (package, version, depends)).encode()
    md5 = ("%s  %s\n" % (hashlib.md5(unit).hexdigest(), UNIT)).encode()
    data = [("./", 0o755, None)]
    parts = UNIT.split("/")
    for i in range(1, len(parts)):
        data.append(("./%s/" % "/".join(parts[:i]), 0o755, None))
    data.append(("./" + UNIT, 0o644, unit))
    return debfile.build_deb_bytes([("./", 0o755, None), ("./control", 0o644, control), ("./md5sums", 0o644, md5)],
                                   data, 1763769600)


def dpkg_deb_works():
    try:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.deb").write_bytes(tiny_deb())
            return subprocess.run(["dpkg-deb", "-f", str(Path(tmp, "a.deb")), "Version"], capture_output=True,
                                  timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


DPKG_DEB = dpkg_deb_works()


@unittest.skipUnless(DPKG_DEB, "dpkg-deb not usable here")
class ReleaseMediaTests(unittest.TestCase):
    def build(self, **kw):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(folder, True))
        made = {}

        def run(argv, **kwargs):
            if "-output" not in argv:
                return subprocess.run(argv, **kwargs)
            staged = Path(argv[-1])
            made[staged.name] = sorted(str(p.relative_to(staged)) for p in staged.rglob("*"))
            for name in ("user-data", "sha256sums", "deps/Packages", "deps/roots"):
                if (staged / name).exists():
                    made[name] = (staged / name).read_text()
            Path(argv[argv.index("-output") + 1]).write_bytes(b"iso")
        options = dict(run=run, scenario=lab_guest.RELEASE_SCENARIO, read_forgejo=lambda: FORGEJO,
                       package=("0.1.0~dev64", tiny_deb()), closure=lambda roots: made.setdefault("roots_asked", roots)
                       and ["dep-a", "dep-b"],
                       fetch_archive=lambda name, folder, max_bytes, **o: tiny_deb(name, "1.0", "libc6"))
        options.update(kw)
        lab_guest.media(SOURCE, COMMIT, DIGEST, folder, **options)
        return made

    def test_payload_has_package_forgejo_and_a_verified_local_package_source(self):
        made = self.build()
        self.assertEqual(made["roots_asked"], ["python3", "polkitd"])
        self.assertIn("deps/dep-a.deb", made["payload"])
        self.assertIn("deps/Packages", made["payload"])
        self.assertEqual(made["deps/roots"], "python3 polkitd\n")
        self.assertIn("Package: dep-b", made["deps/Packages"])
        self.assertIn("Filename: ./dep-a.deb", made["deps/Packages"])
        lines = made["sha256sums"].splitlines()
        self.assertEqual(lines[2], "%s  stynpilot.deb" % hashlib.sha256(tiny_deb()).hexdigest())
        self.assertTrue(any(line.endswith("  deps/Packages") for line in lines))
        text = made["user-data"]
        for needle in ("trusted=yes] file:/srv/drill/media/deps ./", "Dir::Etc::sourceparts=-",
                       "tools/dev/release_rollback_drill.py", "STYNPILOT_RELEASE_ROLLBACK_OK", "PACKAGE 0.1.0~dev64",
                       "STYNPILOT-DISPOSABLE"):
            self.assertIn(needle, text)

    def test_refusals(self):
        for package in (None, ("0.1.0~dev64", b"not a deb"), ("9.9", tiny_deb()),
                        ("0.1.0~dev64", tiny_deb(package="other"))):
            with self.subTest(package=str(package)[:30]), self.assertRaisesRegex(lab_guest.GuestError, "package_invalid"):
                self.build(package=package)

        def big(roots):
            raise lab_guest.GuestError("lab_guest_package_dependencies_too_large")
        with self.assertRaisesRegex(lab_guest.GuestError, "too_large"):
            self.build(closure=big)


class ClosureTests(unittest.TestCase):
    def test_closure_keeps_what_an_image_may_lack(self):
        depends = "a\n |Depends: <virt>\n  Depends: b\n<virt>\nb\nc:any\n"
        show = ("Package: a\nPriority: optional\n\nPackage: b\nPriority: required\n\nPackage: c\nPriority: optional\n"
                "Essential: yes\n")

        def run(argv, timeout=None):
            return (0, depends) if argv[1] == "depends" else (0, show)
        self.assertEqual(lab_guest.dependency_closure(["a"], run), ["a"])
        self.assertEqual(lab_guest._first_alternatives("python3 (>= 3.11), polkitd | policykit-1, x:any"),
                         ["python3", "polkitd", "x"])
        with self.assertRaisesRegex(lab_guest.GuestError, "package_invalid"):
            lab_guest.dependency_closure(["../x"], run)

    def test_vocabulary(self):
        self.assertEqual(dev_lab_policy.SCENARIOS["guest_release_rollback"][2], "STYNPILOT_RELEASE_ROLLBACK_OK")
        self.assertIn("guest_release_rollback", lab_guest.GUEST_SCENARIOS)


def _drill():
    path = Path(__file__).resolve().parent.parent / "tools/dev/release_rollback_drill.py"
    spec = importlib.util.spec_from_file_location("release_rollback_drill", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(DPKG_DEB, "dpkg-deb not usable here")
class DrillRepackTests(unittest.TestCase):
    def test_versions_and_the_deliberately_unhealthy_unit(self):
        drill = _drill()
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(folder, True))
        (folder / "in.deb").write_bytes(tiny_deb())
        try:
            good = drill.repack(folder / "in.deb", "0.1.0~dev64~lab2", folder / "lab2.deb")
            bad = drill.repack(folder / "in.deb", "0.1.0~dev64~lab3", folder / "lab3.deb", unhealthy=True)
        except drill.DrillFailed as error:
            self.skipTest("dpkg-deb -R not usable here: %s" % error)
        for path, version, start in ((good, "~lab2", b"ExecStart=/usr/bin/stynpilot"),
                                     (bad, "~lab3", b"ExecStart=/usr/bin/sleep infinity")):
            deb = debfile.read_deb(path.read_bytes())
            self.assertIn(("Version: 0.1.0~dev64" + version).encode(), deb["control"]["control"][1])
            unit = deb["files"][UNIT][1]
            self.assertIn(start, unit)
            self.assertIn(hashlib.md5(unit).hexdigest().encode(), deb["control"]["md5sums"][1])

    def test_refuses_outside_the_disposable_guest(self):
        with self.assertRaises(SystemExit):
            _drill().require_disposable()


if __name__ == "__main__":
    unittest.main()
