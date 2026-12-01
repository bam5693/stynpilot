"""Dev46 M15: install anything -- assess, explain the risk, the owner decides; safe ones GREEN; StyNpilot protected."""
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from stynpilot import foreign_software as fs  # noqa: E402
from stynpilot.debfile import build_deb_bytes  # noqa: E402


def make_deb(package, files, *, postinst=False, extra_control=""):
    control = ("Package: %s\nVersion: 1.0\nArchitecture: amd64\nMaintainer: Test <t@example.com>\n"
               "Description: a test\n%s" % (package, extra_control)).encode()
    entries = [("./control", 0o644, control)]
    if postinst:
        entries.append(("./postinst", 0o755, b"#!/bin/sh\necho hi\n"))
    data = [("./", 0o755, None)]
    made = set()
    for name, mode in files:
        parts = name.strip("/").split("/")
        for i in range(1, len(parts)):
            d = "./" + "/".join(parts[:i]) + "/"
            if d not in made:
                made.add(d)
                data.append((d, 0o755, None))
        data.append(("./" + name.strip("/"), mode, b"x"))
    return build_deb_bytes(entries, data, 1764460800)


class Response(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class FakeRun:
    def __init__(self, code=0):
        self.calls, self.code = [], code

    def __call__(self, argv, **kw):
        stdin = kw.get("input")
        if stdin is None and hasattr(kw.get("stdin"), "read"):
            stdin = kw["stdin"].read()
        self.calls.append((list(argv), stdin))
        return subprocess.CompletedProcess(argv, self.code, b"done\n")


@unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb needed")
class AssessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def assess(self, url, blob, **kw):
        return fs.assess({"kind": "url", "url": url}, self.dir, opener=lambda u: Response(blob), search=False, **kw)

    def test_sources_are_checked(self):
        self.assertEqual(fs.check_source({"kind": "snap", "name": "vlc"}), {"kind": "snap", "name": "vlc",
                                                                            "classic": False})
        self.assertEqual(fs.check_source({"kind": "ppa", "ppa": "obsproject/obs-studio", "packages": ["obs-studio"]}),
                         {"kind": "ppa", "ppa": "obsproject/obs-studio", "packages": ["obs-studio"]})
        for bad in ({"kind": "url", "url": "http://example.com/x.deb"}, {"kind": "url", "url": "https://x/../etc"},
                    {"kind": "snap", "name": "Bad Name"}, {"kind": "pipx", "name": "x; rm -rf /"},
                    {"kind": "npm", "name": "ok", "version": "1 && evil"}, {"kind": "ppa", "ppa": "x", "packages": []},
                    {"kind": "apt-key"}, {"kind": "snap", "name": "vlc", "classic": "yes"}):
            with self.assertRaises(fs.ForeignError, msg=bad):
                fs.check_source(bad)

    def test_deb_report_names_admin_rights_scripts_and_setuid(self):
        found = self.assess("https://example.com/tool_1.0_amd64.deb",
                            make_deb("cool-tool", [("usr/bin/cool", 0o4755)], postinst=True))
        self.assertEqual((found["tier"], found["scope"]), ("yellow", "system"))
        self.assertEqual(found["facts"]["deb"]["package"], "cool-tool")
        text = " ".join(r["text"] for r in found["risks"])
        self.assertIn("ADMINISTRATOR", text)
        self.assertIn("postinst", text)
        self.assertIn("/usr/bin/cool", text)
        self.assertEqual(found["execution"], "native_owner_review")
        self.assertIn("Native owner review", found["undo"])
        self.assertTrue(found["suggestion"])

    def test_the_one_hard_no_is_stynpilots_own_control_system(self):
        for deb in (make_deb("stynpilot", [("usr/bin/x", 0o755)]),
                    make_deb("innocent", [("usr/lib/stynpilot/lib/evil.py", 0o644)]),
                    make_deb("innocent", [("usr/bin/x", 0o755)], extra_control="Replaces: stynpilot\n")):
            found = self.assess("https://example.com/x.deb", deb)
            self.assertEqual(found["tier"], "blocked", found["risks"])
        self.assertEqual(fs.assess({"kind": "snap", "name": "stynpilot"}, self.dir, search=False)["tier"], "blocked")
        self.assertEqual(self.assess("https://example.com/stynpilot-helper.AppImage",
                                     b"\x7fELF\x02\x01\x01\x00AI\x02" + b"\0" * 100)["tier"], "blocked")

    def test_scripts_are_explained_and_scope_is_the_owners_choice(self):
        script = b"#!/bin/bash\nset -e\ncurl -fsSL https://x.example/get | sudo sh\nsudo tee /etc/apt/sources.list.d/x\n"
        user = self.assess("https://example.com/install.sh", script)
        self.assertEqual((user["tier"], user["scope"]), ("yellow", "user"))
        signs = user["facts"]["script"]["signs"]
        for sign in ("uses_sudo", "pipes_download_to_shell", "adds_package_source", "changes_etc"):
            self.assertIn(sign, signs)
        system = self.assess("https://example.com/install.sh", script, scope="system", staged_sha=user["facts"]["sha256"])
        self.assertEqual(system["scope"], "system")
        self.assertIn("CANNOT undo", " ".join(r["text"] for r in system["risks"]))

    def test_appimage_program_and_archives(self):
        app = self.assess("https://example.com/App-1.2.AppImage", b"\x7fELF\x02\x01\x01\x00AI\x02" + b"\0" * 7
                          + (62).to_bytes(2, "little") + b"\0" * 100)
        self.assertEqual((app["facts"]["type"], app["scope"], app["facts"]["architecture"]),
                         ("appimage", "user", "x86_64 (amd64)"))
        self.assertIn("NOT sandboxed", " ".join(r["text"] for r in app["risks"]))
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as t:
            for name, mode in (("tool/bin/run", 0o755), ("../escape", 0o644), ("tool/s", 0o4755)):
                info = tarfile.TarInfo(name)
                info.mode, info.size = mode, 1
                t.addfile(info, io.BytesIO(b"x"))
        arc = self.assess("https://example.com/tool.tar.gz", raw.getvalue())
        self.assertEqual(arc["facts"]["archive"]["unsafe_paths"], ["../escape"])
        self.assertEqual(arc["facts"]["archive"]["setuid_files"], ["tool/s"])
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("tool/readme", "x")
        self.assertEqual(self.assess("https://example.com/t.zip", z.getvalue())["facts"]["type"], "zip")
        with self.assertRaises(fs.ForeignError):
            self.assess("https://example.com/x.rpm", b"\xed\xab\xee\xdb" + b"\0" * 100)

    def test_snaps_ppa_and_language_tools(self):
        strict = fs.assess({"kind": "snap", "name": "vlc"}, self.dir, search=False)
        self.assertEqual((strict["tier"], strict["execution"]), ("yellow", "native_owner_review"))
        classic = fs.assess({"kind": "snap", "name": "code", "classic": True}, self.dir, search=False)
        self.assertEqual(classic["tier"], "yellow")
        self.assertIn("NOT sandboxed", classic["risks"][0]["text"])
        ppa = fs.assess({"kind": "ppa", "ppa": "a/b", "packages": ["c"]}, self.dir, search=False)
        self.assertIn("send updates", ppa["risks"][0]["text"])
        tool = fs.assess({"kind": "pipx", "name": "black"}, self.dir, search=False)
        self.assertEqual((tool["tier"], tool["scope"]), ("yellow", "user"))

    def test_download_is_capped_and_stored_by_digest(self):
        with self.assertRaises(fs.ForeignError) as caught:
            fs.download("https://example.com/big", self.dir, opener=lambda u: Response(b"x" * 100), limit=10)
        self.assertEqual(caught.exception.code, "software_download_too_large")
        sha, path, size = fs.download("https://example.com/f.sh", self.dir, opener=lambda u: Response(b"#!/bin/sh\n"))
        self.assertEqual((path.parent.name, path.name, size), (sha, "f.sh", 10))
        self.assertEqual([p.name for p in self.dir.iterdir() if p.name.startswith(".part")], [])

    def test_alternatives_are_parsed_safely(self):
        def run(argv, **kw):
            out = {"apt-cache": b"vlc - multimedia player\nbad name - x\n",
                   "flatpak": b"org.videolan.VLC\n", "snap": b"Name Version\nvlc 3.0 videolan* - x\n"}[argv[0]]
            return subprocess.CompletedProcess(argv, 0, out)
        original = shutil.which
        try:
            fs.shutil.which = lambda name: "/usr/bin/" + name
            alts = fs.alternatives("VLC", run)
        finally:
            fs.shutil.which = original
        self.assertEqual(alts, ["Ubuntu package vlc (official, updated with the system)",
                                "Flathub app org.videolan.VLC (runs in a sandbox)",
                                "Snap vlc (check it is not 'classic')"])


class PerformTests(unittest.TestCase):
    def setUp(self):
        self.run = FakeRun()
        self.runner = fs.Runner(1000, 1000, "/home/owner", run=self.run)

    def payload(self, source, **kw):
        return {"source": source, "scope": kw.pop("scope", "system"), "file_type": kw.pop("file_type", ""),
                "package": kw.pop("package", ""), **kw}

    def test_snap_ppa_and_tools_require_native_owner_review(self):
        for source in ({"kind": "snap", "name": "code", "classic": True},
                       {"kind": "ppa", "ppa": "a/b", "packages": ["c"]},
                       {"kind": "npm", "name": "@scope/tool", "version": "1.2.3"}):
            with self.subTest(source=source):
                done = fs.perform(self.payload(source), None, self.runner)
                self.assertEqual((done["ok"], done["stopped"]), (False, "native_owner_review_required"))
        self.assertEqual(self.run.calls, [])

    def test_files_are_streamed_to_the_owner_never_run_by_root(self):
        import hashlib
        data = b"APPIMAGE"
        digest = hashlib.sha256(data).hexdigest()
        done = fs.perform(self.payload({"kind": "url", "url": "https://e/x.AppImage", "name": "x"}, scope="user",
                                       file_type="appimage", sha256=digest), io.BytesIO(data), self.runner)
        argv, stdin = self.run.calls[0]
        self.assertIn("--uid=1000", argv)
        self.assertEqual(stdin, data)
        self.assertEqual(argv[-4:], ["file", "/home/owner/Applications", "x.AppImage", digest])
        self.assertEqual(done["installed"], "/home/owner/Applications/x.AppImage")
        self.assertTrue(fs.undo(done, self.runner)["ok"])
        self.assertEqual(self.run.calls[-1][0][-4:], ["remove", "/home/owner/Applications", "x.AppImage", digest])

    def test_root_script_requires_native_review_and_never_runs(self):
        done = fs.perform(self.payload({"kind": "url", "url": "https://e/i.sh", "name": "i"}, file_type="script"),
                          io.BytesIO(b"#!/bin/sh\n"), self.runner)
        self.assertEqual((done["ok"], done["stopped"]), (False, "native_owner_review_required"))
        self.assertEqual(self.run.calls, [])
        with self.assertRaises(fs.ForeignError):
            fs.undo({"undo": None}, self.runner)

    def test_failure_is_reported_not_hidden(self):
        import hashlib
        data = b"APPIMAGE"
        runner = fs.Runner(1000, 1000, "/home/owner", run=FakeRun(code=1))
        done = fs.perform(self.payload({"kind": "url", "url": "https://e/x.AppImage", "name": "x"}, scope="user",
                                       file_type="appimage", sha256=hashlib.sha256(data).hexdigest()),
                          io.BytesIO(data), runner)
        self.assertEqual((done["ok"], done["stopped"]), (False, "file_import_stopped_no_overwrite"))


if __name__ == "__main__":
    unittest.main()
