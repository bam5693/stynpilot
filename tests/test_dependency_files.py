"""Dev43 (review Dev42 B1): dependency files are read by the owner-uid helper, fd-relative, as byte snapshots."""
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from stynpilot import projects_helper
from stynpilot.projects_helper import Refuse


class DependencyFileSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        os.chmod(self.home, 0o755)
        self.projects = self.home / "StyNpilot-Projects"
        self.projects.mkdir(mode=0o700)
        self.ws = self.projects / "app"
        self.ws.mkdir(mode=0o700)
        (self.ws / "package.json").write_text('{"name": "app"}')
        (self.ws / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {}}')
        self.request = {"op": "dependency_files", "home": str(self.home), "projects": str(self.projects), "name": "app"}

    def read(self):
        return projects_helper.op_dependency_files(dict(self.request))

    def test_exact_snapshots_and_npmrc_presence(self):
        out = self.read()
        self.assertEqual(sorted(out["files"]), ["package-lock.json", "package.json"])
        self.assertFalse(out["npmrc"])
        os.symlink("/nonexistent", self.ws / ".npmrc")              # any kind of entry counts
        self.assertTrue(self.read()["npmrc"])

    def test_links_special_files_and_hard_links_are_refused(self):
        secret = self.home / "secret.json"
        secret.write_text("{}")
        (self.ws / "package-lock.json").unlink()
        os.symlink(secret, self.ws / "package-lock.json")
        with self.assertRaises(Refuse):
            self.read()
        (self.ws / "package-lock.json").unlink()
        os.mkfifo(self.ws / "package-lock.json")
        done = []
        t = threading.Thread(target=lambda: done.append(self.assertRaises(Refuse, self.read)))
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive(), "a FIFO must never block the read")
        (self.ws / "package-lock.json").unlink()
        os.link(secret, self.ws / "package-lock.json")
        with self.assertRaises(Refuse):
            self.read()

    def test_renamed_or_linked_parents_are_refused(self):
        moved = self.projects / "elsewhere"
        self.ws.rename(moved)
        os.symlink(moved, self.ws)
        with self.assertRaises(Refuse):
            self.read()
        os.unlink(self.ws)
        os.symlink(self.home, self.ws)                               # workspace pointing at the home folder
        with self.assertRaises(Refuse):
            self.read()

    def test_size_cap(self):
        (self.ws / "package.json").write_bytes(b" " * ((1 << 20) + 1))
        with self.assertRaises(Refuse):
            self.read()
