"""Bulk editing: preflight all files and report partial outcomes honestly."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from stynpilot.workspace import Workspace, WorkspaceError


class BatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ws = Workspace(str(self.root))
        for name in ("a.txt", "b.txt"):
            self.ws.write(name, "old text")

    def item(self, name, **overrides):
        return dict({"path": name, "sha256": hashlib.sha256(b"old text").hexdigest(),
                     "old": "old", "new": "new"}, **overrides)

    def test_success_and_preservation(self):
        os.chmod(self.root / "a.txt", 0o755)
        got = self.ws.edit_batch([self.item("a.txt"), self.item("b.txt")])
        self.assertEqual(got["state"], "done")
        self.assertEqual(len(got["completed"]), 2)
        self.assertEqual((self.root / "a.txt").read_text(), "new text")
        self.assertEqual((self.root / "b.txt").read_text(), "new text")
        self.assertTrue((self.root / "a.txt").stat().st_mode & 0o111)
        self.assertEqual(got["completed"][0]["sha256"], hashlib.sha256(b"new text").hexdigest())

    def test_stale_or_invalid_later_file_prevents_all_writes(self):
        for bad in (self.item("b.txt", sha256="0"*64), self.item("b.txt", old="missing"),
                    self.item(".env"), self.item("../outside"), self.item("a.txt"),
                    self.item("review_inputs/private.txt"), self.item("b.txt", replace_all=1)):
            with self.subTest(bad=bad), self.assertRaises(WorkspaceError):
                self.ws.edit_batch([self.item("a.txt"), bad])
            self.assertEqual((self.root / "a.txt").read_text(), "old text")

    def test_partial_failure_is_explicit(self):
        put = self.ws._put
        def fail_second(parent, name, data, **kw):
            if name == "b.txt":
                raise WorkspaceError("could_not_write")
            return put(parent, name, data, **kw)
        with patch.object(self.ws, "_put", side_effect=fail_second):
            result = self.ws.edit_batch([self.item("a.txt"), self.item("b.txt")])
        self.assertEqual(result["state"], "partial")
        self.assertEqual([row["path"] for row in result["completed"]], ["a.txt"])
        self.assertEqual(result["remaining"], ["b.txt"])
        self.assertEqual((self.root / "b.txt").read_text(), "old text")

    def test_changed_after_preflight_is_not_overwritten(self):
        put = self.ws._put
        def concurrent_edit(parent, name, data, **kw):
            put(parent, name, data, **kw)
            if name == "a.txt":
                (self.root / "b.txt").write_text("owner changed this")
        with patch.object(self.ws, "_put", side_effect=concurrent_edit):
            result = self.ws.edit_batch([self.item("a.txt"), self.item("b.txt")])
        self.assertEqual(result["state"], "partial")
        self.assertEqual(result["error"], "batch_edit_stale_file")
        self.assertEqual((self.root / "b.txt").read_text(), "owner changed this")

    def test_links_and_expansion_limits(self):
        (self.root / "link.txt").symlink_to("b.txt")
        with self.assertRaises(WorkspaceError):
            self.ws.edit_batch([self.item("a.txt"), self.item("link.txt")])
        with self.assertRaisesRegex(WorkspaceError, "batch_edit_byte_limit"):
            self.ws.edit_batch([self.item("a.txt", new="x"*1048576)])
        self.assertEqual((self.root / "a.txt").read_text(), "old text")
