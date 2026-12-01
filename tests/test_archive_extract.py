import io
import os
import stat
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from stynpilot import archive_extract as ex, runner
from stynpilot.workspace import WorkspaceError


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def tar(self, entries):
        with tarfile.open(self.root / "input.tar.gz", "w:gz") as archive:
            for name, data, kind in entries:
                info = tarfile.TarInfo(name)
                info.type = kind
                info.mode = 0o6777
                if kind == tarfile.REGTYPE:
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
                else:
                    info.linkname = "../outside"
                    archive.addfile(info)

    def test_tar_regular_data_only(self):
        self.tar([("folder", b"", tarfile.DIRTYPE), ("folder/a.txt", b"abc", tarfile.REGTYPE)])
        self.assertEqual(ex.extract(["input.tar.gz", "out"], str(self.root)),
                         {"members": 2, "bytes": 3, "destination": "out"})
        f = self.root / "out/folder/a.txt"
        self.assertEqual(f.read_bytes(), b"abc")
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            ex.extract(["input.tar.gz", "out"], str(self.root))

    def test_zip_regular_data_only(self):
        with zipfile.ZipFile(self.root / "input.zip", "w") as archive:
            archive.writestr("nested/", b"")
            archive.writestr("nested/file.txt", b"good")
        self.assertEqual(ex.extract(["input.zip", "out"], str(self.root))["bytes"], 4)

    def test_tar_rejects_paths_types_and_duplicates(self):
        for i, (name, kind) in enumerate([
            ("../outside", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
            ("folder/.env", tarfile.REGTYPE), (".git/config", tarfile.REGTYPE),
            ("review_inputs/a", tarfile.REGTYPE), ("link", tarfile.SYMTYPE),
            ("hard", tarfile.LNKTYPE), ("fifo", tarfile.FIFOTYPE),
            ("device", tarfile.CHRTYPE), ("same", tarfile.REGTYPE),
        ]):
            with self.subTest(name=name):
                self.tar([("same", b"first", tarfile.REGTYPE), (name, b"x", kind)])
                with self.assertRaisesRegex(WorkspaceError, "archive_stopped_partial_destination_retained"):
                    ex.extract(["input.tar.gz", "out%d" % i], str(self.root))
                self.assertEqual((self.root / ("out%d/same" % i)).read_bytes(), b"first")
        self.assertFalse((self.root / "outside").exists())

    def test_zip_symlink_refused(self):
        entry = zipfile.ZipInfo("link")
        entry.create_system = 3
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(self.root / "input.zip", "w") as archive:
            archive.writestr(entry, "../outside")
        with self.assertRaisesRegex(WorkspaceError, "archive_stopped"):
            ex.extract(["input.zip", "out"], str(self.root))

    def test_bounds_and_existing_symlinks(self):
        self.tar([("a", b"abc", tarfile.REGTYPE)])
        with patch.object(ex, "MAX_FILE", 2):
            with self.assertRaisesRegex(WorkspaceError, "archive_stopped"):
                ex.extract(["input.tar.gz", "out"], str(self.root))
        (self.root / "link.tar").symlink_to("input.tar.gz")
        with self.assertRaises(OSError):
            ex.extract(["link.tar", "other"], str(self.root))
        (self.root / "occupied").symlink_to("out")
        with self.assertRaises(FileExistsError):
            ex.extract(["input.tar.gz", "occupied"], str(self.root))
        with patch.object(ex, "MAX_MEMBERS", 0):
            with self.assertRaisesRegex(WorkspaceError, "archive_stopped"):
                ex.extract(["input.tar.gz", "limited"], str(self.root))

    def test_runner_validates_exact_arguments(self):
        self.assertEqual(runner.build_argv(ex.RECIPE, ["input.tar.gz", "out"], str(self.root))[-2:],
                         ("input.tar.gz", "out"))
        for args in ([], ["input.tar.gz"], ["input.tar.gz", "../out"], ["input.tar.gz", ".git"],
                     ["input.tar.gz", "nested/out"], ["/etc/x.tar", "out"],
                     ["input.tar.gz", "out", "extra"], ["input.sh", "out"]):
            with self.subTest(args=args), self.assertRaises(runner.RunnerError):
                runner.build_argv(ex.RECIPE, args, str(self.root))
