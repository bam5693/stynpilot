"""Dev43: OpenCode is a root-held, digest-pinned tool, never a workspace file (review Dev41 B3)."""
import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot.broker import tools


def package(binary=b"\x7fELF fake opencode", extra=()):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        info = tarfile.TarInfo(tools.MEMBER)
        info.size, info.mode = len(binary), 0o755
        archive.addfile(info, io.BytesIO(binary))
        for info in extra:
            archive.addfile(info)
    return gzip.compress(raw.getvalue())


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp()) / "tools"
        self.addCleanup(shutil.rmtree, self.root.parent, True)
        self.tarball = package()
        self.digest = hashlib.sha512(self.tarball).hexdigest()
        self.pins = patch.multiple(tools, OPENCODE_SHA512=self.digest)
        self.pins.start()
        self.addCleanup(self.pins.stop)

    def fetch(self, data):
        def fake(integrities, scratch):
            self.assertEqual(integrities, {tools.OPENCODE_URL: self.digest})
            d = hashlib.sha512(data).hexdigest()
            path = scratch / "_cacache" / "content-v2" / "sha512" / self.digest[:2] / self.digest[2:4] / self.digest[4:]
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            if d != self.digest:
                raise tools.npm_plans.PlanRefused("npm_plan_integrity_mismatch")
        return fake

    def owned_by_root(self):
        real = os.lstat

        def fake(path, *a, **k):
            st = real(path, *a, **k)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime,
                                   st.st_mtime, st.st_ctime))
        return patch.object(tools.os, "lstat", fake)

    def test_install_publishes_only_the_verified_binary(self):
        done = tools.install_opencode(self.root, fetch=self.fetch(self.tarball))
        target = tools.folder(self.root)
        self.assertEqual(sorted(p.name for p in target.iterdir()), ["opencode", "tool.json"])
        self.assertEqual(done["sha256"], hashlib.sha256(b"\x7fELF fake opencode").hexdigest())
        self.assertEqual(oct((target / "opencode").stat().st_mode & 0o777), "0o755")
        with self.owned_by_root():
            self.assertEqual(tools.verified_opencode(self.root), str(target / "opencode"))

    def test_tampering_or_unsafe_storage_is_refused_before_any_job(self):
        tools.install_opencode(self.root, fetch=self.fetch(self.tarball))
        binary = tools.folder(self.root) / "opencode"
        binary.write_bytes(b"replaced after install")
        with self.owned_by_root(), self.assertRaisesRegex(tools.ToolError, "opencode_binary_changed"):
            tools.verified_opencode(self.root)
        tools.install_opencode(self.root, fetch=self.fetch(self.tarball))
        if os.getuid() != 0:
            with self.assertRaisesRegex(tools.ToolError, "opencode_storage_unsafe"):
                tools.verified_opencode(self.root)                     # not root-owned (test account)
        with self.owned_by_root():
            os.chmod(binary, 0o777)
            with self.assertRaisesRegex(tools.ToolError, "opencode_storage_unsafe"):
                tools.verified_opencode(self.root)
            os.chmod(binary, 0o755)
            os.rename(binary, binary.with_name("real"))
            os.symlink(binary.with_name("real"), binary)
            with self.assertRaises(tools.ToolError):
                tools.verified_opencode(self.root)

    def test_wrong_package_or_shape_installs_nothing_and_keeps_the_previous(self):
        tools.install_opencode(self.root, fetch=self.fetch(self.tarball))
        before = (tools.folder(self.root) / "tool.json").read_text()
        with self.assertRaises(tools.ToolError):
            tools.install_opencode(self.root, fetch=self.fetch(b"some other package"))
        link = tarfile.TarInfo(tools.MEMBER)
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
        with self.assertRaises(tools.ToolError):
            tools.binary_from_tarball(gzip.compress(b"not a tar"))
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            archive.addfile(link)
        with self.assertRaises(tools.ToolError):
            tools.binary_from_tarball(gzip.compress(raw.getvalue()))
        self.assertEqual((tools.folder(self.root) / "tool.json").read_text(), before)
        self.assertFalse((self.root / ".tmp-opencode").exists())
