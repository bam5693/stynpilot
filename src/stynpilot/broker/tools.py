"""Root-held, digest-pinned developer tools (Dev43; review Dev41 B3).

OpenCode is installed by the INSTALLER, after one owner approval, from the exact official npm tarball pinned here
(sha512 from the registry), fetched by the confined fetch unit and verified in root. Only ``package/bin/opencode`` is
taken, written root-owned 0755 under ``/var/lib/stynpilot-tools`` (never in a workspace an AI can edit), and its
sha256 is recorded. Before every coding job the installer re-hashes the file and binds it read-only.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path

from . import npm_plans

ROOT = Path("/var/lib/stynpilot-tools")
OPENCODE_VERSION = "1.19.6"
OPENCODE_URL = "https://registry.npmjs.org/opencode-linux-x64/-/opencode-linux-x64-%s.tgz" % OPENCODE_VERSION
OPENCODE_SHA512 = ("494412d36deee3afb6fb03147a3d429bc5521691d477673a70ee26dabeecb916"
                   "8282b7488d1d625ebede6e5df5c5bfe01f36984bae719e3d5fc51a87a73854d4")
MEMBER = "package/bin/opencode"
MAX_BINARY = 400 << 20


class ToolError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def folder(root=ROOT):
    return Path(root) / ("opencode-" + OPENCODE_VERSION)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def binary_from_tarball(data):
    """The one executable member of the verified package tarball (regular file, bounded)."""
    try:
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)), mode="r:") as archive:
            member = archive.getmember(MEMBER)
            if not member.isreg() or member.size > MAX_BINARY:
                raise ToolError("opencode_package_unexpected")
            return archive.extractfile(member).read()
    except (KeyError, tarfile.TarError, OSError, EOFError):
        raise ToolError("opencode_package_unexpected") from None


def install_opencode(root=ROOT, *, fetch=npm_plans.fetch_verified):
    root = Path(root)
    root.mkdir(mode=0o755, exist_ok=True)
    os.chmod(root, 0o755)
    scratch = root / ".tmp-opencode"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(mode=0o700)
    try:
        try:
            fetch({OPENCODE_URL: OPENCODE_SHA512}, scratch)
        except npm_plans.PlanRefused as error:
            raise ToolError(error.code) from None
        d = OPENCODE_SHA512
        tarball = (scratch / "_cacache" / "content-v2" / "sha512" / d[:2] / d[2:4] / d[4:]).read_bytes()
        if hashlib.sha512(tarball).hexdigest() != OPENCODE_SHA512:
            raise ToolError("opencode_package_integrity_mismatch")
        binary = binary_from_tarball(tarball)
        staged = scratch / "opencode"
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
        with os.fdopen(fd, "wb") as out:
            out.write(binary)
        os.chmod(staged, 0o755)
        digest = hashlib.sha256(binary).hexdigest()
        (scratch / "tool.json").write_text(json.dumps({"version": OPENCODE_VERSION, "sha256": digest,
                                                       "package_sha512": OPENCODE_SHA512}))
        shutil.rmtree(scratch / "_cacache")
        os.chmod(scratch, 0o755)
        target = folder(root)
        old = root / ".old-opencode"
        shutil.rmtree(old, ignore_errors=True)
        if target.exists():
            os.rename(target, old)
        os.rename(scratch, target)                                # atomic publication
        shutil.rmtree(old, ignore_errors=True)
        return {"version": OPENCODE_VERSION, "sha256": digest}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def verified_opencode(root=ROOT):
    """Path of the installed binary after re-hashing it against its record; root-owned, not writable by others."""
    base = folder(root)
    try:
        record = json.loads((base / "tool.json").read_text())
        path = base / "opencode"
        info = os.lstat(path)
    except (OSError, ValueError):
        raise ToolError("opencode_not_installed") from None
    for p in (Path(root), base, path):
        st = os.lstat(p)
        if st.st_uid != 0 or st.st_mode & 0o022 or os.path.islink(p):
            raise ToolError("opencode_storage_unsafe")
    if not os.path.isfile(path) or info.st_nlink != 1 or record.get("version") != OPENCODE_VERSION \
            or _sha256(path) != record.get("sha256"):
        raise ToolError("opencode_binary_changed")
    return str(path)
