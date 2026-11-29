"""Materialize one passkey-bindable source artifact in private executor scratch."""
from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import stat
import tarfile
from pathlib import Path

from .dev_lab_policy import LabError, SHA

MAX_ARCHIVE = 64 << 20
MAX_FILE = 16 << 20
MAX_ENTRIES = 8192
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
CLAIMED_PATHS_CHECK = "tools/dev/claimed_paths_check.py"
CLAIMED_PATHS_FINGERPRINT = Path("/usr/share/stynpilot/claimed-paths-source.sha256")
_OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def _qualification_file(name):
    return (name == CLAIMED_PATHS_CHECK or name.startswith("src/stynpilot/")
            and "__pycache__" not in name.split("/") and not name.endswith(".pyc"))


def _file_set_digest(files):
    digest = hashlib.sha256()
    for name, (executable, data) in sorted(files.items()):
        digest.update(name.encode("utf-8") + b"\x00" + bytes([executable]) + data)
    return digest.hexdigest()


def qualification_build_digest(root):
    """Fingerprint the packaged code and the exact confinement check shipped by this build."""
    candidates = [root / CLAIMED_PATHS_CHECK, *(root / "src/stynpilot").rglob("*")]
    files = {}
    for path in candidates:
        if not _qualification_file(path.relative_to(root).as_posix()) or path.is_dir():
            continue
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise LabError("lab_source_member_invalid")
        files[path.relative_to(root).as_posix()] = (bool(info.st_mode & 0o111), hashlib.sha256(path.read_bytes()).digest())
    return _file_set_digest(files)


def qualification_archive_digest(archive):
    """Compare the authority's existing verified source archive with the installed build fingerprint."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source:
        for index, member in enumerate(source):
            if index >= MAX_ENTRIES:
                raise LabError("lab_source_member_limit")
            if not _qualification_file(member.name) or member.isdir():
                continue
            if member.name in files or not member.isfile() or not 0 <= member.size <= MAX_FILE:
                raise LabError("lab_source_member_invalid")
            with source.extractfile(member) as contents:
                files[member.name] = (bool(member.mode & 0o111), hashlib.sha256(contents.read()).digest())
    if CLAIMED_PATHS_CHECK not in files:
        raise LabError("lab_guest_check_missing")
    return _file_set_digest(files)


def stage(archive, scratch, commit, digest):
    """Copy, verify, then unpack a Git tar into a new private job directory.

    The broker must supply the commit and digest from a trusted enrollment. The
    tar comment alone carries no authority. The candidate is data in this step.
    """
    if type(commit) is not str or not SHA.fullmatch(commit):
        raise LabError("lab_exact_commit_required")
    if type(digest) is not str or not SHA256.fullmatch(digest):
        raise LabError("lab_source_digest_required")
    scratch = Path(scratch)
    info = scratch.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise LabError("lab_scratch_not_private")
    with os.fdopen(os.open(archive, _OPEN), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARCHIVE:
            raise LabError("lab_source_archive_invalid")
        # Freeze the bytes during the digest check. Reopening the input would
        # admit a different archive if it changed between verification and use.
        frozen = scratch / "source.tar"
        with frozen.open("xb") as copy:
            checksum = hashlib.sha256()
            total = 0
            while block := source.read(65536):
                total += len(block)
                if total > MAX_ARCHIVE:
                    raise LabError("lab_source_archive_invalid")
                checksum.update(block)
                copy.write(block)
        if total != info.st_size or checksum.hexdigest() != digest:
            raise LabError("lab_source_digest_mismatch")

    output = scratch / "src"
    output.mkdir(mode=0o700)
    files = set()
    with tarfile.open(frozen, "r:") as contents:
        for index, member in enumerate(contents):
            if index >= MAX_ENTRIES:
                raise LabError("lab_source_member_limit")
            if contents.pax_headers.get("comment") != commit:
                raise LabError("lab_source_commit_mismatch")
            name = member.name.split("/")
            if (any(part in ("", ".", "..", ".git") for part in name)
                    or len(member.name) > 1024 or len(name) > 24 or member.name in files
                    or member.type not in (tarfile.DIRTYPE, tarfile.REGTYPE)
                    or member.issparse() or not 0 <= member.size <= MAX_FILE
                    or (member.isdir() and member.size != 0)):
                raise LabError("lab_source_member_invalid")
            files.add(member.name)
            target = output.joinpath(*name)
            if member.isdir():
                target.mkdir(mode=0o755, parents=True, exist_ok=True)
                continue
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with contents.extractfile(member) as data, target.open("xb") as stream:
                shutil.copyfileobj(data, stream, length=65536)
            target.chmod(0o555 if member.mode & 0o111 else 0o444)
    if not files:
        raise LabError("lab_source_archive_invalid")
    frozen.unlink()
    return output
