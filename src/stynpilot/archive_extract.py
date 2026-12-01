"""Offline bounded TAR/ZIP extraction into one new workspace directory.

No archive links, devices, sparse files, special permissions, ownership,
timestamps, absolute paths, protected names, overwrite or external commands.
Only runs as the existing confined runner UID, never the installer.
"""
from __future__ import annotations

import os
import re
import stat
import sys
import tarfile
import zipfile

from .workspace import WorkspaceError, parts_of

RECIPE = "archive-extract"
MAX_ARCHIVE = 128 << 20
MAX_TOTAL = 256 << 20
MAX_FILE = 64 << 20
MAX_MEMBERS = 4096
MAX_DEPTH = 32
_PART = re.compile(r"[A-Za-z0-9_+.-]{1,120}\Z")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def checked_parts(name):
    parts = parts_of(name)
    if (not parts or len(parts) > MAX_DEPTH or name.rstrip("/") != "/".join(parts)
            or any(not _PART.fullmatch(part) or part in ("review_inputs", ".git")
                   for part in parts)):
        raise WorkspaceError("archive_path_refused")
    return tuple(parts)


def validate(args):
    if len(args) != 2:
        raise WorkspaceError("archive_arguments_invalid")
    source, target = map(checked_parts, args)
    if len(target) != 1 or target[0].startswith(".") or args[1] != target[0]:
        raise WorkspaceError("archive_destination_must_be_new_top_level_folder")
    if not args[0].endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".zip")):
        raise WorkspaceError("archive_type_refused")
    if args[0] != "/".join(source) or source[0] == target[0]:
        raise WorkspaceError("archive_path_refused")
    return source, target[0]


def directory(root, parts, *, create=False):
    fd = os.dup(root)
    try:
        for part in parts:
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            nxt = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def copy_exact(src, dst, size):
    left = size
    while left:
        block = src.read(min(left, 65536))
        if not block or len(block) > left:
            raise WorkspaceError("archive_size_mismatch")
        dst.write(block)
        left -= len(block)
    if src.read(1):
        raise WorkspaceError("archive_size_mismatch")


def extract_members(root, entries):
    seen = set()
    total = 0
    for name, kind, size, opener in entries:
        parts = checked_parts(name)
        if len(seen) >= MAX_MEMBERS or parts in seen:
            raise WorkspaceError("archive_member_limit_or_duplicate")
        seen.add(parts)
        if kind not in ("dir", "file") or size < 0 or size > MAX_FILE or total + size > MAX_TOTAL:
            raise WorkspaceError("archive_member_type_or_size_refused")
        if kind == "dir":
            if size:
                raise WorkspaceError("archive_directory_size_invalid")
            os.close(directory(root, parts, create=True))
            continue
        parent = directory(root, parts[:-1], create=True)
        try:
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=parent)
            with os.fdopen(fd, "wb") as dst, opener() as src:
                copy_exact(src, dst, size)
            total += size
        finally:
            os.close(parent)
    return {"members": len(seen), "bytes": total}


def tar_entries(archive):
    for entry in archive:
        kind = "dir" if entry.isdir() else "file" if entry.isfile() and not entry.issparse() else "refused"
        yield entry.name, kind, entry.size, lambda e=entry: archive.extractfile(e)


def zip_entries(archive):
    for entry in archive.infolist():
        mode = stat.S_IFMT(entry.external_attr >> 16)
        kind = ("dir" if entry.is_dir() else "file") if mode in (0, stat.S_IFREG, stat.S_IFDIR) else "refused"
        if (entry.flag_bits & 1 or (mode == stat.S_IFDIR and not entry.is_dir())
                or (mode == stat.S_IFREG and entry.is_dir())):
            kind = "refused"
        yield entry.orig_filename, kind, entry.file_size, lambda e=entry: archive.open(e)


def extract(args, workspace):
    source, target = validate(args)
    root = os.open(workspace, _DIR)
    try:
        parent = directory(root, source[:-1])
        try:
            fd = os.open(source[-1], _READ, dir_fd=parent)
        finally:
            os.close(parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= MAX_ARCHIVE:
                raise WorkspaceError("archive_source_refused")
            # Publish only to an exclusive destination; if a malformed archive
            # stops extraction, partial results are explicitly reported and
            # retained for inspection, never automatically overwrite or delete.
            os.mkdir(target, 0o700, dir_fd=root)
            dest = os.open(target, _DIR, dir_fd=root)
            try:
                if args[0].endswith(".zip"):
                    with zipfile.ZipFile(stream) as archive:
                        result = extract_members(dest, zip_entries(archive))
                else:
                    with tarfile.open(fileobj=stream, mode="r|*") as archive:
                        result = extract_members(dest, tar_entries(archive))
            except (OSError, ValueError, RuntimeError, tarfile.TarError, zipfile.BadZipFile, EOFError, WorkspaceError):
                raise WorkspaceError("archive_stopped_partial_destination_retained") from None
            finally:
                os.close(dest)
        return dict(result, destination=target)
    finally:
        os.close(root)


def main():
    import json
    try:
        print(json.dumps(extract(sys.argv[1:], os.getcwd())))
        return 0
    except WorkspaceError as error:
        print(error.code, file=sys.stderr)
    except (OSError, ValueError):
        print("archive_source_or_destination_refused", file=sys.stderr)
    return 1
