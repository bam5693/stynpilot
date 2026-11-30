"""Extract a signed portable Linux bundle as immutable data."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import tarfile

from .software_profiles import ProfileError

ENTRY = re.compile(r"[a-zA-Z0-9_.+@-]+(?:/[a-zA-Z0-9_.+@-]+)*\Z")
MAX_ENTRIES = 4096
MAX_EXPANDED = 8 << 30


def relative(name):
    return (type(name) is str and 1 <= len(name) <= 240 and ENTRY.fullmatch(name)
            and not any(part in (".", "..") for part in name.split("/")))


class BundleMember(tarfile.TarInfo):
    def _proc_member(self, archive):
        if self.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE):
            raise tarfile.ReadError("unsupported portable bundle entry")
        return super()._proc_member(archive)


def unpack(archive, directory, entrypoint, *, usable_bytes):
    """Keep expansion confined to a private staging directory. Symlinks are assembled last."""
    files, links, seen = set(), {}, set()
    directory.mkdir(mode=0o700)
    try:
        with archive.open("rb") as stream:
            signature = stream.read(4)
        encoding = "r|zst" if signature == b"\x28\xb5\x2f\xfd" else "r|gz"
        with tarfile.open(archive, encoding, tarinfo=BundleMember) as tar:
            for member in tar:
                name = member.name.removeprefix("./").rstrip("/")
                if name in ("", ".") and member.isdir():
                    continue
                if (not relative(name) or name in seen or len(seen) >= MAX_ENTRIES
                        or not 0 <= member.size <= usable_bytes):
                    raise ProfileError("software_bundle_invalid_or_too_large")
                seen.add(name)
                target = directory / name
                if member.isdir():
                    if member.size:
                        raise ProfileError("software_bundle_invalid_or_too_large")
                    target.mkdir(parents=True, exist_ok=True)
                elif member.issym():
                    link = member.linkname
                    destination = posixpath.normpath(posixpath.join(posixpath.dirname(name), link))
                    if (member.size or link.startswith("/") or not relative(destination)
                            or not 1 <= len(link) <= 240 or not ENTRY.fullmatch(link)):
                        raise ProfileError("software_bundle_link_unsafe")
                    links[name] = link
                else:
                    usable_bytes -= member.size
                    target.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as out, tar.extractfile(member) as item:
                        for block in iter(lambda: item.read(1 << 20), b""):
                            out.write(block)
                        out.flush()
                        os.fsync(out.fileno())
                    target.chmod(0o555 if member.mode & 0o111 else 0o444)
                    files.add(name)
        for name, link in links.items():
            target = directory / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(link)
        for name in links:
            target = (directory / name).resolve(strict=True)
            if not target.is_relative_to(directory) or target.relative_to(directory).as_posix() not in files:
                raise ProfileError("software_bundle_link_unsafe")
        if entrypoint not in files or not (directory / entrypoint).stat().st_mode & 0o111:
            raise ProfileError("software_bundle_entrypoint_missing")
        for parent, _, _ in os.walk(directory, followlinks=False):
            Path(parent).chmod(0o755)
        return fingerprint(directory)
    except ProfileError:
        raise
    except (OSError, ValueError, RuntimeError, tarfile.TarError):
        raise ProfileError("software_bundle_extraction_failed") from None


def fingerprint(directory):
    top = directory.lstat()
    if not stat.S_ISDIR(top.st_mode) or top.st_uid != os.geteuid() or top.st_mode & 0o022:
        raise ProfileError("software_bundle_unsafe")
    rows = []
    count = size = 0
    for parent, dirs, files in os.walk(directory, followlinks=False):
        base = Path(parent)
        for name in sorted(dirs + files):
            target = base / name
            info = target.lstat()
            rel = target.relative_to(directory).as_posix()
            count += 1
            if not relative(rel) or count > MAX_ENTRIES or info.st_uid != os.geteuid():
                raise ProfileError("software_bundle_unsafe")
            if stat.S_ISLNK(info.st_mode):
                rows.append((rel, "link", os.readlink(target)))
                continue
            if info.st_mode & 0o7022:
                raise ProfileError("software_bundle_unsafe")
            if stat.S_ISDIR(info.st_mode):
                rows.append((rel, "dir", info.st_mode & 0o777))
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                size += info.st_size
                if size > MAX_EXPANDED:
                    raise ProfileError("software_bundle_invalid_or_too_large")
                with target.open("rb") as stream:
                    rows.append((rel, info.st_mode & 0o777, hashlib.file_digest(stream, "sha256").hexdigest()))
            else:
                raise ProfileError("software_bundle_unsafe")
    if not rows:
        raise ProfileError("software_bundle_unsafe")
    return hashlib.sha256(json.dumps(sorted(rows), separators=(",", ":")).encode()).hexdigest()
