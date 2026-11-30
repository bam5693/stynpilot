"""Extract a signed portable Linux bundle as immutable data."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import tarfile
import time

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


class BoundedStream:
    def __init__(self, stream, cap):
        self.stream, self.left = stream, cap
        self.deadline = time.monotonic() + 180

    def read(self, size):
        if time.monotonic() > self.deadline:
            raise ProfileError("software_bundle_extraction_timed_out")
        data = self.stream.read(min(size, self.left + 1))
        self.left -= len(data)
        if self.left < 0:
            raise ProfileError("software_bundle_invalid_or_too_large")
        return data


def _checked_links(entries, files, links):
    """Resolve against a complete directory and link graph before publishing any physical link."""
    parents = {parent.as_posix() for name in entries for parent in Path(name).parents if parent.as_posix() != "."}
    directories = (entries - files - links.keys()) | parents
    if directories.intersection(files | links.keys()):
        raise ProfileError("software_bundle_link_unsafe")
    destinations = {}
    for name, text in links.items():
        steps = Path(name).parts[:-1]
        fragments = text.split("/")
        for index, fragment in enumerate(fragments):
            if fragment == "..":
                if not steps:
                    raise ProfileError("software_bundle_link_unsafe")
                steps = steps[:-1]
            elif fragment != ".":
                steps += (fragment,)
            if index < len(fragments) - 1 and steps and "/".join(steps) not in directories:
                raise ProfileError("software_bundle_link_unsafe")
        destinations[name] = "/".join(steps)
    for name in links:
        followed = set()
        while name in destinations:
            if name in followed:
                raise ProfileError("software_bundle_link_unsafe")
            followed.add(name)
            name = destinations[name]
        if name not in files:
            raise ProfileError("software_bundle_link_unsafe")
    return directories


def unpack(archive, directory, entrypoint, *, usable_bytes):
    """Keep expansion confined to a private staging directory. Symlinks are assembled last."""
    files, links, seen = set(), {}, set()
    directory.mkdir(mode=0o700)
    try:
        with archive.open("rb") as stream:
            signature = stream.read(4)
        decode = gzip.open
        if signature == b"\x28\xb5\x2f\xfd":
            try:
                from compression.zstd import open as decode
            except ImportError:
                raise ProfileError("software_bundle_zstd_unavailable") from None
        with decode(archive, "rb") as stream, tarfile.open(
                fileobj=BoundedStream(stream, usable_bytes + (8 << 20)), mode="r|", tarinfo=BundleMember) as tar:
            for index, member in enumerate(tar, start=1):
                if index > MAX_ENTRIES or not 0 <= member.size <= usable_bytes or (not member.isfile() and member.size):
                    raise ProfileError("software_bundle_invalid_or_too_large")
                name = member.name.removeprefix("./").rstrip("/")
                if name in ("", ".") and member.isdir():
                    continue
                if not relative(name) or name in seen:
                    raise ProfileError("software_bundle_invalid_or_too_large")
                seen.add(name)
                target = directory / name
                if member.isdir():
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
        for parent in sorted(_checked_links(seen, files, links)):
            (directory / parent).mkdir(parents=True, exist_ok=True)
        for name, link in links.items():
            target = directory / name
            target.symlink_to(link)
        if entrypoint not in files or not (directory / entrypoint).stat().st_mode & 0o111:
            raise ProfileError("software_bundle_entrypoint_missing")
        for parent, _, _ in os.walk(directory, followlinks=False):
            if Path(parent) != directory:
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
