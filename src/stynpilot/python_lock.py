"""Strict, bounded, hash-locked Python dependency plans.

This module parses data only; it never evaluates requirement directives,
imports packages, runs setup/build code, or consults project pip configuration.
A complete transitive lock is required for the eventual offline pip resolver.
"""
from __future__ import annotations
import hashlib
import re
from pathlib import Path
import os
import stat

MAX_LOCK = 1 << 20
MAX_PACKAGES = 512
MAX_HASHES = 64
NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
VERSION = r"[0-9][A-Za-z0-9.+!_-]{0,63}"
LINE = re.compile(r"("+NAME+r")==("+VERSION+r")((?:[ \t]+--hash=sha256:[a-f0-9]{64})+)\Z")
HASH = re.compile(r"--hash=sha256:([a-f0-9]{64})")

class LockRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code=code

def need(ok,code="python_lock_invalid"):
    if not ok:
        raise LockRefused(code)

def normalize(name):
    return re.sub(r"[-_.]+","-",name).lower()

def parse(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_LOCK,"python_lock_size_invalid")
    try:
        text=raw.decode("ascii")
    except UnicodeError:
        raise LockRefused("python_lock_invalid") from None
    records={}
    pending=""
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith("#"):
            need(not pending,"python_lock_invalid_continuation")
            continue
        need(all(c=="\t" or 32<=ord(c)<127 for c in line))
        if line.endswith("\\"):
            pending+=line[:-1].strip()+" "
            need(len(pending)<=MAX_HASHES*100+256,"python_lock_line_too_large")
            continue
        full=(pending+line).strip()
        pending=""
        match=LINE.fullmatch(full)
        need(match is not None,"python_lock_exact_hashes_required")
        name,version,tail=match.groups()
        name=normalize(name)
        hashes=tuple(sorted(set(HASH.findall(tail))))
        need(0<len(hashes)<=MAX_HASHES,"python_lock_hash_count_invalid")
        need(name not in records,"python_lock_duplicate_name")
        records[name]={"name":name,"version":version,"sha256":list(hashes)}
        need(len(records)<=MAX_PACKAGES,"python_lock_too_many_packages")
    need(not pending and records,"python_lock_invalid")
    return [records[k] for k in sorted(records)]

def plan(raw):
    entries=parse(raw)
    return {"lock_sha256":hashlib.sha256(raw).hexdigest(),"packages":entries,
            "format":"python-exact-wheel-v1"}

def snapshot(workspace):
    """Read only the fixed lock file, without following links or special files."""
    fd=None
    try:
        fd=os.open(workspace,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        lock=os.open("requirements.txt",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        with os.fdopen(lock,"rb") as stream:
            info=os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=MAX_LOCK,
                 "python_lock_unsafe_file")
            raw=stream.read(MAX_LOCK+1)
            after=os.fstat(stream.fileno())
            current=os.stat("requirements.txt",dir_fd=fd,follow_symlinks=False)
            sig=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
            need(sig(info)==sig(after)==sig(current),"python_lock_changed")
        return raw
    except OSError:
        raise LockRefused("python_lock_unreadable") from None
    finally:
        if fd is not None:os.close(fd)

def requirements(entries):
    """Regenerate inert canonical input; never pass the original project's directives to pip."""
    lines=[]
    for item in entries:
        lines.append(item["name"]+"=="+item["version"]+" "+" ".join("--hash=sha256:"+h for h in item["sha256"]))
    raw=("\n".join(lines)+"\n").encode("ascii")
    parse(raw)
    return raw
