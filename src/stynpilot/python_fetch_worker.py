"""Data-only PyPI fetch worker for exact, hash-locked, pure Python wheels.

Runs in a separately qualified network cell. The only inputs are a bounded lock
and the two registry host connections supplied by the trusted launcher. The
worker does not run pip, unpack wheels, read the project or execute package code.
"""
from __future__ import annotations
import hashlib
import json
import sys
import tarfile
import tempfile
import time
from urllib.parse import quote,urlsplit
from . import python_lock as lock
from .python_offline import WHEEL, MAX_WHEEL, MAX_TOTAL
from .lab_guest_fetch import pinned_opener, network_ready

METADATA_LIMIT=2<<20
HOSTS=("pypi.org","files.pythonhosted.org")
TIMEOUT=1200

def metadata(entry, opener):
    url="https://pypi.org/pypi/"+quote(entry["name"],safe="")+"/"+quote(entry["version"],safe="")+"/json"
    with opener(url) as response:
        lock.need(getattr(response,"status",200)==200,"python_registry_lookup_failed")
        raw=response.read(METADATA_LIMIT+1)
    lock.need(len(raw)<=METADATA_LIMIT,"python_registry_metadata_too_large")
    try:
        obj=json.loads(raw)
    except (ValueError,UnicodeError):
        raise lock.LockRefused("python_registry_metadata_invalid") from None
    lock.need(type(obj) is dict,"python_registry_metadata_invalid")
    info=obj.get("info")
    lock.need(type(info) is dict and type(info.get("name")) is str and
              lock.normalize(info["name"])==entry["name"] and info.get("version")==entry["version"],
              "python_registry_identity_mismatch")
    urls=obj.get("urls")
    lock.need(type(urls) is list and len(urls)<=2048,"python_registry_metadata_invalid")
    matches=[]
    for row in urls:
        if type(row) is not dict or row.get("yanked") or row.get("packagetype")!="bdist_wheel":
            continue
        name=row.get("filename")
        match=WHEEL.fullmatch(name) if type(name) is str else None
        if not match or lock.normalize(match.group(1))!=entry["name"] or match.group(2)!=entry["version"]:
            continue
        hashes=row.get("digests")
        if type(hashes) is not dict or hashes.get("sha256") not in entry["sha256"]:
            continue
        url=row.get("url")
        lock.need(type(url) is str and len(url)<=2048,"python_registry_url_invalid")
        try:
            parts=urlsplit(url)
            valid=(parts.scheme=="https" and parts.netloc=="files.pythonhosted.org"
                   and not parts.query and not parts.fragment and parts.path.startswith("/packages/")
                   and parts.path.rsplit("/",1)[-1]==name and "%" not in parts.path
                   and all(piece not in (".","..") for piece in parts.path.split("/")))
        except ValueError:
            valid=False
        lock.need(valid,"python_registry_url_invalid")
        size=row.get("size")
        lock.need(type(size) is int and 0<size<=MAX_WHEEL,"python_wheel_size_invalid")
        matches.append((name,url,hashes["sha256"],size))
    lock.need(len(matches)==1,"python_locked_pure_wheel_unavailable")
    return matches[0]

def stream(raw, out, open_metadata, open_artifact, *, clock=time.monotonic):
    entries=lock.parse(raw)
    deadline=clock()+TIMEOUT
    total=0
    # The tar stream is an inert transport. Trusted receiver rehashes every wheel.
    with tarfile.open(fileobj=out,mode="w|",format=tarfile.USTAR_FORMAT) as archive:
        for entry in entries:
            lock.need(clock()<deadline,"python_fetch_timeout")
            name,url,digest,size=metadata(entry,open_metadata)
            total+=size
            lock.need(total<=MAX_TOTAL,"python_wheelhouse_too_large")
            with tempfile.TemporaryFile() as stage:
                h=hashlib.sha256(); count=0
                with open_artifact(url) as response:
                    lock.need(getattr(response,"status",200)==200,"python_wheel_download_failed")
                    while True:
                        lock.need(clock()<deadline,"python_fetch_timeout")
                        block=response.read(1<<20)
                        if not block:break
                        count+=len(block)
                        lock.need(count<=size,"python_wheel_size_mismatch")
                        h.update(block);stage.write(block)
                lock.need(count==size and h.hexdigest()==digest,"python_wheel_integrity_mismatch")
                stage.seek(0)
                member=tarfile.TarInfo(name)
                member.size=size;member.mode=0o644
                archive.addfile(member,stage)
    return len(entries)

def main(canary, metadata_addresses, artifact_addresses):
    if not network_ready(canary,sys.stdin.buffer):
        return 4
    try:
        raw=sys.stdin.buffer.read(lock.MAX_LOCK+1)
        metadata_opener=pinned_opener(metadata_addresses,HOSTS[0])
        artifact_opener=pinned_opener(artifact_addresses,HOSTS[1])
        stream(raw,sys.stdout.buffer,
               lambda url:metadata_opener.open(url,timeout=60),
               lambda url:artifact_opener.open(url,timeout=60))
        return 0
    except (OSError,ValueError,lock.LockRefused,tarfile.TarError):
        return 5
