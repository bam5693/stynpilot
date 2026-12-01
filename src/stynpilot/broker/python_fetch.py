"""Trusted receiver for Python dependency fetch output.

The caller provides a fresh private scratch directory and the original lock
snapshot. Do not publish scratch unless the receiver AND worker exit status
succeed. No package bytes are interpreted by this receiver.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import tarfile
from .. import python_lock as lock
from ..python_offline import WHEEL, MAX_TOTAL, MAX_WHEEL

# Match the existing npm fetch cell: the network worker never receives checkout access.
def command(unit, metadata_addresses, artifact_addresses, canary):
    import re
    from ..lab_guest_fetch import public_ipv4
    from . import npm_plans
    lock.need(type(unit) is str and re.fullmatch(r"stynpilot-python-fetch-[a-f0-9]{16}",unit),
              "python_fetch_unit_invalid")
    lock.need(type(canary) is int and 1024<=canary<=65535,"python_fetch_canary_invalid")
    def checked(values):
        try:
            result=sorted({str(public_ipv4(v)) for v in values})
        except (TypeError,ValueError):
            raise lock.LockRefused("python_fetch_address_invalid") from None
        lock.need(1<=len(result)<=32,"python_fetch_address_invalid")
        return result
    metadata,artifacts=checked(metadata_addresses),checked(artifact_addresses)
    allowed=sorted({address+"/32" for address in metadata+artifacts})
    # Reuse the proven npm sandbox properties, not its executable or input.
    args=npm_plans.command(unit,allowed,canary)
    # Unlike npm streaming, the worker hashes one bounded scratch file before sending it.
    args[args.index("--property=LimitFSIZE=0")]="--property=LimitFSIZE=134217728"
    tmpfs=next(i for i,a in enumerate(args) if a.startswith("--property=TemporaryFileSystem="))
    args[tmpfs]+=" /tmp:mode=1777,nosuid,nodev,noexec,size=160M"
    hidden=next(i for i,a in enumerate(args) if a.startswith("--property=InaccessiblePaths="))
    args[hidden]+=" -/var/lib/stynpilot-python-plans"
    cut=args.index("--")
    entry=("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';"
           "sys.path.insert(0,'/usr/lib/stynpilot/lib');"
           "from stynpilot.python_fetch_worker import main;"
           "n=int(sys.argv[2]);raise SystemExit(main(int(sys.argv[1]),sys.argv[3:3+n],sys.argv[3+n:]))")
    return args[:cut+1]+["/usr/bin/python3","-IB","-c",entry,str(canary),str(len(metadata)),*metadata,*artifacts]


class Capped:
    def __init__(self, stream):
        self.stream=stream
        self.remaining=MAX_TOTAL+(8<<20)
    def read(self,size=-1):
        size=min(size if size>=0 else 1<<20,1<<20)
        data=self.stream.read(size)
        self.remaining-=len(data)
        lock.need(self.remaining>=0,"python_fetch_stream_too_large")
        return data

def receive(stream, scratch, raw):
    entries=lock.parse(raw)
    expected={r["name"]:r for r in entries}
    found={}
    total=0
    scratch=Path(scratch)
    lock.need(scratch.is_dir() and not scratch.is_symlink() and not any(scratch.iterdir()),
              "python_fetch_scratch_not_empty")
    try:
        with tarfile.open(fileobj=Capped(stream),mode="r|") as archive:
            for member in archive:
                match=WHEEL.fullmatch(member.name)
                lock.need(member.isfile() and not member.issparse() and match is not None
                          and not member.pax_headers,"python_fetch_entry_invalid")
                name,version=match.groups()
                name=lock.normalize(name)
                lock.need(name in expected and name not in found and version==expected[name]["version"],
                          "python_fetch_identity_mismatch")
                lock.need(0<member.size<=MAX_WHEEL,"python_wheel_size_invalid")
                total+=member.size
                lock.need(total<=MAX_TOTAL,"python_wheelhouse_too_large")
                digest=hashlib.sha256(); count=0
                source=archive.extractfile(member)
                lock.need(source is not None,"python_fetch_entry_invalid")
                fd=os.open(scratch/member.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with source,os.fdopen(fd,"wb") as output:
                    for block in iter(lambda:source.read(1<<20),b""):
                        count+=len(block)
                        lock.need(count<=member.size,"python_wheel_size_mismatch")
                        digest.update(block);output.write(block)
                    lock.need(count==member.size and digest.hexdigest() in expected[name]["sha256"],
                              "python_wheel_integrity_mismatch")
                    output.flush();os.fsync(output.fileno())
                found[name]={"filename":member.name,"sha256":digest.hexdigest(),"size":count}
        lock.need(set(found)==set(expected),"python_wheelhouse_incomplete")
    except (OSError,tarfile.TarError,EOFError):
        raise lock.LockRefused("python_fetch_archive_invalid") from None
    return {"lock_sha256":hashlib.sha256(raw).hexdigest(),
            "wheels":[found[k] for k in sorted(found)],"total_bytes":total}


STORE=Path("/var/lib/stynpilot-python-plans")
TIMEOUT=1200
RESERVE=4<<30

def registry_addresses(host, resolve):
    import socket
    from ..lab_guest_fetch import public_ipv4
    lock.need(host in ("pypi.org","files.pythonhosted.org"),"python_fetch_host_invalid")
    try:
        records=resolve(host,443,family=socket.AF_INET,proto=socket.IPPROTO_TCP)
        result=sorted({str(public_ipv4(row[4][0])) for row in records if row[0]==socket.AF_INET})
        lock.need(all(row[0]==socket.AF_INET for row in records),"python_fetch_address_invalid")
    except (OSError,ValueError,IndexError):
        raise lock.LockRefused("python_fetch_address_invalid") from None
    lock.need(1<=len(result)<=32,"python_fetch_address_invalid")
    return result

def fetch_verified(raw, scratch, *, store=STORE, cancel=None, popen=None, run=None,
                   resolve=None, authorize=None, lifecycle=None, statvfs=os.statvfs):
    """One bounded, cancellable fetch. Never publish a cache on partial success.

    The caller owns scratch and must discard it on any exception. The durable
    launcher lease remains held if the unit cannot be proven stopped.
    """
    import secrets,socket,subprocess,threading,time
    from . import fetch_lifecycle
    lifecycle=lifecycle or fetch_lifecycle
    popen=popen or subprocess.Popen
    run=run or subprocess.run
    resolve=resolve or socket.getaddrinfo
    authorize=authorize or lifecycle.authorize_network
    cancel=cancel or threading.Event()
    lock.parse(raw)
    lock.need(not cancel.is_set(),"python_fetch_cancelled")
    store=Path(store)
    store.mkdir(mode=0o700,exist_ok=True)
    info=store.lstat()
    import stat
    lock.need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode&0o077,
              "python_fetch_store_unsafe")
    free=statvfs(store)
    lock.need(free.f_bavail*free.f_frsize>=MAX_TOTAL*2+RESERVE,"python_fetch_disk_low")
    unit="stynpilot-python-fetch-"+secrets.token_hex(8)
    try:
        reservation=lifecycle.reserve(store,unit,run)
    except OSError:
        raise lock.LockRefused("python_fetch_unit_not_proven_stopped") from None
    proc=None;watcher=None
    finished=threading.Event()
    def watch():
        deadline=time.monotonic()+TIMEOUT+30
        while not finished.wait(0.25):
            if cancel.is_set() or time.monotonic()>deadline:
                # Kill the exact cell, never a broad process group or unrelated unit.
                lifecycle.settle(proc,unit,run)
                return
    try:
        with lifecycle.loopback_canary() as canary:
            metadata=registry_addresses("pypi.org",resolve)
            artifacts=registry_addresses("files.pythonhosted.org",resolve)
            allowed=sorted({address+"/32" for address in metadata+artifacts})
            lock.need(not cancel.is_set(),"python_fetch_cancelled")
            proc=popen(command(unit,metadata,artifacts,canary.getsockname()[1]),
                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                       pass_fds=(reservation.fd,))
            watcher=threading.Thread(target=watch,daemon=True)
            watcher.start()
            lock.need(authorize(proc,unit,allowed,run),"python_fetch_egress_not_restricted")
            lock.need(not cancel.is_set(),"python_fetch_cancelled")
            proc.stdin.write(raw)
            proc.stdin.close()
            result={}
            def extract(stream,folder):
                result.update(receive(stream,folder,raw))
            lifecycle.extract_and_check(proc,scratch,extract=extract,refusal=lock.LockRefused,
                  exit_codes={4:"python_fetch_egress_not_restricted",5:"python_fetch_failed"},
                  archive_invalid="python_fetch_archive_invalid",worker_failed="python_fetch_failed",
                  worker_timeout="python_fetch_timeout")
            lock.need(not cancel.is_set(),"python_fetch_cancelled")
            return result
    finally:
        finished.set()
        if watcher is not None:
            watcher.join(30)
        if watcher is not None and watcher.is_alive():
            reservation.abandon()
            raise lock.LockRefused("python_fetch_unit_not_proven_stopped")
        if not lifecycle.settle(proc,unit,run):
            reservation.abandon()
            raise lock.LockRefused("python_fetch_unit_not_proven_stopped")
        lifecycle.release(reservation)


def plan_id(workspace,raw):
    import re
    lock.need(type(workspace) is str and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}",workspace),
              "python_fetch_workspace_invalid")
    lock.parse(raw)
    return hashlib.sha256(b"python-wheel-v1\0"+workspace.encode()+b"\0"+raw).hexdigest()

def checked_plan(workspace,raw,store=STORE):
    """Root-held immutable cache, exact workspace and byte-for-byte lock identity."""
    import stat,json
    store=Path(store)
    path=store/plan_id(workspace,raw)
    try:
        for folder in (store,path,path/"wheels"):
            info=folder.lstat()
            lock.need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode&0o022,
                      "python_cache_unsafe")
        manifest=path/"plan.json"
        info=manifest.lstat()
        lock.need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid()
                  and not info.st_mode&0o022 and info.st_size<=1<<20,"python_cache_unsafe")
        data=json.loads(manifest.read_bytes())
        lock.need(type(data) is dict and data.get("workspace")==workspace
                  and data.get("lock_sha256")==hashlib.sha256(raw).hexdigest(),"python_cache_identity_mismatch")
        entries=lock.parse(raw)
        expected={r["name"]:r for r in entries}
        found=set();total=0
        for wheel in (path/"wheels").iterdir():
            m=WHEEL.fullmatch(wheel.name)
            lock.need(m is not None,"python_cache_unsafe")
            name,version=m.groups();name=lock.normalize(name)
            info=wheel.lstat()
            lock.need(name in expected and name not in found and version==expected[name]["version"]
                      and stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid()
                      and not info.st_mode&0o022 and 0<info.st_size<=MAX_WHEEL,"python_cache_unsafe")
            total+=info.st_size
            lock.need(total<=MAX_TOTAL,"python_cache_unsafe")
            with wheel.open("rb") as f:
                digest=hashlib.file_digest(f,"sha256").hexdigest()
            lock.need(digest in expected[name]["sha256"],"python_cache_hash_mismatch")
            found.add(name)
        lock.need(found==set(expected),"python_wheelhouse_incomplete")
        return path
    except FileNotFoundError:
        return None
    except (OSError,ValueError,TypeError):
        raise lock.LockRefused("python_cache_unsafe") from None

def prepare_cache(workspace,raw,*,store=STORE,cancel=None,fetch=fetch_verified):
    """Atomically publish a verified plan; no eviction of possibly bound plans."""
    import json,stat,tempfile,shutil,fcntl
    from . import fetch_lifecycle
    from .. import vault
    store=Path(store)
    pid=plan_id(workspace,raw)
    store.mkdir(mode=0o700,exist_ok=True)
    info=store.lstat()
    lock.need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode&0o077,
              "python_fetch_store_unsafe")
    fd=os.open(store/".publish-lease",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd)
        lock.need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid()
                  and not info.st_mode&0o077,"python_cache_unsafe")
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise lock.LockRefused("python_fetch_busy") from None
        existing=checked_plan(workspace,raw,store)
        if existing is not None:return existing
        lock.need(not (store/pid).exists(),"python_cache_incomplete")
        # Bound persistent growth, never remove a plan which a running job may need.
        import re
        lock.need(sum(bool(re.fullmatch(r"[a-f0-9]{64}",p.name)) for p in store.iterdir())<12,
                  "python_cache_capacity_reached")
        scratch=Path(tempfile.mkdtemp(prefix=".incoming-",dir=store))
        try:
            wheels=scratch/"wheels";wheels.mkdir(mode=0o700)
            result=fetch(raw,wheels,store=store,cancel=cancel)
            lock.need(cancel is None or not cancel.is_set(),"python_fetch_cancelled")
            lock.need(result.get("lock_sha256")==hashlib.sha256(raw).hexdigest(),"python_cache_identity_mismatch")
            # The worker is settled and receiver has independently checked every wheel.
            for wheel in wheels.iterdir():wheel.chmod(0o444)
            wheels.chmod(0o555)
            vault._write_atomic(scratch,"plan.json",json.dumps({**result,"workspace":workspace},
                                                                sort_keys=True).encode())
            (scratch/"plan.json").chmod(0o444)
            scratch.chmod(0o555)
            vault._fsync_dir(wheels);vault._fsync_dir(scratch)
            os.rename(scratch,store/pid)
            vault._fsync_dir(store)
            return checked_plan(workspace,raw,store)
        finally:
            if scratch.exists():
                scratch.chmod(0o700)
                if wheels.exists():wheels.chmod(0o700)
                shutil.rmtree(scratch)
    finally:
        os.close(fd)
