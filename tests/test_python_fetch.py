"""PyPI worker and independent trusted-receiver contracts."""
import hashlib
import io
import json
import tarfile
import pytest
from stynpilot import python_fetch_worker as worker, python_lock as lock
from stynpilot.broker import python_fetch as receiver

class Response(io.BytesIO):
    status=200

def fixture(blob=b"synthetic wheel bytes", name="demo", version="1.0"):
    filename=name+"-"+version+"-py3-none-any.whl"
    digest=hashlib.sha256(blob).hexdigest()
    url="https://files.pythonhosted.org/packages/test/"+filename
    meta={"info":{"name":name,"version":version},"urls":[{"filename":filename,"url":url,
          "packagetype":"bdist_wheel","size":len(blob),"digests":{"sha256":digest}}]}
    raw=(name+"=="+version+" --hash=sha256:"+digest+"\n").encode()
    return raw,meta,url,filename

def test_worker_and_receiver_independent_hashes(tmp_path):
    blob=b"synthetic wheel bytes"
    raw,meta,url,name=fixture(blob)
    requests=[]
    def metadata(u):
        requests.append(u);return Response(json.dumps(meta).encode())
    def artifact(u):
        requests.append(u);return Response(blob)
    out=io.BytesIO()
    assert worker.stream(raw,out,metadata,artifact)==1
    assert requests==["https://pypi.org/pypi/demo/1.0/json",url]
    out.seek(0)
    result=receiver.receive(out,tmp_path,raw)
    assert result["lock_sha256"]==hashlib.sha256(raw).hexdigest()
    assert result["wheels"]==[{"filename":name,"sha256":hashlib.sha256(blob).hexdigest(),"size":len(blob)}]
    assert (tmp_path/name).read_bytes()==blob

@pytest.mark.parametrize("change",["wrong_hash","yanked","wrong_host","wrong_name","wrong_version","ambiguous","oversize"])
def test_metadata_refuses_unapproved_wheel(change):
    raw,meta,url,name=fixture()
    row=meta["urls"][0]
    if change=="wrong_hash":row["digests"]["sha256"]="a"*64
    elif change=="yanked":row["yanked"]=True
    elif change=="wrong_host":row["url"]=url.replace("files.pythonhosted.org","example.org")
    elif change=="wrong_name":row["filename"]="other-1.0-py3-none-any.whl"
    elif change=="wrong_version":meta["info"]["version"]="2.0"
    elif change=="ambiguous":meta["urls"].append(dict(row))
    else:row["size"]=worker.MAX_WHEEL+1
    with pytest.raises(lock.LockRefused):
        worker.stream(raw,io.BytesIO(),lambda _:Response(json.dumps(meta).encode()),
                      lambda _:pytest.fail("must not fetch"))

def test_worker_rejects_truncated_or_changed_transfer():
    raw,meta,_,_=fixture()
    for body in (b"short",b"x"*len(b"synthetic wheel bytes"),b"long"*100):
        with pytest.raises(lock.LockRefused):
            worker.stream(raw,io.BytesIO(),lambda _:Response(json.dumps(meta).encode()),lambda _:Response(body))

def stream_tar(name,body,*,kind=None):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w") as arc:
        entry=tarfile.TarInfo(name)
        if kind is not None:
            entry.type=kind;entry.linkname="/etc/passwd"
            arc.addfile(entry)
        else:
            entry.size=len(body);arc.addfile(entry,io.BytesIO(body))
    out.seek(0)
    return out

@pytest.mark.parametrize("attack",["traversal","symlink","tamper","extra","missing"])
def test_receiver_refuses_untrusted_worker_output(tmp_path,attack):
    raw,_,_,name=fixture()
    if attack=="traversal":out=stream_tar("../"+name,b"synthetic wheel bytes")
    elif attack=="symlink":out=stream_tar(name,b"",kind=tarfile.SYMTYPE)
    elif attack=="tamper":out=stream_tar(name,b"modified")
    elif attack=="extra":out=stream_tar("extra-1.0-py3-none-any.whl",b"synthetic wheel bytes")
    else:
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w"):pass
        out.seek(0)
    with pytest.raises(lock.LockRefused):
        receiver.receive(out,tmp_path,raw)


def test_python_network_command_is_restricted():
    from stynpilot.broker import fetch_lifecycle
    unit="stynpilot-python-fetch-"+"a"*16
    args=receiver.command(unit,["1.1.1.1"],["8.8.8.8"],12345)
    assert fetch_lifecycle._FETCH_UNIT.fullmatch(unit+".service")
    assert "--property=DynamicUser=yes" in args
    assert "--property=ProtectHome=yes" in args
    assert "--property=IPAddressDeny=any" in args
    assert "--property=IPAddressAllow=1.1.1.1/32 8.8.8.8/32" in args
    assert "--property="+"RestrictAddressFamilies=AF_INET" in args
    assert any(a.startswith("--property=InaccessiblePaths=") and "/var/lib/stynpilot-python-plans" in a for a in args)
    assert args[-4:]==["12345","1","1.1.1.1","8.8.8.8"]
    with pytest.raises(lock.LockRefused):
        receiver.command(unit,["127.0.0.1"],["8.8.8.8"],12345)
    with pytest.raises(lock.LockRefused):
        receiver.command("unrelated-service",["1.1.1.1"],["8.8.8.8"],12345)

@pytest.mark.parametrize("case",["success","exit_failure","gate_failure","settle_failure","cancel"])
def test_fetch_lifecycle(tmp_path,case):
    from types import SimpleNamespace
    from contextlib import nullcontext
    from threading import Event
    import socket
    from stynpilot.broker import fetch_lifecycle
    raw,_,_,name=fixture()
    calls=[]
    cancel=Event()
    class Pipe(io.BytesIO):
        def close(self):
            calls.append(("input",self.getvalue()))
            super().close()
    proc=SimpleNamespace(stdin=Pipe(),stdout=stream_tar(name,b"synthetic wheel bytes"),
                         wait=lambda **kw:5 if case=="exit_failure" else 0)
    def authorize(*args):
        calls.append("authorize")
        if case=="cancel":cancel.set()
        return case!="gate_failure"
    life=SimpleNamespace(
        reserve=lambda *a:SimpleNamespace(fd=99,abandon=lambda:calls.append("abandon")),
        loopback_canary=lambda:nullcontext(SimpleNamespace(getsockname=lambda:("127.0.0.1",12345))),
        authorize_network=authorize,
        extract_and_check=fetch_lifecycle.extract_and_check,
        settle=lambda *a:calls.append("settle") or case!="settle_failure",
        release=lambda *a:calls.append("release"))
    def resolve(host,*a,**kw):
        addr="1.1.1.1" if host=="pypi.org" else "8.8.8.8"
        return [(socket.AF_INET,socket.SOCK_STREAM,6,"",(addr,443))]
    def popen(argv,**kw):
        assert kw["pass_fds"]==(99,)
        calls.append("launch")
        return proc
    scratch=tmp_path/"scratch";scratch.mkdir()
    kwargs=dict(store=tmp_path/"store",cancel=cancel,popen=popen,resolve=resolve,lifecycle=life,
                statvfs=lambda _:SimpleNamespace(f_bavail=10000000,f_frsize=4096))
    if case=="success":
        result=receiver.fetch_verified(raw,scratch,**kwargs)
        assert result["wheels"][0]["filename"]==name
        assert ("input",raw) in calls and calls[-2:]==["settle","release"]
    else:
        codes={"exit_failure":"python_fetch_failed","gate_failure":"python_fetch_egress_not_restricted",
               "settle_failure":"python_fetch_unit_not_proven_stopped","cancel":"python_fetch_cancelled"}
        with pytest.raises(lock.LockRefused,match=codes[case]):
            receiver.fetch_verified(raw,scratch,**kwargs)
        if case=="settle_failure":assert calls[-2:]==["settle","abandon"]
        else:assert calls[-2:]==["settle","release"]
        if case in ("gate_failure","cancel"):assert ("input",raw) not in calls


def test_cache_is_bound_to_workspace_and_exact_lock(tmp_path):
    raw,_,_,name=fixture()
    store=tmp_path/"plans"
    calls=[]
    def fetch(raw,scratch,**kw):
        calls.append(raw)
        return receiver.receive(stream_tar(name,b"synthetic wheel bytes"),scratch,raw)
    p=receiver.prepare_cache("workspace",raw,store=store,fetch=fetch)
    assert p==store/receiver.plan_id("workspace",raw)
    assert receiver.checked_plan("workspace",raw,store)==p
    assert receiver.checked_plan("other",raw,store) is None
    assert receiver.checked_plan("workspace",raw+b"# different bytes\n",store) is None
    assert receiver.prepare_cache("workspace",raw,store=store,fetch=fetch)==p
    assert len(calls)==1
    assert (p/"wheels"/name).stat().st_mode&0o222==0
    (p/"wheels"/name).chmod(0o644)
    (p/"wheels"/name).write_bytes(b"modified")
    with pytest.raises(lock.LockRefused,match="python_cache_hash_mismatch"):
        receiver.checked_plan("workspace",raw,store)

def test_failed_or_cancelled_fetch_never_publishes(tmp_path):
    from threading import Event
    raw,_,_,name=fixture()
    for mode in ("failed","cancelled"):
        store=tmp_path/mode
        cancel=Event()
        def fetch(raw,scratch,**kw):
            result=receiver.receive(stream_tar(name,b"synthetic wheel bytes"),scratch,raw)
            if mode=="failed":raise lock.LockRefused("python_fetch_failed")
            cancel.set()
            return result
        with pytest.raises(lock.LockRefused):
            receiver.prepare_cache("workspace",raw,store=store,cancel=cancel,fetch=fetch)
        assert receiver.checked_plan("workspace",raw,store) is None
        assert not list(store.glob(".incoming-*"))
