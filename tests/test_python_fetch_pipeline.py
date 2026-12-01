"""Independent verification of exact PyPI wheel fetches and streamed transport."""
import hashlib
import io
import json
import tarfile
import pytest
from stynpilot import python_lock as lock,python_fetch_worker as worker
from stynpilot.broker import python_fetch as receiver
from test_python_offline import fixture_wheel,req

class Response(io.BytesIO):
    status=200

def inputs():
    first=fixture_wheel("exampleapp","1.0",requires="exampledep==2.0")
    second=fixture_wheel("exampledep","2.0")
    raw=req("exampleapp","1.0",first)+req("exampledep","2.0",second)
    rows={}
    blobs={}
    for name,version,blob in (("exampleapp","1.0",first),("exampledep","2.0",second)):
        filename=name+"-"+version+"-py3-none-any.whl"
        url="https://files.pythonhosted.org/packages/ab/"+filename
        rows[name]={"info":{"name":name,"version":version},"urls":[{"filename":filename,"url":url,
                     "packagetype":"bdist_wheel","yanked":False,"size":len(blob),
                     "digests":{"sha256":hashlib.sha256(blob).hexdigest()}}]}
        blobs[url]=blob
    def metadata(url):
        return Response(json.dumps(rows[url.split("/")[4]]).encode())
    def artifact(url):
        return Response(blobs[url])
    return raw,rows,blobs,metadata,artifact

def test_worker_receiver_and_real_offline_pip(tmp_path):
    from stynpilot import python_offline
    import importlib.util
    raw,rows,blobs,metadata,artifact=inputs()
    out=io.BytesIO()
    assert worker.stream(raw,out,metadata,artifact)==2
    house=tmp_path/"stynpilot-wheelhouse";house.mkdir()
    out.seek(0)
    receipt=receiver.receive(out,house,raw)
    assert receipt["lock_sha256"]==hashlib.sha256(raw).hexdigest()
    assert len(receipt["wheels"])==2
    assert receipt["total_bytes"]==sum(map(len,blobs.values()))
    (tmp_path/"requirements.txt").write_bytes(raw)
    if importlib.util.find_spec("pip") is None:pytest.skip("system pip missing")
    result=python_offline.install(tmp_path)
    assert result["ok"] and result["packages"]==2

@pytest.mark.parametrize("fault",["bad_host","wrong_name","changed_bytes","yanked","ambiguous","unpinned"])
def test_worker_refuses_unreviewed_artifacts(fault):
    raw,rows,blobs,metadata,artifact=inputs()
    item=rows["exampleapp"]["urls"][0]
    if fault=="bad_host":item["url"]=item["url"].replace("files.pythonhosted.org","example.org")
    elif fault=="wrong_name":rows["exampleapp"]["info"]["name"]="different"
    elif fault=="changed_bytes":blobs[item["url"]]=b"x"*item["size"]
    elif fault=="yanked":item["yanked"]=True
    elif fault=="ambiguous":rows["exampleapp"]["urls"].append(dict(item))
    else:item["digests"]["sha256"]="a"*64
    with pytest.raises(lock.LockRefused):
        worker.stream(raw,io.BytesIO(),metadata,artifact)

def archive(entries):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as tar:
        for name,blob,kind in entries:
            item=tarfile.TarInfo(name);item.type=kind
            if kind==tarfile.REGTYPE:
                item.size=len(blob);tar.addfile(item,io.BytesIO(blob))
            else:
                item.linkname="../personal";tar.addfile(item)
    stream.seek(0)
    return stream

@pytest.mark.parametrize("fault",["traversal","symlink","tampered","duplicate","incomplete","extra"])
def test_receiver_independently_rejects_bad_stream(tmp_path,fault):
    raw,rows,blobs,metadata,artifact=inputs()
    entries=[(item["filename"],blobs[item["url"]],tarfile.REGTYPE)
             for row in rows.values() for item in row["urls"]]
    name,blob,kind=entries[0]
    if fault=="traversal":entries[0]=("../"+name,blob,kind)
    elif fault=="symlink":entries[0]=(name,b"",tarfile.SYMTYPE)
    elif fault=="tampered":entries[0]=(name,b"x"*len(blob),kind)
    elif fault=="duplicate":entries.append(entries[0])
    elif fault=="incomplete":entries.pop()
    else:entries.append(("extra-1.0-py3-none-any.whl",b"extra",kind))
    scratch=tmp_path/"scratch";scratch.mkdir()
    with pytest.raises(lock.LockRefused):
        receiver.receive(archive(entries),scratch,raw)
    assert not (tmp_path/"personal").exists()

def test_fetch_command_has_pinned_public_egress_and_private_scratch():
    unit="stynpilot-python-fetch-"+"a"*16
    cmd=receiver.command(unit,["1.1.1.1"],["8.8.8.8"],12345)
    assert "--property=DynamicUser=yes" in cmd
    assert "--property=ProtectHome=yes" in cmd
    assert "--property=ProtectSystem=strict" in cmd
    assert "--property=IPAddressDeny=any" in cmd
    assert "--property=IPAddressAllow=1.1.1.1/32 8.8.8.8/32" in cmd
    assert "--property=LimitFSIZE=134217728" in cmd
    assert any(x.startswith("--property=TemporaryFileSystem=") and "/tmp:mode=1777" in x for x in cmd)
    assert cmd[-4:]==["12345","1","1.1.1.1","8.8.8.8"]
    for bad in ("127.0.0.1","192.168.1.1","::1"):
        with pytest.raises(lock.LockRefused):
            receiver.command(unit,[bad],["8.8.8.8"],12345)
    with pytest.raises(lock.LockRefused):
        receiver.command("arbitrary.service",["1.1.1.1"],["8.8.8.8"],12345)
