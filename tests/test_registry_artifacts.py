"""Portable registry preparation: no remote installation or execution."""
import base64
import hashlib
import io
import json
import tarfile
import zipfile
import pytest
from stynpilot import registry_artifacts as ra, foreign_software as fs

class Response(io.BytesIO):
    status=200
def tar_blob():
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w:gz") as arc:
        payload=b'{"name":"demo","version":"1.2.3","scripts":{"postinstall":"never-run-this"}}'
        entry=tarfile.TarInfo("package/package.json")
        entry.size=len(payload);arc.addfile(entry,io.BytesIO(payload))
    return f.getvalue()
def wheel_blob():
    f=io.BytesIO()
    with zipfile.ZipFile(f,"w") as arc:
        arc.writestr("demo/__init__.py","raise RuntimeError('must not execute during import')")
        arc.writestr("demo-1.2.3.dist-info/METADATA","Name: demo\nVersion: 1.2.3\n")
    return f.getvalue()
def opener_for(metadata_url,meta,artifact_url,blob):
    requests=[]
    def open_url(url):
        requests.append(url)
        if url==metadata_url:return Response(json.dumps(meta).encode())
        if url==artifact_url:return Response(blob)
        raise AssertionError("unexpected URL: "+url)
    return open_url,requests

def test_npm_exact_registry_hash_and_risk(tmp_path):
    blob=tar_blob()
    url="https://registry.npmjs.org/demo/-/demo-1.2.3.tgz"
    meta={"name":"demo","version":"1.2.3","dist":{"tarball":url,"integrity":"sha512-"+base64.b64encode(hashlib.sha512(blob).digest()).decode()},"dependencies":{"dep":"^2.0.0"}}
    op,seen=opener_for("https://registry.npmjs.org/demo/1.2.3",meta,url,blob)
    found=ra.prepare({"kind":"npm","name":"demo","version":"1.2.3"},tmp_path,opener=op,search=False)
    assert found["tier"]=="yellow" and found["execution"]=="exact_file_import"
    assert found["source"]["url"]==url and found["facts"]["sha256"]==hashlib.sha256(blob).hexdigest()
    assert found["registry"]["dependencies"]==["dep"]
    assert "not a global" in found["decision"]
    assert seen==["https://registry.npmjs.org/demo/1.2.3",url]

def test_python_wheel_verified_without_import(tmp_path):
    blob=wheel_blob()
    url="https://files.pythonhosted.org/packages/demo-1.2.3-py3-none-any.whl"
    meta={"info":{"name":"demo","version":"1.2.3","requires_dist":[]},"urls":[{"filename":"demo-1.2.3-py3-none-any.whl","url":url,"packagetype":"bdist_wheel","digests":{"sha256":hashlib.sha256(blob).hexdigest()}}]}
    op,_=opener_for("https://pypi.org/pypi/demo/1.2.3/json",meta,url,blob)
    found=ra.prepare({"kind":"pipx","name":"demo","version":"1.2.3"},tmp_path,opener=op,search=False)
    assert found["registry"]["format"]=="zip"
    assert found["registry"]["note"].startswith("Pure Python wheel")
    assert found["facts"]["sha256"]==hashlib.sha256(blob).hexdigest()
    meta["urls"][0]["yanked"]=True
    with pytest.raises(fs.ForeignError,match="registry_unambiguous_pure_wheel_required"):
        ra.resolve({"kind":"pipx","name":"demo","version":"1.2.3"},opener=op)

def test_cargo_source_not_claimed_built(tmp_path):
    blob=tar_blob()
    url="https://static.crates.io/crates/demo/demo-1.2.3.crate"
    meta={"version":{"crate":"demo","num":"1.2.3","checksum":hashlib.sha256(blob).hexdigest(),"yanked":False}}
    op,_=opener_for("https://crates.io/api/v1/crates/demo/1.2.3",meta,url,blob)
    found=ra.prepare({"kind":"cargo","name":"demo","version":"1.2.3"},tmp_path,opener=op,search=False)
    assert found["registry"]["dependencies"] is None
    assert "no compilation" in found["registry"]["note"]
    assert found["facts"]["sha256"]==hashlib.sha256(blob).hexdigest()

def test_refuse_integrity_changes_unpinned_or_wrong_host(tmp_path):
    blob=tar_blob()
    url="https://registry.npmjs.org/demo/-/demo-1.2.3.tgz"
    meta={"name":"demo","version":"1.2.3","dist":{"tarball":url,"integrity":"sha512-"+base64.b64encode(hashlib.sha512(blob).digest()).decode()}}
    op,_=opener_for("https://registry.npmjs.org/demo/1.2.3",meta,url,blob+b"changed")
    source={"kind":"npm","name":"demo","version":"1.2.3"}
    with pytest.raises(fs.ForeignError,match="registry_artifact_integrity_mismatch"):
        ra.prepare(source,tmp_path,opener=op,search=False)
    meta["dist"]["tarball"]="https://example.org/demo.tgz"
    with pytest.raises(fs.ForeignError,match="registry_artifact_source_invalid"):
        ra.resolve(source,opener=op)
    with pytest.raises(fs.ForeignError,match="registry_exact_version_required"):
        ra.resolve(dict(source,version="latest"),opener=op)
    with pytest.raises(fs.ForeignError,match="registry_portable_user_scope_only"):
        ra.prepare(source,tmp_path,scope="system",opener=op)
