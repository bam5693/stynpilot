"""Native unprivileged import and foreign dispatch security regressions."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile
from types import SimpleNamespace
import pytest

from stynpilot import foreign_software as fs, adapters
from stynpilot.owner_import import CODE

def invoke(folder, name, content, action="file", expected=None):
    digest=expected or hashlib.sha256(content).hexdigest()
    return subprocess.run([sys.executable,"-I","-c",CODE,action,str(folder),name,digest],
                          input=content,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)

def test_file_no_overwrite_and_hash_bound_removal(tmp_path):
    folder=tmp_path/"apps"
    assert invoke(folder,"demo.AppImage",b"original").returncode==0
    assert invoke(folder,"demo.AppImage",b"replacement").returncode!=0
    assert (folder/"demo.AppImage").read_bytes()==b"original"
    assert invoke(folder,"demo.AppImage",b"original","remove").returncode==0
    assert not (folder/"demo.AppImage").exists()
    assert invoke(folder,"demo.AppImage",b"original").returncode==0
    (folder/"demo.AppImage").write_bytes(b"user modified it")
    assert invoke(folder,"demo.AppImage",b"original","remove").returncode!=0
    assert (folder/"demo.AppImage").read_bytes()==b"user modified it"
    assert invoke(folder,"other.AppImage",b"wrong",expected="a"*64).returncode!=0
    assert not (folder/"other.AppImage").exists()

def test_symlink_target_and_parent_refused(tmp_path):
    folder=tmp_path/"apps";folder.mkdir()
    protected=tmp_path/"personal";protected.mkdir()
    original=protected/"keep";original.write_bytes(b"mine")
    (folder/"item").symlink_to(original)
    assert invoke(folder,"item",b"new").returncode!=0
    assert original.read_bytes()==b"mine"
    link=tmp_path/"link";link.symlink_to(protected,target_is_directory=True)
    assert invoke(link,"other",b"new").returncode!=0
    assert not (protected/"other").exists()
    assert invoke(folder,"item",b"mine","remove").returncode!=0
    assert original.read_bytes()==b"mine"

def make_tar(name, symlink=False):
    output=io.BytesIO()
    with tarfile.open(fileobj=output,mode="w:gz") as arc:
        entry=tarfile.TarInfo(name)
        if symlink:
            entry.type=tarfile.SYMTYPE;entry.linkname="/tmp"
            arc.addfile(entry)
        else:
            entry.size=3;entry.mode=0o4755
            arc.addfile(entry,io.BytesIO(b"abc"))
    return output.getvalue()

def test_archive_fresh_destination_no_recursive_undo(tmp_path):
    folder=tmp_path/"opt";folder.mkdir()
    existing=folder/"app";existing.mkdir()
    personal=existing/"personal";personal.write_text("keep")
    archive=make_tar("tool/run")
    assert invoke(folder,"app",archive,"tar").returncode!=0
    assert personal.read_text()=="keep"
    assert invoke(folder,"fresh",archive,"tar").returncode==0
    installed=folder/"fresh/tool/run"
    assert installed.read_bytes()==b"abc"
    assert not installed.stat().st_mode&0o6000
    assert invoke(folder,"bad",make_tar("../escape"),"tar").returncode!=0
    assert not (folder/"escape").exists()
    assert invoke(folder,"linkarc",make_tar("escape",True),"tar").returncode!=0

def test_zip_rejects_parent_and_links(tmp_path):
    folder=tmp_path/"opt"
    for idx,name in enumerate(("../outside","/outside")):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as arc:arc.writestr(name,"no")
        assert invoke(folder,"bad%d"%idx,buf.getvalue(),"zip").returncode!=0
    assert not (folder/"outside").exists()

def test_unqualified_privileged_and_registry_dispatch_never_runs():
    class Never:
        home="/home/test"
        def owner(self,*a,**kw):raise AssertionError("must not run")
        def root(self,*a,**kw):raise AssertionError("must not run")
    runner=Never()
    for kind,ftype in (("ppa",""),("snap",""),("pipx",""),("npm",""),("cargo",""),("url","deb"),("url","script")):
        result=fs.perform({"source":{"kind":kind,"name":"test"},"scope":"system","file_type":ftype},None,runner)
        assert result["stopped"]=="native_owner_review_required"
    with pytest.raises(fs.ForeignError):
        fs.undo({"undo":[["root","/usr/bin/apt-get","remove","test"]]},runner)
    with pytest.raises(adapters.AdapterError,match="adapter_root_requires_typed_operation"):
        adapters.check_definition({"name":"test-run","scope":"root","executable":"/usr/bin/echo","args":["test"]})

def test_risk_report_does_not_misclassify_snap_as_automatic(tmp_path):
    found=fs.assess({"kind":"snap","name":"vlc"},tmp_path,search=False)
    assert found["tier"]=="yellow"
    assert found["execution"]=="native_owner_review"
    assert any("revision" in r["text"] for r in found["risks"])

def test_portable_deb_import_never_executes_scripts(tmp_path):
    from test_foreign_software import make_deb, Response
    blob=make_deb("portable-tool",[("usr/bin/portable",0o4755)],postinst=True)
    source={"kind":"url","url":"https://example.com/portable.deb"}
    report=fs.assess(source,tmp_path/"downloads",scope="user",opener=lambda _:Response(blob),search=False)
    assert report["scope"]=="user"
    assert report["execution"]=="exact_file_import"
    assert report["tier"]=="yellow"
    assert fs.assess(source,tmp_path/"downloads",scope="system",opener=lambda _:Response(blob),search=False)["execution"]=="native_owner_review"
    dest=tmp_path/"apps"
    result=invoke(dest,"portable",blob,"deb")
    assert result.returncode==0,result.stderr
    installed=dest/"portable/usr/bin/portable"
    assert installed.read_bytes()==b"x"
    assert installed.stat().st_mode&0o6000==0
    assert not (dest/"portable/postinst").exists()
    assert invoke(dest,"portable",blob,"deb").returncode!=0
    assert installed.read_bytes()==b"x"

def test_typed_root_adapter_contracts():
    from stynpilot import adapters as ad
    smart={"name":"disk-health","scope":"root","executable":"/usr/sbin/smartctl",
           "args":["--health","--json","{device}"],"params":{"device":{"enum":["/dev/sda","/dev/nvme0"]}},
           "timeout":30,"description":"Read SMART health"}
    assert ad.argv(smart,{"device":"/dev/nvme0"})==["/usr/sbin/smartctl","--health","--json","/dev/nvme0"]
    for change in ({"args":["--test=long","--json","{device}"]},
                   {"params":{"device":{"enum":["/dev/sda","/etc/shadow"]}}},
                   {"timeout":120}):
        with pytest.raises(ad.AdapterError):
            ad.check_definition(dict(smart,**change))
    with pytest.raises(ad.AdapterError):
        ad.argv(smart,{"device":"/dev/sdb"})
    link={"name":"network-link","scope":"root","executable":"/usr/sbin/ethtool",
          "args":["{interface}"],"params":{"interface":{"enum":["eth0","enp2s0"]}}}
    assert ad.argv(link,{"interface":"eth0"})==["/usr/sbin/ethtool","eth0"]
    with pytest.raises(ad.AdapterError):
        ad.check_definition(dict(link,args=["--set-eee","{interface}"]))
    radio={"name":"radio-status","scope":"root","executable":"/usr/sbin/rfkill","args":["--json","list"]}
    assert ad.argv(radio,{})==["/usr/sbin/rfkill","--json","list"]
    with pytest.raises(ad.AdapterError):
        ad.check_definition(dict(radio,args=["unblock","all"]))
