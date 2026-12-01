"""Crash-safe foreign install journal: no silent reset, overwrite, or replay."""
import os
from pathlib import Path
import pytest
from stynpilot import foreign_software as fs

def row(n=1):
    return {"id":format(n,"016x"),"client":"assistant","name":"tool",
            "destination":"/home/owner/.local/opt/tool","removed":False}

def test_begin_is_durable_and_interrupted_record_blocks_replay(tmp_path,monkeypatch):
    # The release/test sandbox masks the real boot identifier; use a synthetic boot here.
    monkeypatch.setattr(fs,"boot_id",lambda:"fixture-boot")
    rows,record=fs.ledger_begin(tmp_path,row())
    assert record["phase"]=="installing"
    recovered=fs.ledger_load(tmp_path)
    assert recovered[0]["destination"]==row()["destination"]
    assert recovered[0]["phase"]=="installing"
    with pytest.raises(fs.ForeignError,match="foreign_install_already_recorded"):
        fs.ledger_begin(tmp_path,row())
    with pytest.raises(fs.ForeignError,match="foreign_recovery_required"):
        fs.ledger_begin(tmp_path,row(2))
    record.update(phase="installed",installed=row()["destination"])
    fs.ledger_save(tmp_path,rows)
    new,record2=fs.ledger_begin(tmp_path,row(2))
    assert len(new)==2
    record2.update(phase="uncertain",stopped="interrupted")
    fs.ledger_save(tmp_path,new)
    assert fs.ledger_load(tmp_path)[1]["phase"]=="uncertain"
    with pytest.raises(fs.ForeignError,match="foreign_recovery_required"):
        fs.ledger_begin(tmp_path,row(3))

def test_removal_pending_survives_and_blocks_other_installs(tmp_path,monkeypatch):
    # The release/test sandbox masks the real boot identifier; use a synthetic boot here.
    monkeypatch.setattr(fs,"boot_id",lambda:"fixture-boot")
    rows,record=fs.ledger_begin(tmp_path,row())
    record.update(phase="removing")
    fs.ledger_save(tmp_path,rows)
    assert fs.ledger_load(tmp_path)[0]["phase"]=="removing"
    with pytest.raises(fs.ForeignError,match="foreign_recovery_required"):
        fs.ledger_begin(tmp_path,row(2))

def test_corrupt_ledger_never_reset(tmp_path):
    path=tmp_path/fs.LEDGER
    assert fs.ledger_load(tmp_path)==[]
    path.write_text("{broken")
    path.chmod(0o600)
    with pytest.raises(fs.ForeignError,match="foreign_ledger_corrupt"):
        fs.ledger_begin(tmp_path,row())
    assert path.read_text()=="{broken"
    path.write_text("[]")
    path.chmod(0o644)
    with pytest.raises(fs.ForeignError,match="foreign_ledger_unreadable"):
        fs.ledger_load(tmp_path)

def test_symlink_and_duplicate_rows_rejected(tmp_path):
    path=tmp_path/fs.LEDGER
    outside=tmp_path/"other"
    outside.write_text("[]")
    outside.chmod(0o600)
    path.symlink_to(outside)
    with pytest.raises(fs.ForeignError,match="foreign_ledger_unreadable"):
        fs.ledger_load(tmp_path)
    path.unlink()
    fs.ledger_save(tmp_path,[row(),row()])
    with pytest.raises(fs.ForeignError,match="foreign_ledger_corrupt"):
        fs.ledger_load(tmp_path)

def test_no_history_eviction_at_limit(tmp_path,monkeypatch):
    monkeypatch.setattr(fs,"MAX_LEDGER",2)
    fs.ledger_save(tmp_path,[row(),row(2)])
    with pytest.raises(fs.ForeignError,match="foreign_ledger_full"):
        fs.ledger_begin(tmp_path,row(3))
    assert [x["id"] for x in fs.ledger_load(tmp_path)]==[row()["id"],row(2)["id"]]
    with pytest.raises(fs.ForeignError,match="foreign_ledger_full"):
        fs.ledger_save(tmp_path,[row(),row(2),row(3)])

def test_destination_is_deterministic_and_not_caller_path():
    p={"source":{"name":"tool"},"file_type":"tar","sha256":"a"*64}
    assert fs.import_destination(p,"/home/owner")==("/home/owner/.local/opt","tool-"+"a"*12)
    p["source"]["name"]="../outside"
    with pytest.raises(fs.ForeignError):
        fs.import_destination(p,"/home/owner")

def test_recovery_requires_quiescence_scope_and_exact_evidence(tmp_path,monkeypatch):
    import hashlib
    from types import SimpleNamespace
    state=tmp_path/"state";state.mkdir()
    home=tmp_path/"home";home.mkdir()
    payload={"source":{"kind":"url","name":"tool"},"file_type":"elf",
             "sha256":hashlib.sha256(b"approved").hexdigest()}
    folder,target=fs.import_destination(payload,str(home))
    import subprocess,sys
    class Runner:
        def __init__(self): self.home=str(home);self.calls=0
        def owner(self,args,**kw):
            self.calls+=1
            r=subprocess.run([sys.executable,*args[1:]],capture_output=True,text=True,timeout=10)
            return r.returncode,r.stdout
    runner=Runner()
    monkeypatch.setattr(fs,"boot_id",lambda:"boot-a")
    rows,record=fs.ledger_begin(state,dict(row(),**payload,destination=folder+"/"+target))
    assert fs.recovery_context(state,record["id"],"assistant",runner)[2]["observation"]=="dispatch_may_be_active"
    assert runner.calls==0
    with pytest.raises(fs.ForeignError,match="foreign_install_not_found"):
        fs.recovery_context(state,record["id"],"other",runner)
    context=fs.recovery_context(state,record["id"],"assistant",runner)[2]
    with pytest.raises(fs.ForeignError,match="foreign_recovery_unverified"):
        fs.acknowledge_recovery(state,context,runner,"a"*64)
    monkeypatch.setattr(fs,"boot_id",lambda:"boot-b")
    context=fs.recovery_context(state,record["id"],"assistant",runner)[2]
    assert context["observation"]=="absent" and context["quiescent"]
    assert not Path(folder).exists()
    Path(folder).mkdir(parents=True)
    f=Path(folder)/target;f.write_bytes(b"changed")
    with pytest.raises(fs.ForeignError,match="foreign_recovery_evidence_changed"):
        fs.acknowledge_recovery(state,context,runner,"a"*64)
    context=fs.recovery_context(state,record["id"],"assistant",runner)[2]
    assert context["observation"]=="different_file_present"
    result=fs.acknowledge_recovery(state,context,runner,"a"*64)
    assert result["phase"]=="acknowledged" and not result["files_changed"]
    assert f.read_bytes()==b"changed"
    saved=fs.ledger_load(state)[0]
    assert saved["undo"] is None and saved["recovery"]["approval"]=="a"*64
    fs.ledger_begin(state,row(2))

def test_recovery_probe_never_follows_symlink(tmp_path):
    import hashlib,subprocess,sys
    from stynpilot.owner_import import CODE
    digest=hashlib.sha256(b"data").hexdigest()
    folder=tmp_path/"apps";folder.mkdir()
    original=tmp_path/"personal";original.write_bytes(b"data")
    (folder/"app").symlink_to(original)
    result=subprocess.run([sys.executable,"-I","-c",CODE,"probe",str(folder),"app",digest],
                          capture_output=True,text=True,timeout=10)
    assert result.returncode==0 and result.stdout.strip()=="other_present"
    assert original.read_bytes()==b"data"
