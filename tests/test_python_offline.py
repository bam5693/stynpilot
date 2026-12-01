"""Strict lock and offline wheelhouse verification regression tests."""
import hashlib
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
import pytest
from stynpilot import python_lock as lock, python_offline as offline

def req(name="demo",version="1.2.3",content=b"wheel"):
    return (name+"=="+version+" --hash=sha256:"+hashlib.sha256(content).hexdigest()+"\n").encode()

@pytest.mark.parametrize("text",[
    "demo>=1.0 --hash=sha256:"+"a"*64,
    "-r other.txt",
    "--index-url https://example.org",
    "-e .",
    "demo @ https://example.org/demo.whl",
    "demo==1.0",
    "demo==1.0 --hash=md5:"+"a"*32,
    "demo==1.0 --hash=sha256:"+"a"*64+" --trusted-host example.org",
    "demo==1.0; python_version > '3.0' --hash=sha256:"+"a"*64,
    "demo==1.0 --hash=sha256:"+"a"*64+"\\",
    "demo==1.0 --hash=sha256:"+"a"*64+"\nDEMO==2.0 --hash=sha256:"+"b"*64,
])
def test_refuse_directives_and_unlocked_inputs(text):
    with pytest.raises(lock.LockRefused):lock.parse(text.encode())

def test_canonical_multi_hash_lock():
    raw=("my_package==1.2.3 \\\n --hash=sha256:"+"b"*64+" \\\n --hash=sha256:"+"a"*64+"\n").encode()
    p=lock.plan(raw)
    assert p["packages"]==[{"name":"my-package","version":"1.2.3","sha256":["a"*64,"b"*64]}]
    assert lock.parse(lock.requirements(p["packages"]))==p["packages"]

def setup(workspace,blob=b"wheel"):
    (workspace/"requirements.txt").write_bytes(req(content=blob))
    house=workspace/"stynpilot-wheelhouse";house.mkdir()
    (house/"demo-1.2.3-py3-none-any.whl").write_bytes(blob)
    return house

def test_offline_install_uses_fresh_target_and_exact_wheel(tmp_path):
    setup(tmp_path)
    calls=[]
    def run(argv,**kw):
        calls.append(argv)
        assert kw["env"]["PIP_CONFIG_FILE"]==os.devnull
        assert kw["cwd"]!=tmp_path
        assert "--no-index" in argv and "--require-hashes" in argv and "--only-binary=:all:" in argv
        assert "--no-deps" not in argv
        p=Path(argv[argv.index("--find-links")+1])
        assert (p/"demo-1.2.3-py3-none-any.whl").read_bytes()==b"wheel"
        assert Path(argv[-1]).read_bytes()==req()
        return SimpleNamespace(returncode=0)
    result=offline.install(tmp_path,run=run)
    assert result["ok"] and result["packages"]==1
    with pytest.raises(lock.LockRefused,match="python_install_destination_exists"):
        offline.install(tmp_path,run=run)
    assert len(calls)==1

def test_changed_or_extra_wheel_never_runs_pip(tmp_path):
    house=setup(tmp_path)
    def never(*a,**kw):raise AssertionError("must not execute")
    wheel=house/"demo-1.2.3-py3-none-any.whl";wheel.write_bytes(b"modified")
    with pytest.raises(lock.LockRefused,match="python_wheel_hash_mismatch"):
        offline.install(tmp_path,run=never)
    wheel.write_bytes(b"wheel")
    (house/"extra-1.0-py3-none-any.whl").write_bytes(b"x")
    with pytest.raises(lock.LockRefused,match="python_wheel_identity_mismatch"):
        offline.install(tmp_path,run=never)

def test_lock_symlink_and_wheel_symlink_rejected(tmp_path):
    house=setup(tmp_path)
    actual=tmp_path/"other.txt"
    actual.write_bytes(req())
    (tmp_path/"requirements.txt").unlink()
    (tmp_path/"requirements.txt").symlink_to(actual)
    with pytest.raises(lock.LockRefused,match="python_lock_unreadable"):
        lock.snapshot(tmp_path)
    (tmp_path/"requirements.txt").unlink()
    (tmp_path/"requirements.txt").write_bytes(req())
    wheel=house/"demo-1.2.3-py3-none-any.whl";wheel.unlink();wheel.symlink_to(actual)
    with pytest.raises(OSError):
        offline.install(tmp_path,run=lambda *a,**kw:pytest.fail("must not run"))

def test_failed_install_does_not_claim_success_or_delete_target(tmp_path):
    setup(tmp_path)
    result=offline.install(tmp_path,run=lambda *a,**kw:SimpleNamespace(returncode=1))
    assert not result["ok"] and result["state"]=="failed"
    assert (tmp_path/result["destination"]).is_dir()

def test_real_pip_availability():
    p=subprocess.run(["/usr/bin/python3","-I","-m","pip","--version"],capture_output=True,text=True)
    print("SYSTEM_PIP_AVAILABLE",p.returncode==0)

def fixture_wheel(name,version,requires=None):
    import io,zipfile,base64
    folder=name+"-"+version+".dist-info"
    files={name+"/__init__.py":b"raise RuntimeError('not executed during installation')\n",
           folder+"/WHEEL":b"Wheel-Version: 1.0\nGenerator: stynpilot-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
           folder+"/METADATA":("Metadata-Version: 2.1\nName: "+name+"\nVersion: "+version+"\n"+
                ("Requires-Dist: "+requires+"\n" if requires else "")+"\n").encode()}
    record=[]
    for path,blob in files.items():
        digest=base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        record.append(path+",sha256="+digest+","+str(len(blob)))
    files[folder+"/RECORD"]=("\n".join(record+[folder+"/RECORD,,"])+"\n").encode()
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as archive:
        for path,blob in files.items():archive.writestr(path,blob)
    return buf.getvalue()

def test_real_offline_dependency_closure(tmp_path):
    import importlib.util
    if importlib.util.find_spec("pip") is None:
        pytest.skip("system pip not installed in this test environment")
    first=fixture_wheel("exampleapp","1.0",requires="exampledep==2.0")
    second=fixture_wheel("exampledep","2.0")
    for name,complete in (("complete",True),("incomplete",False)):
        workspace=tmp_path/name;workspace.mkdir()
        house=workspace/"stynpilot-wheelhouse";house.mkdir()
        (house/"exampleapp-1.0-py3-none-any.whl").write_bytes(first)
        raw=req("exampleapp","1.0",first)
        if complete:
            (house/"exampledep-2.0-py3-none-any.whl").write_bytes(second)
            raw+=req("exampledep","2.0",second)
        (workspace/"requirements.txt").write_bytes(raw)
        result=offline.install(workspace)
        if complete:
            assert result["ok"],result
            target=workspace/result["destination"]
            assert (target/"exampleapp/__init__.py").is_file()
            assert (target/"exampledep/__init__.py").is_file()
        else:
            assert result["state"]=="failed" and not result["ok"],result

def test_python_recipe_fixed_and_offline(tmp_path):
    from stynpilot import runner
    recipe=runner.RECIPES["python-deps-offline"]
    assert recipe.max_extra==0 and recipe.tmp_mb==768
    assert runner.build_argv(recipe.id,[],str(tmp_path))==recipe.argv
    assert not recipe.npm_cache and not recipe.coding_worker and not recipe.browser
    with pytest.raises(runner.RunnerError):
        runner.build_argv(recipe.id,["--index-url"],str(tmp_path))


def test_mounted_cache_rejects_changed_lock_and_wrong_workspace(tmp_path):
    import json
    workspace=tmp_path/"project";workspace.mkdir()
    blob=b"wheel"
    raw=req(content=blob)
    (workspace/"requirements.txt").write_bytes(raw)
    cache=tmp_path/"cache";cache.mkdir()
    wheels=cache/"wheels";wheels.mkdir()
    (wheels/"demo-1.2.3-py3-none-any.whl").write_bytes(blob)
    manifest={"lock_sha256":hashlib.sha256(raw).hexdigest(),"workspace":"project"}
    (cache/"plan.json").write_text(json.dumps(manifest))
    (workspace/"requirements.txt").write_bytes(raw+b"# change\n")
    with pytest.raises(lock.LockRefused,match="python_cache_identity_mismatch"):
        offline.install(workspace,cache=cache,run=lambda *a,**kw:pytest.fail("no install"))
    (workspace/"requirements.txt").write_bytes(raw)
    manifest["workspace"]="other"
    (cache/"plan.json").write_text(json.dumps(manifest))
    with pytest.raises(lock.LockRefused,match="python_cache_identity_mismatch"):
        offline.install(workspace,cache=cache,run=lambda *a,**kw:pytest.fail("no install"))
    manifest["workspace"]="project"
    (cache/"plan.json").write_text(json.dumps(manifest))
    assert offline.install(workspace,cache=cache,run=lambda *a,**kw:SimpleNamespace(returncode=0))["ok"]

def test_python_cache_mount_only_fixed_root_path(tmp_path):
    from stynpilot import runner
    path="/var/lib/stynpilot-python-plans/"+"a"*64
    args=runner.unit_command("a"*16,["/usr/bin/python3"],str(tmp_path),
                             seconds=60,memory_mb=2048,tasks=128,python_cache=path)
    assert "BindReadOnlyPaths="+path+":/run/stynpilot-python-cache" in args
    assert "PrivateNetwork=yes" in args
    for invalid in (str(tmp_path),path+"/wheels"):
        with pytest.raises(runner.RunnerError,match="python_cache_invalid"):
            runner.unit_command("a"*16,["/usr/bin/python3"],str(tmp_path),
                                seconds=60,memory_mb=2048,tasks=128,python_cache=invalid)
    with pytest.raises(runner.RunnerError,match="python_cache_invalid"):
        runner.unit_command("a"*16,["/usr/bin/python3"],str(tmp_path),
                            seconds=60,memory_mb=2048,tasks=128,python_cache=path,network=True)
