"""Offline dependency installation for a fully hash-pinned pure Python wheel set.

Intended to run ONLY inside the existing confined workspace runner, not as owner
or administrator. The wheelhouse is untrusted workspace data. Copy and verify
each wheel in private scratch before invoking the system pip. No project config,
network index, package builds, or existing environment is used.
"""
from __future__ import annotations
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import hashlib
from . import python_lock as lock

MAX_WHEEL=128<<20
MAX_TOTAL=512<<20
WHEEL=re.compile(r"([A-Za-z0-9_]+)-([A-Za-z0-9_.!+]+)(?:-[0-9][A-Za-z0-9_]*)?-py3-none-any\.whl\Z")

def verified_wheels(source, destination, entries):
    expected={entry["name"]:entry for entry in entries}
    found={}
    total=0
    fd=os.open(source,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        for name in os.listdir(fd):
            m=WHEEL.fullmatch(name)
            lock.need(m is not None,"python_wheelhouse_entry_invalid")
            project,version=m.groups()
            project=lock.normalize(project)
            lock.need(project in expected and project not in found and version==expected[project]["version"],
                      "python_wheel_identity_mismatch")
            item=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
            digest=hashlib.sha256()
            size=0
            with os.fdopen(item,"rb") as stream,open(destination/name,"xb") as out:
                info=os.fstat(stream.fileno())
                lock.need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=MAX_WHEEL,
                          "python_wheel_unsafe_file")
                for block in iter(lambda:stream.read(1<<20),b""):
                    size+=len(block);total+=len(block)
                    lock.need(size<=MAX_WHEEL and total<=MAX_TOTAL,"python_wheelhouse_too_large")
                    digest.update(block);out.write(block)
            lock.need(digest.hexdigest() in expected[project]["sha256"],"python_wheel_hash_mismatch")
            found[project]=name
    finally:
        os.close(fd)
    lock.need(set(found)==set(expected),"python_wheelhouse_incomplete")
    return found

def install(workspace, *, run=subprocess.run, cache=None):
    workspace=Path(workspace)
    raw=lock.snapshot(workspace)
    plan=lock.plan(raw)
    source=workspace/"stynpilot-wheelhouse"
    if cache is not None:
        import json
        cache=Path(cache)
        manifest=json.loads((cache/"plan.json").read_bytes())
        lock.need(manifest.get("lock_sha256")==plan["lock_sha256"] and
                  manifest.get("workspace")==workspace.name,"python_cache_identity_mismatch")
        source=cache/"wheels"
    with tempfile.TemporaryDirectory(prefix="stynpilot-python-") as tmp:
        scratch=Path(tmp)
        wheels=scratch/"wheels";wheels.mkdir()
        verified_wheels(source,wheels,plan["packages"])
        requirements=scratch/"requirements.txt"
        requirements.write_bytes(lock.requirements(plan["packages"]))
        # A fresh exclusive target. Do not replace a virtualenv, existing packages, or user files.
        target=workspace/("stynpilot-python-"+plan["lock_sha256"][:16])
        try:
            target.mkdir(mode=0o700)
        except FileExistsError:
            raise lock.LockRefused("python_install_destination_exists") from None
        env={"HOME":str(scratch),"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8",
             "PIP_CONFIG_FILE":os.devnull,"PYTHONNOUSERSITE":"1"}
        args=["/usr/bin/python3","-I","-m","pip","--isolated","--disable-pip-version-check",
              "install","--no-index","--find-links",str(wheels),"--require-hashes",
              "--only-binary=:all:","--ignore-installed","--no-compile","--no-cache-dir",
              "--target",str(target),"-r",str(requirements)]
        # Pip resolves transitive dependencies against only these pinned wheels.
        # Missing pins fail rather than consulting an external index.
        result=run(args,cwd=scratch,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                   stderr=subprocess.STDOUT,timeout=600,check=False)
        if result.returncode!=0:
            return {"ok":False,"state":"failed","destination":target.name,
                    "note":"Fresh target may contain partial output. Existing environments were not replaced."}
        return {"ok":True,"state":"installed","destination":target.name,
                "packages":len(plan["packages"]),"lock_sha256":plan["lock_sha256"],
                "note":"Project-local dependency target; no global install or package import was performed."}

def main():
    import json
    try:
        result=install(Path.cwd(),cache="/run/stynpilot-python-cache")
    except (lock.LockRefused,OSError,subprocess.SubprocessError) as error:
        result={"ok":False,"state":"refused","error":getattr(error,"code","python_offline_install_failed")}
    print(json.dumps(result,sort_keys=True))
    return 0 if result["ok"] else 1
