"""Test the M13 safe npm route without network or owner package-manager execution."""
import pytest
from stynpilot import toolchains as tc

def test_safe_npm_preparation_not_installation():
    calls=[]
    def broker(call,args):
        calls.append((call,args))
        return {"state":"running","job_id":"fetch-job","plan":"plan-a"}
    result=tc.safe_npm_fetch(broker,"deckplay-hq","assistant")
    assert result["phase"]=="preparing" and result["installed"] is False
    assert calls==[("deps_fetch_npm",{"workspace":"deckplay-hq","client":"assistant"})]

def test_ready_plan_only_dispatches_offline_recipe():
    calls=[]
    def broker(call,args):
        calls.append((call,args))
        if call=="deps_fetch_npm":
            return {"state":"ready","plan":"plan-b"}
        return {"job_id":"offline-job"}
    result=tc.safe_npm_fetch(broker,"deckplay-hq","assistant")
    assert result["phase"]=="installing" and result["installed"] is False
    assert result["state"]=="submitted"
    assert calls==[("deps_fetch_npm",{"workspace":"deckplay-hq","client":"assistant"}),
                   ("run",{"workspace":"deckplay-hq","client":"assistant","recipe":"npm-ci-offline","args":[]})]

def test_bad_or_missing_plan_never_runs_install():
    calls=[]
    def broker(call,args):
        calls.append(call)
        return {"state":"failed"}
    with pytest.raises(tc.ToolchainError,match="toolchain_npm_plan_not_ready"):
        tc.safe_npm_fetch(broker,"deckplay-hq","assistant")
    assert calls==["deps_fetch_npm"]
    with pytest.raises(tc.ToolchainError,match="toolchain_target_invalid"):
        tc.safe_npm_fetch(broker,"../personal","assistant")
    assert calls==["deps_fetch_npm"]

def test_broker_refusal_is_not_retried_with_unconfined_execution():
    calls=[]
    def broker(call,args):
        calls.append(call)
        raise tc.ToolchainError("npm_lock_integrity_invalid")
    with pytest.raises(tc.ToolchainError,match="npm_lock_integrity_invalid"):
        tc.safe_npm_fetch(broker,"deckplay-hq","assistant")
    assert calls==["deps_fetch_npm"]
