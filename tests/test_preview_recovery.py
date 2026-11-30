"""Regression tests for withdrawal, durable preview recovery and cooperative root cancellation."""
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import time
import tempfile
import pytest

from stynpilot.requests import RequestStore, RequestError
from stynpilot.broker.service import BrokerService
from stynpilot.broker.executor import ExecutionDenied
from stynpilot.approval import ApprovalFlow, ApprovalError

def pending(store, client="chatgpt", *, software="npm", version="1"):
    payload={"kind":"install","owner":"owner","device":"device","software":software,
             "steps":[{"packages":[{"name":"p%d"%i,"version":version} for i in range(340)]}]}
    receipt,created=store.submit(kind="install",software=software,device="device",owner="owner",
                      proposer=SimpleNamespace(client=client,name=client),
                      payload=payload,summary=["plan"],expires=store.clock()+1000)
    return receipt["request_id"],payload,created

@pytest.fixture
def store(tmp_path):
    return RequestStore(tmp_path/"private"/"requests.sqlite3")

def test_own_withdrawal_cross_client_dedupe_and_scope(store):
    rid,_,created=pending(store)
    assert created
    other,_,created=pending(store,"claude")
    assert (other,created)==(rid,False)
    assert store.pending_for_client(owner="owner",device="device",client="claude")==[]
    with pytest.raises(RequestError,match="unknown_request"):
        store.withdraw(rid,owner="owner",device="device",client="claude")
    store.preview_begin(rid,"one")
    assert store.withdraw(rid,owner="owner",device="device",client="chatgpt")["state"]=="withdrawn"
    assert not store.preview_finish(rid,"one","ready")
    assert not store.transition(rid,"pending","approved")
    assert store.preview_status(rid)["state"]=="withdrawn"
    assert not store.pending_for_client(owner="owner",device="device",client="chatgpt")
    new,_,created=pending(store,version="2")
    assert created and new!=rid
    assert store.transition(new,"pending","approved")
    with pytest.raises(RequestError,match="request_not_pending"):
        store.withdraw(new,owner="owner",device="device",client="chatgpt")

def test_preview_restart_rejects_stale_attempt(store):
    rid,_,_=pending(store)
    store.preview_begin(rid,"old")
    assert store.preview_status(rid)["state"]=="preparing"
    restarted=RequestStore(Path(store.path))
    restarted.recover_previews()
    assert restarted.preview_status(rid)["state"]=="interrupted"
    assert not store.preview_finish(rid,"old","ready")
    restarted.preview_begin(rid,"new")
    assert not store.preview_finish(rid,"old","ready")
    assert restarted.preview_finish(rid,"new","ready")
    assert restarted.preview_status(rid)["state"]=="ready"
    restarted.recover_previews()
    assert restarted.preview_status(rid)["state"]=="interrupted"

def test_broker_cancel_only_exact_preparation_and_releases_busy(tmp_path):
    started=threading.Event()
    class Executor:
        def challenge_pair(self,payload,*,cancelled):
            started.set()
            until=time.monotonic()+3
            while time.monotonic()<until:
                if cancelled():
                    raise ExecutionDenied("install_preview_cancelled")
                time.sleep(.01)
            raise AssertionError("not cancelled")
    import os
    service=BrokerService(socket_path=tmp_path/"socket",executor=Executor(),allowed_uid=os.geteuid())
    from stynpilot.requests import request_id
    payload={"kind":"install","software":"npm"}
    rid=request_id(payload)[0]
    result=[]
    worker=threading.Thread(target=lambda:result.append(service.handle({"op":"challenge_pair","payload":payload})))
    worker.start()
    try:
        assert started.wait(2)
        assert service.handle({"op":"challenge_pair","payload":payload})["error"]=="busy"
        assert service.handle({"op":"preview_cancel","request_id":"f"*64})["result"]["state"]=="not_active"
        assert worker.is_alive()
        assert service.handle({"op":"preview_cancel","request_id":rid})["result"]["state"]=="cancellation_requested"
        worker.join(3)
        assert not worker.is_alive()
        assert result==[{"ok":False,"error":"install_preview_cancelled"}]
        assert service._busy.acquire(blocking=False)
        service._busy.release()
    finally:
        worker.join(4)
