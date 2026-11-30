"""Regression: large package review is single-flight, responsive and cannot approve anything."""
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import test_approval as ta
from stynpilot.approval import ApprovalFlow, ApprovalError
from stynpilot.broker.proof import summary_hash
from stynpilot.approval_web import build_app
from starlette.testclient import TestClient

class PairTests(ta.ApprovalTests):
    def test_pair_inspects_once_and_binds_distinct_decisions(self):
        payload, rid = self.file()
        with patch.object(self.executor, "package_impact", wraps=self.executor.package_impact) as inspect:
            pair = self.executor.challenge_pair(payload)
            self.assertEqual(inspect.call_count, 1)
        self.assertEqual(pair["approve"]["summary"], pair["deny"]["summary"])
        self.assertNotEqual(pair["approve"]["nonce"], pair["deny"]["nonce"])
        self.assertEqual(self.machine.changes(), [])

class LargePreviewTests(unittest.TestCase):
    def setUp(self):
        self.started, self.release = threading.Event(), threading.Event()
        self.calls = 0
        self.rid = "a"*64
        self.other = "b"*64
        self.payload = {"kind":"install", "owner":"owner", "device":"device",
                        "steps":[{"packages":[{"name": "p%d" % i, "version":"1"} for i in range(340)]}]}
        self.state = "pending"
        store = SimpleNamespace(payload=lambda rid: self.payload,
                                status=lambda *a,**kw: {"state":self.state})
        self.flow = ApprovalFlow(store=store, broker=self, exchange=None, background=True,
             authorize={"endpoint":"https://issuer.example/authorize","client_id":"test",
                        "redirect_uri":"https://host.example/approve/callback"})
        self.client = TestClient(build_app(flow=self.flow, public_host="host.example"),
                                 base_url="https://host.example")
    def tearDown(self):
        self.release.set()
        if self.flow._preview_pool:
            self.flow._preview_pool.shutdown(wait=True)
        self.flow._pool.shutdown(wait=True)
    def challenge_pair(self,payload):
        self.calls += 1
        self.started.set()
        assert self.release.wait(5)
        summary=["Checked 340 exact packages"]
        return {decision:{"summary":summary, "summary_sha256":summary_hash(summary),
                          "nonce":("1" if decision=="approve" else "2")*64,
                          "challenge":("3" if decision=="approve" else "4")*64}
                for decision in ("approve","deny")}
    def test_phone_refresh_is_single_flight(self):
        response=self.client.get("/approve/"+self.rid)
        self.assertEqual(response.status_code,202)
        self.assertIn("Preparing approval",response.text)
        self.assertIn("http-equiv=refresh",response.text)
        self.assertNotIn("name=decision",response.text)
        self.assertTrue(self.started.wait(2))
        for _ in range(4):
            self.assertEqual(self.client.get("/approve/"+self.rid).status_code,202)
        self.assertIn("Another package inspection",self.client.get("/approve/"+self.other).text)
        self.assertEqual(self.calls,1)
        self.release.set()
        until=time.monotonic()+3
        while time.monotonic()<until:
            response=self.client.get("/approve/"+self.rid)
            if response.status_code==200:break
            time.sleep(.03)
        self.assertEqual(response.status_code,200,response.text)
        self.assertIn("Checked 340 exact packages",response.text)
        self.assertEqual(self.calls,1)
        self.assertEqual(self.state,"pending")
    def test_expired_or_cancelled_request_does_not_render_cached_approval(self):
        self.assertEqual(self.client.get("/approve/"+self.rid).status_code,202)
        self.assertTrue(self.started.wait(2))
        self.state="denied"
        self.release.set()
        response=self.client.get("/approve/"+self.rid)
        self.assertEqual(response.status_code,400)
        self.assertNotIn("name=decision",response.text)
