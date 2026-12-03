"""Dev62.1: the owner stops a stalled release or a release build from the phone (one approved request)."""
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from stynpilot.approval import ApprovalError, ApprovalFlow
from stynpilot.broker.proof import render_summary
from stynpilot.requests import RequestStore

OWNER, DEVICE = "owner", "dtdev_SYNTHETIC905"
RID, COMMIT = "9" * 64, "c" * 40


def stop_payload(kind="release", target=RID, **change):
    payload = {"kind": "runner", "action": "owner_stop", "name": "%s-%s" % (kind, target[:12]), "owner": OWNER,
               "device": DEVICE, "client": "owner-phone", "target_kind": kind, "target": target,
               "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    payload.update(change)
    return payload


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        t = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(t.cleanup)
        state = Path(t.name) / "state"
        state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=state, owner=OWNER, device=DEVICE, verifier=Mock(), require_root=False,
                                 passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))

    def approve(self, payload):
        with patch.object(self.executor, "_decide", return_value="r" * 64), \
                patch.object(self.executor, "_record_result") as recorded:
            result = self.executor.runner_admin(payload, "t", "c" * 64)
        return result, recorded.call_args[0][1]

    def test_the_payload_shape_is_exact(self):
        from stynpilot.broker.executor import ExecutionDenied
        self.executor._check_owner_stop(stop_payload())
        self.executor._check_owner_stop(stop_payload("build", COMMIT))
        for bad in (stop_payload(target=COMMIT), stop_payload("build", RID), stop_payload(target_kind="job"),
                    stop_payload(name="release-x"), stop_payload(extra=1), stop_payload(owner="other")):
            with self.subTest(bad=bad), self.assertRaises(ExecutionDenied):
                self.executor._check_owner_stop(bad)

    def test_an_approved_stop_runs_the_safe_cancel_as_the_owner_and_reports_refusals(self):
        with patch.object(self.executor, "release_abandon", return_value={"ok": True, "remote_check": "x"}) as abandon:
            result, state = self.approve(stop_payload())
        abandon.assert_called_once_with(RID, by="owner")
        self.assertEqual((result["ok"], result["action"], state), (True, "owner_stop", "done"))
        with patch.object(self.executor, "release_build_cancel", return_value={"state": "building"}) as cancel:
            result, _ = self.approve(stop_payload("build", COMMIT))
        cancel.assert_called_once_with(COMMIT, by_owner=True)
        self.assertTrue(result["ok"])
        from stynpilot.broker.executor import ExecutionDenied
        with patch.object(self.executor, "release_abandon",
                          side_effect=ExecutionDenied("release_is_already_public_resume_it_to_finish")):
            result, state = self.approve(stop_payload())
        self.assertEqual((result["ok"], result["stopped"], state),
                         (False, "release_is_already_public_resume_it_to_finish", "failed"))

    def test_the_phone_shows_what_will_happen(self):
        text = " ".join(render_summary(stop_payload()))
        self.assertIn("STOP the stalled StyNpilot release 999999999999", text)
        self.assertIn("Nothing is installed or undone", text)
        self.assertIn("release build of commit cccccccccccc", " ".join(render_summary(stop_payload("build", COMMIT))))


class PhoneButtonTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.store = RequestStore(Path(t.name) / "requests.sqlite3")
        self.broker = Mock()
        self.broker.challenge.side_effect = lambda payload, decision: {"summary": render_summary(payload)}
        self.flow = ApprovalFlow(store=self.store, broker=self.broker, exchange=None,
                                 authorize={"endpoint": "https://issuer.example.test/authorize", "client_id": "app",
                                            "redirect_uri": "https://computer.example.test/approve/callback"})
        payload = {"kind": "release", "owner": OWNER, "device": DEVICE, "intent": {}, "expires_at": "2099-01-01T00:00:00Z"}
        receipt, _ = self.store.submit(kind="release", software="stynpilot-release-x", device=DEVICE, owner=OWNER,
                                       proposer=SimpleNamespace(client="chatgpt-connector", name="chatgpt"),
                                       payload=payload, summary=["x"], expires=time.time() + 3000)
        self.rid = receipt["request_id"]

    def test_only_a_running_release_gets_a_stop_request_and_it_is_an_ordinary_owner_request(self):
        with self.assertRaisesRegex(ApprovalError, "release_not_running"):
            self.flow.request_stop_release(self.rid)                         # still pending: deny it instead
        self.store.transition(self.rid, "pending", "approved")
        self.store.transition(self.rid, "approved", "running")
        filed = self.flow.request_stop_release(self.rid)
        payload = self.store.payload(filed)
        self.assertEqual((payload["action"], payload["target_kind"], payload["target"]),
                         ("owner_stop", "release", self.rid))
        self.assertEqual(self.store.status(filed, owner=OWNER, device=DEVICE)["state"], "pending")
        self.assertEqual(self.flow.request_stop_release(self.rid), filed)     # pressing twice: the same request
        with self.assertRaisesRegex(ApprovalError, "unknown_request"):
            self.flow.request_stop_release("e" * 64)

    def test_the_status_page_button_files_the_stop_and_opens_it(self):
        try:
            from starlette.testclient import TestClient
            from stynpilot.approval_web import build_app
        except ImportError:                                          # pragma: no cover
            self.skipTest("starlette not installed")
        host = "ryzen.example.test"
        client = TestClient(build_app(flow=self.flow, public_host=host), base_url="https://" + host,
                            follow_redirects=False)
        self.store.transition(self.rid, "pending", "approved")
        self.store.transition(self.rid, "approved", "running")
        self.broker.status.return_value = {"state": "running", "result": None}
        page = client.get("/approve/status/" + self.rid)
        self.assertIn("/approve/stop/" + self.rid, page.text)
        self.assertEqual(client.post("/approve/stop/" + self.rid).status_code, 403)            # no origin: refused
        self.assertEqual(client.post("/approve/stop/" + self.rid,
                                     headers={"origin": "https://evil.example"}).status_code, 403)
        moved = client.post("/approve/stop/" + self.rid, headers={"origin": "https://" + host})
        self.assertEqual(moved.status_code, 303)
        filed = moved.headers["location"].rsplit("/", 1)[1]
        self.assertEqual(self.store.payload(filed)["target"], self.rid)


sys.path.insert(0, os.path.dirname(__file__))
try:
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class ServerTests(unittest.TestCase):
    if create_server is not None:
        call, d, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)

    def invoke(self, arguments):
        return self.call("stynpilot_invoke", self.d(operation="stop.request", version=1, arguments=arguments), "claude")

    def test_an_assistant_can_only_ask_the_owner_to_stop(self):
        asked = self.invoke({"target_kind": "build", "target": COMMIT})
        self.assertTrue(asked["ok"], asked)
        payload = self.store.payload(asked["result"]["request_id"])
        self.assertEqual((payload["action"], payload["target_kind"], payload["target"], payload["name"]),
                         ("owner_stop", "build", COMMIT, "build-" + COMMIT[:12]))
        self.assertEqual(asked["result"]["state"], "pending")
        self.assertFalse(self.invoke({"target_kind": "build", "target": "x"})["ok"])
        self.assertFalse(self.invoke({"target_kind": "job", "target": COMMIT})["ok"])


if __name__ == "__main__":
    unittest.main()
