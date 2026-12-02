"""Dev62: a cancelled or expired release stops saying "running" on the owner's phone."""
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from stynpilot.approval import ApprovalFlow
from stynpilot.requests import RequestStore

OWNER, DEVICE = "owner-1", "dtdev_SYNTHETIC903"


class ReleaseStatusTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = RequestStore(Path(temp.name) / "requests.sqlite3")
        self.broker = Mock()
        self.flow = ApprovalFlow(store=self.store, broker=self.broker, exchange=None,
                                 authorize={"endpoint": "https://issuer.example.test/authorize", "client_id": "app",
                                            "redirect_uri": "https://computer.example.test/approve/callback"})
        payload = {"kind": "release", "owner": OWNER, "device": DEVICE, "intent": {}, "expires_at": "2099-01-01T00:00:00Z"}
        receipt, _ = self.store.submit(kind="release", software="stynpilot-release-x", device=DEVICE, owner=OWNER,
                                       proposer=SimpleNamespace(client="chatgpt-connector", name="chatgpt"),
                                       payload=payload, summary=["x"], expires=time.time() + 3000)
        self.rid = receipt["request_id"]
        self.store.transition(self.rid, "pending", "approved")
        self.store.transition(self.rid, "approved", "running")

    def test_a_finished_installer_record_settles_the_phone_status(self):
        result = {"ok": False, "approval_spent": True, "release_state": "abandoned_after_drafted", "resumable": False,
                  "abandoned_because": "abandoned_on_request"}
        self.broker.status.return_value = {"state": "failed", "result": result}
        status = self.flow.status(self.rid)
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["result"]["release_state"], "abandoned_after_drafted")

    def test_a_still_running_or_unreachable_installer_changes_nothing(self):
        self.broker.status.return_value = {"state": "running", "result": None}
        self.assertEqual(self.flow.status(self.rid)["state"], "running")
        self.broker.status.side_effect = OSError("down")
        self.assertEqual(self.flow.status(self.rid)["state"], "running")


if __name__ == "__main__":
    unittest.main()
