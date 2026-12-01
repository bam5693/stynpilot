"""Dev46: several scoped capability grants approved with ONE phone passkey ceremony (existing batch flow)."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot import flatpak_apps, hardware_controls

AUTHORITY = "c" * 64


class GrantBatchTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=self.state, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)

    def runner(self, call, args, confirm=None):
        return self.service.handle({"op": "runner", "call": call, "args": args}, confirm=confirm)

    def step(self, action, name, targets, operations):
        call = action
        return {"kind": "runner", "action": action, "name": name, "owner": "owner", "device": "dtdev_SYNTHETIC900",
                "client": "assistant", "mode": "grant", "days": 7, "authority": AUTHORITY, "targets": targets,
                "operations": operations,
                "revision": self.runner(call, {"client": "assistant"})["result"]["revision"]}

    def approve(self, payload, passkey=True):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "f"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_one_approval_grants_several_capabilities(self):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        steps = [self.step("hardware_profile", "hardware-controls", {"audio.volume": hardware_controls.digest("audio.volume")},
                           ["set"]),
                 self.step("flatpak_profile", "flatpak-apps", {"org.gimp.GIMP": flatpak_apps.digest("org.gimp.GIMP")},
                           ["install"])]
        payload = {"kind": "runner", "action": "batch", "name": "batch", "owner": "owner", "device": "dtdev_SYNTHETIC900",
                   "expires_at": expires, "operations": steps, "supersedes": []}
        self.assertFalse(self.approve(payload, passkey=False).get("result", {}).get("ok"))
        done = self.approve(payload)
        self.assertTrue(done["result"]["ok"], done)
        text = " ".join(done["summary"])
        self.assertIn("speaker volume", text)
        self.assertIn("org.gimp.GIMP", text)
        self.assertTrue(self.runner("hardware_profile", {"client": "assistant"})["result"]["grant"]["active"])
        self.assertTrue(self.runner("flatpak_profile", {"client": "assistant"})["result"]["grant"]["active"])
        admitted = self.runner("flatpak_admit", {"client": "assistant", "target": "org.gimp.GIMP",
                                                 "operation": "install"}, confirm=lambda: AUTHORITY)
        self.assertTrue(admitted["ok"], admitted)

    def test_a_bad_step_is_refused_before_approval(self):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        steps = [self.step("hardware_profile", "hardware-controls", {"audio.volume": "0" * 64}, ["set"]),
                 self.step("flatpak_profile", "flatpak-apps", {"org.gimp.GIMP": flatpak_apps.digest("org.gimp.GIMP")},
                           ["install"])]
        payload = {"kind": "runner", "action": "batch", "name": "batch", "owner": "owner", "device": "dtdev_SYNTHETIC900",
                   "expires_at": expires, "operations": steps, "supersedes": []}
        self.assertFalse(self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})["ok"])


if __name__ == "__main__":
    unittest.main()
