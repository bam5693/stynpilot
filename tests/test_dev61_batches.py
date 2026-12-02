"""Dev61: the remaining owner grants (Ubuntu package profile, project group access) can join one batch approval."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot import hardware_controls
from stynpilot.broker import batch

AUTHORITY, POLICY = "c" * 64, "d" * 64
DEVICE = "dtdev_SYNTHETIC900"


class Dev61BatchTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=self.state, owner="owner", device=DEVICE, verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)
        for target, value in (("stynpilot.broker.executor.apt.archive_signer_pinned", True),
                              ("stynpilot.broker.executor.apt.policy_fingerprint", POLICY)):
            p = patch(target, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def runner(self, call, args, confirm=None):
        return self.service.handle({"op": "runner", "call": call, "args": args}, confirm=confirm)

    def approve(self, payload):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        with patch.object(self.executor, "_prove", return_value=("proof-" + os.urandom(6).hex(), {"kid": "f"})), \
                patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def software_step(self):
        return {"kind": "runner", "action": "software_profile", "name": "ubuntu-software", "owner": "owner",
                "device": DEVICE, "client": "assistant", "mode": "grant", "days": 7, "updates": False,
                "revision": self.executor.software_profiles.status("assistant")["revision"],
                "authority": AUTHORITY, "apt_policy": POLICY}

    def hardware_step(self):
        return {"kind": "runner", "action": "hardware_profile", "name": "hardware-controls", "owner": "owner",
                "device": DEVICE, "client": "assistant", "mode": "grant", "days": 7, "authority": AUTHORITY,
                "targets": {"audio.volume": hardware_controls.digest("audio.volume")}, "operations": ["set"],
                "revision": self.runner("hardware_profile", {"client": "assistant"})["result"]["revision"]}

    def batch(self, steps):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "batch", "name": "batch", "owner": "owner", "device": DEVICE,
                "expires_at": expires, "operations": steps, "supersedes": []}

    def test_software_and_project_grants_are_batchable_but_board_enrollment_stays_single(self):
        self.assertTrue({"software_profile", "project_access"} <= batch.STEP_ACTIONS)
        self.assertNotIn("board_enroll", batch.STEP_ACTIONS)
        step = {"kind": "runner", "action": "board_enroll", "owner": "owner", "device": DEVICE}
        with self.assertRaisesRegex(batch.BatchError, "batch_step_not_allowed"):
            batch.check_shape(self.batch([step, self.hardware_step()]) | {}, "owner", DEVICE)

    def test_one_fingerprint_grants_ubuntu_packages_and_a_hardware_control(self):
        done = self.approve(self.batch([self.software_step(), self.hardware_step()]))
        self.assertTrue(done["result"]["ok"], done)
        self.assertEqual([row["state"] for row in done["result"]["steps"]], ["done", "done"])
        self.assertIn("routine software", " ".join(done["summary"]))
        self.assertTrue(self.executor.software_profiles.status("assistant")["active"])
        self.assertTrue(self.runner("hardware_profile", {"client": "assistant"})["result"]["grant"]["active"])


class PowerButtonTests(Dev61BatchTests):
    def setUp(self):
        super().setUp()
        self.folder = self.state / "logind.conf.d"
        self.executor.power_button_folder = self.folder
        self.reloads = []
        p = patch("stynpilot.broker.power_button.subprocess.run",
                  side_effect=lambda argv, **kw: self.reloads.append(argv))
        p.start()
        self.addCleanup(p.stop)

    def request(self, mode):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "power_button", "name": "power-button", "owner": "owner",
                "device": DEVICE, "client": "assistant", "mode": mode, "expires_at": expires}

    def test_protect_then_default_with_a_fingerprint_each_time(self):
        from stynpilot.broker import power_button
        done = self.approve(self.request("protect"))
        self.assertTrue(done["result"]["ok"], done)
        self.assertIn("short press will do nothing", " ".join(done["summary"]))
        path = self.folder / power_button.NAME
        self.assertEqual(path.read_bytes(), power_button.CONTENT)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        self.assertIn("--signal=HUP", self.reloads[0])
        self.assertTrue(self.approve(self.request("default"))["result"]["ok"])
        self.assertFalse(path.exists())

    def test_a_file_changed_by_someone_else_is_left_alone(self):
        from stynpilot.broker import power_button
        self.folder.mkdir()
        (self.folder / power_button.NAME).write_text("[Login]\nHandlePowerKey=suspend\n")
        done = self.approve(self.request("protect"))
        self.assertFalse(done["result"]["ok"])
        self.assertEqual(done["result"]["stopped"], "power_button_file_changed_outside_stynpilot")
        self.assertIn("suspend", (self.folder / power_button.NAME).read_text())

    def test_no_passkey_no_change_and_bad_modes_are_refused(self):
        bad = self.request("off")
        self.assertFalse(self.service.handle({"op": "challenge", "payload": bad, "decision": "approve"})["ok"])
        answer = self.service.handle({"op": "challenge", "payload": self.request("protect"), "decision": "approve"})
        request = {"op": "runner_admin", "payload": self.request("protect"),
                   "challenge": answer["challenge"]["challenge"], "proof": "t"}
        with patch.object(self.executor, "_prove", return_value=("proof-x", None)), \
                patch.object(self.executor, "_used_passkey"):
            self.assertFalse(self.service.handle(request).get("ok"))
        self.assertFalse(self.folder.exists())

    def test_it_can_join_a_batch(self):
        steps = [self.hardware_step(), {k: v for k, v in self.request("protect").items() if k != "expires_at"}]
        done = self.approve(self.batch(steps))
        self.assertTrue(done["result"]["ok"], done)


if __name__ == "__main__":
    unittest.main()
