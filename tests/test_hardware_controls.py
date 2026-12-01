"""Dev46: bounded hardware controls inside an owner passkey grant."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot import hardware_controls as hw

AUTHORITY = "c" * 64


class RangeTests(unittest.TestCase):
    def test_validate(self):
        self.assertEqual(hw.validate("audio.volume", {"percent": 40, "mute": False}), {"percent": 40, "mute": False})
        self.assertEqual(hw.validate("rgb.color", {"color": "#ff8800"}), {"color": "FF8800"})
        self.assertEqual(hw.validate("bluetooth.connect", {"address": "aa:bb:cc:dd:ee:ff", "connect": True}),
                         {"address": "AA:BB:CC:DD:EE:FF", "connect": True})
        for control, settings, code in (
                ("audio.volume", {"percent": 150}, "hardware_value_out_of_range"),
                ("audio.volume", {"percent": True}, "hardware_control_invalid"),
                ("audio.volume", {}, "hardware_control_invalid"),
                ("display.brightness", {"percent": 0}, "hardware_value_out_of_range"),
                ("display.brightness", {"percent": 5}, "hardware_value_out_of_range"),
                ("rgb.color", {"color": "red; rm -rf /"}, "hardware_control_invalid"),
                ("bluetooth.connect", {"address": "aa:bb", "connect": True}, "hardware_control_invalid"),
                ("fan.speed", {"percent": 10}, "hardware_control_invalid")):
            with self.assertRaises(hw.HardwareError) as caught:
                hw.validate(control, settings)
            self.assertEqual(caught.exception.code, code, (control, settings))

    def test_owner_session_commands(self):
        calls = []

        def run(argv, timeout=20, env=None):
            calls.append(argv)
            self.assertEqual(env["XDG_RUNTIME_DIR"], "/run/user/1000")
            if argv[1] == "get-volume":
                return 0, "Volume: 0.40 [MUTED]\n"
            if argv[1:] == ["devices", "Paired"]:
                return 0, "Device AA:BB:CC:DD:EE:FF Headphones\n"
            return 0, ""
        self.assertEqual(hw.apply_owner("audio.volume", {"percent": 40, "mute": True}, 1000, run=run),
                         {"percent": 40, "mute": True})
        self.assertEqual(calls[0], ["/usr/bin/wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "40%"])
        hw.apply_owner("bluetooth.connect", {"address": "AA:BB:CC:DD:EE:FF", "connect": True}, 1000, run=run)
        self.assertEqual(calls[-1], ["/usr/bin/bluetoothctl", "connect", "AA:BB:CC:DD:EE:FF"])
        with self.assertRaises(hw.HardwareError) as caught:
            hw.apply_owner("bluetooth.connect", {"address": "11:22:33:44:55:66", "connect": True}, 1000, run=run)
        self.assertEqual(caught.exception.code, "bluetooth_device_not_paired")

    def test_backlight_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            dev = Path(tmp) / "intel_backlight"
            dev.mkdir()
            (dev / "type").write_text("raw\n")
            (dev / "max_brightness").write_text("1000\n")
            (dev / "brightness").write_text("500\n")
            self.assertEqual(hw.apply_root("display.brightness", {"percent": 10}, root=tmp),
                             {"percent": 10, "device": "intel_backlight"})
            self.assertEqual((dev / "brightness").read_text(), "100")
            with self.assertRaises(hw.HardwareError):
                hw.apply_root("display.brightness", {"percent": 50}, root=os.path.join(tmp, "none"))


class HardwareGrantFlow(unittest.TestCase):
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

    def approve(self, controls, mode="grant"):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "runner", "action": "hardware_profile", "name": "hardware-controls", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": mode,
                   "days": 7 if mode == "grant" else 0, "expires_at": expires,
                   "revision": self.runner("hardware_profile", {"client": "assistant"})["result"]["revision"]}
        if mode == "grant":
            payload.update(authority=AUTHORITY, operations=["set"], targets={c: hw.digest(c) for c in controls})
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        with patch.object(self.executor, "_prove", return_value=("proof-" + os.urandom(6).hex(), {"kid": "f"})), \
                patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_grant_admit_and_root_control(self):
        args = {"client": "assistant", "control": "audio.volume", "settings": {"percent": 30}}
        self.assertEqual(self.runner("hardware_admit", args, confirm=lambda: AUTHORITY)["error"],
                         "hardware_profile_inactive_or_changed")
        granted = self.approve(["audio.volume", "display.brightness"])
        self.assertTrue(granted["result"]["ok"], granted)
        self.assertIn("Fan and pump speeds", " ".join(granted["summary"]))
        admitted = self.runner("hardware_admit", args, confirm=lambda: AUTHORITY)
        self.assertEqual(admitted["result"]["settings"], {"percent": 30})
        self.assertFalse(self.runner("hardware_admit", dict(args, settings={"percent": 101}),
                                     confirm=lambda: AUTHORITY)["ok"])
        self.assertEqual(self.runner("hardware_admit", dict(args, control="rgb.color", settings={"color": "#000000"}),
                                     confirm=lambda: AUTHORITY)["error"], "hardware_profile_inactive_or_changed")
        # The backlight is installer-side only, and the owner-side path cannot be used for it.
        self.assertEqual(self.runner("hardware_admit", dict(args, control="display.brightness",
                                                            settings={"percent": 50}),
                                     confirm=lambda: AUTHORITY)["error"], "hardware_request_invalid")
        with patch.object(hw, "apply_root", return_value={"percent": 50, "device": "x"}) as root:
            done = self.runner("hardware_root_set", dict(args, control="display.brightness", settings={"percent": 50}),
                               confirm=lambda: AUTHORITY)
        self.assertTrue(done["result"]["ok"], done)
        root.assert_called_once_with("display.brightness", {"percent": 50})
        history = self.runner("hardware_profile", {"client": "assistant"})["result"]["history"]
        self.assertEqual(sorted(h["outcome"] for h in history), ["admitted", "done"])


if __name__ == "__main__":
    unittest.main()
