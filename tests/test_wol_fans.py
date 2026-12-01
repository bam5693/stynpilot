"""Dev46: Wake-on-LAN and supervised fan/pump control."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from stynpilot import wake_on_lan as wol
from stynpilot.broker import fan_control as fc

AUTHORITY = "c" * 64
ETHTOOL = "Settings for enp5s0:\n\tSupports Wake-on: pumbg\n\tWake-on: %s\n"


class WakeTests(unittest.TestCase):
    def test_magic_packet_and_send(self):
        packet = wol.magic_packet("AA:BB:CC:DD:EE:FF")
        self.assertEqual((len(packet), packet[:6], packet[6:12]), (102, b"\xff" * 6, bytes.fromhex("aabbccddeeff")))
        sent = []

        class Sock:
            def __init__(self, *a):
                pass
            __enter__ = lambda self: self
            __exit__ = lambda self, *a: None
            setsockopt = lambda self, *a: None
            sendto = lambda self, data, addr: sent.append((data, addr))
        self.assertEqual(wol.wake("AA:BB:CC:DD:EE:FF", sock_factory=Sock)["sent"], 2)
        self.assertEqual(sent[0][1], ("255.255.255.255", 9))
        with self.assertRaises(wol.WakeError):
            wol.magic_packet("aa:bb:cc:dd:ee:ff")

    def test_nic_flag_changes_are_verified(self):
        state = {"flag": "d"}

        def run(argv, **kw):
            if "-s" in argv:
                state["flag"] = argv[-1]
            return SimpleNamespace(returncode=0, stdout=(ETHTOOL % state["flag"]).encode())
        self.assertTrue(wol.nic_set("nic:enp5s0", True, run=run)["magic_packet_enabled"])
        self.assertFalse(wol.nic_status("nic:enp5s0", run=lambda a, **k: SimpleNamespace(
            returncode=0, stdout=(ETHTOOL % "d").encode()))["magic_packet_enabled"])


class FanTree:
    def __init__(self, root):
        self.base = Path(root) / "hwmon2"
        self.base.mkdir(parents=True)
        for name, value in (("pwm1", 120), ("pwm1_enable", 2), ("fan1_input", 900), ("fan1_label", "CPU fan"),
                            ("pwm2", 200), ("pwm2_enable", 2), ("fan2_input", 2000), ("fan2_label", "AIO Pump"),
                            ("temp1_input", 45000), ("temp1_crit", 100000)):
            (self.base / name).write_text("%s\n" % value)

    def get(self, name):
        return (self.base / name).read_text().strip()

    def put(self, name, value):
        (self.base / name).write_text("%s\n" % value)


class FanTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "hwmon"
        self.state = Path(temp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.tree = FanTree(self.root)
        self.now = [1000.0]
        self.clock = lambda: self.now[0]

    def test_floors_channels_and_restore_paths(self):
        chans = {c["channel"]: c for c in fc.channels(self.root)}
        self.assertEqual((chans["hwmon2/pwm1"]["floor_percent"], chans["hwmon2/pwm2"]["floor_percent"]), (35, 70))
        for target, pct, code in (("hwmon2/pwm1", 20, "fan_value_below_safe_floor"),
                                  ("hwmon2/pwm2", 50, "fan_value_below_safe_floor"),
                                  ("hwmon2/pwm9", 80, "fan_channel_not_controllable")):
            with self.assertRaises(fc.FanError) as caught:
                fc.set_duty(self.state, target, pct, 60, root=self.root, clock=self.clock)
            self.assertEqual(caught.exception.code, code)
        fc.set_duty(self.state, "hwmon2/pwm1", 60, 60, root=self.root, clock=self.clock)
        self.assertEqual((self.tree.get("pwm1_enable"), self.tree.get("pwm1")), ("1", "153"))
        self.assertIsNone(fc.supervise(self.state, root=self.root, clock=self.clock))
        self.now[0] += 61
        self.assertEqual(fc.supervise(self.state, root=self.root, clock=self.clock), "expired")
        self.assertEqual((self.tree.get("pwm1_enable"), self.tree.get("pwm1")), ("2", "120"))
        fc.set_duty(self.state, "hwmon2/pwm1", 60, 600, root=self.root, clock=self.clock)
        self.tree.put("temp1_input", 96000)                      # within 5 °C of crit
        self.assertEqual(fc.supervise(self.state, root=self.root, clock=self.clock), "temperature_trip")
        self.assertEqual(self.tree.get("pwm1_enable"), "2")
        self.tree.put("temp1_input", 45000)
        fc.set_duty(self.state, "hwmon2/pwm1", 60, 600, root=self.root, clock=self.clock)
        self.tree.put("fan1_input", 0)
        self.assertEqual(fc.supervise(self.state, root=self.root, clock=self.clock), "fan_stalled_or_unreadable")
        self.tree.put("fan1_input", 900)
        fc.set_duty(self.state, "hwmon2/pwm1", 80, 600, root=self.root, clock=self.clock)
        self.assertEqual(fc.restore_all(self.state, root=self.root), ["hwmon2/pwm1"])   # e.g. installer start
        self.assertEqual(self.tree.get("pwm1"), "120")
        self.tree.put("temp1_input", 85000)
        with self.assertRaises(fc.FanError):
            fc.set_duty(self.state, "hwmon2/pwm1", 80, 600, root=self.root, clock=self.clock)


class GrantFlows(unittest.TestCase):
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

    def grant(self, action, name, targets, operations, digest):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "runner", "action": action, "name": name, "owner": "owner", "device": "dtdev_SYNTHETIC900",
                   "client": "assistant", "mode": "grant", "days": 7, "expires_at": expires, "authority": AUTHORITY,
                   "operations": operations, "targets": {t: digest(t) for t in targets},
                   "revision": self.runner(action, {"client": "assistant"})["result"]["revision"]}
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        self.assertTrue(answer["ok"], answer)
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        with patch.object(self.executor, "_prove", return_value=("p-" + os.urandom(6).hex(), {"kid": "f"})), \
                patch.object(self.executor, "_used_passkey"):
            done = self.service.handle(request)
        self.assertTrue(done["result"]["ok"], done)
        return answer["challenge"]["summary"]

    def test_fan_and_wol_grants(self):
        summary = self.grant("fan_profile", "fan-control", ["hwmon2/pwm1"], ["set"], fc.digest)
        self.assertIn("supervised every 2 seconds", " ".join(summary))
        args = {"client": "assistant", "target": "hwmon2/pwm1", "percent": 60, "seconds": 120}
        with patch.object(fc, "set_duty", return_value={"ok": True, "channel": "hwmon2/pwm1"}) as setter:
            self.assertTrue(self.runner("fan_set", args, confirm=lambda: AUTHORITY)["ok"])
        setter.assert_called_once()
        self.assertEqual(self.runner("fan_set", dict(args, target="hwmon2/pwm2"), confirm=lambda: AUTHORITY)["error"],
                         "fan_profile_inactive_or_changed")
        self.grant("wol_profile", "wake-on-lan", ["AA:BB:CC:DD:EE:FF", "nic:enp5s0"], ["wake", "enable"], wol.digest)
        self.assertTrue(self.runner("wol_admit", {"client": "assistant", "target": "AA:BB:CC:DD:EE:FF",
                                                  "operation": "wake"}, confirm=lambda: AUTHORITY)["ok"])
        with patch.object(wol, "nic_set", return_value={"ok": True, "magic_packet_enabled": True}):
            self.assertTrue(self.runner("wol_root", {"client": "assistant", "target": "nic:enp5s0",
                                                     "operation": "enable"}, confirm=lambda: AUTHORITY)["ok"])
        self.assertEqual(self.runner("wol_root", {"client": "assistant", "target": "nic:enp5s0",
                                                  "operation": "disable"}, confirm=lambda: AUTHORITY)["error"],
                         "wol_profile_inactive_or_changed")


if __name__ == "__main__":
    unittest.main()
