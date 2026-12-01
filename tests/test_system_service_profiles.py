"""Dev46: owner-approved system (root) service lifecycle within a per-client, per-unit passkey grant."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot.broker import system_service_profiles as ssp

AUTHORITY = "c" * 64


class FakeSystemd:
    def __init__(self):
        self.units = {"cups.service": {"active": "inactive", "startup": "disabled", "exec": "/usr/sbin/cupsd -l"},
                      "openrgb.service": {"active": "active", "startup": "enabled", "exec": "/usr/bin/openrgb --server"}}
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        assert argv[:3] == ["/usr/bin/systemctl", "--system", "--no-pager"], argv
        verb, unit = argv[3], argv[-1]
        row = self.units.get(unit)
        if verb == "show":
            props = argv[4].split("=", 1)[1].split(",")
            if row is None:
                return 0, "Id=%s\nLoadState=not-found\n" % unit
            values = {"Id": unit, "Names": unit, "LoadState": "loaded", "FragmentPath": "/usr/lib/systemd/system/" + unit,
                      "DropInPaths": "", "Type": "simple", "User": "", "Group": "",
                      "ExecStart": "{ path=%s ; argv[]=%s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; "
                                   "pid=0 ; code=(null) ; status=0/0 }" % (row["exec"].split()[0], row["exec"]),
                      "ExecStartPre": "", "ExecStartPost": "", "ExecStop": "", "ExecReload": "", "Transient": "no",
                      "CanStart": "yes", "CanStop": "yes", "CanReload": "no",
                      "ActiveState": row["active"], "UnitFileState": row["startup"]}
            return 0, "".join("%s=%s\n" % (p, values.get(p, "")) for p in props)
        if verb == "cat":
            return (0, "[Service]\nExecStart=%s\n" % row["exec"]) if row else (1, "")
        if verb in ("enable", "disable"):
            row["startup"] = verb + "d"
            return 0, ""
        verb = argv[4]
        if verb in ("start", "restart", "reload"):
            row["active"] = "active"
        elif verb == "stop":
            row["active"] = "inactive"
        return 0, ""


class UnitRules(unittest.TestCase):
    def test_protected_and_invalid_units(self):
        for unit in ("cups.service", "openrgb.service", "docker.service", "bluetooth.service", "libvirtd.service"):
            self.assertTrue(ssp.allowed_unit(unit), unit)
        for unit in ("ssh.service", "sshd.service", "NetworkManager.service", "tailscaled.service",
                     "systemd-logind.service", "stynpilot-installer.service", "gdm.service", "ufw.service",
                     "unattended-upgrades.service", "ollama.service", "getty@tty1.service", "foo@.service",
                     "cups.socket", "../x.service", "", None):
            self.assertFalse(ssp.allowed_unit(unit), unit)


class SystemServiceFlow(unittest.TestCase):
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
        self.systemd = FakeSystemd()
        self.executor.system_services._runner = self.systemd
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)

    def runner(self, call, args, confirm=None):
        return self.service.handle({"op": "runner", "call": call, "args": args}, confirm=confirm)

    def payload(self, mode="grant", **extra):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        body = {"kind": "runner", "action": "system_service_profile", "name": "system-services", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": mode, "days": 7 if mode == "grant" else 0,
                "revision": self.runner("system_service_profile", {"client": "assistant"})["result"]["revision"],
                "expires_at": expires}
        if mode == "grant":
            targets = self.runner("system_service_targets", {"units": ["cups.service"]})["result"]
            body.update(authority=AUTHORITY, targets=targets, operations=["start", "stop", "enable"])
        body.update(extra)
        return body

    def approve(self, payload, passkey=True):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "fixture"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def change(self, unit, mode, authority=AUTHORITY):
        return self.runner("system_service_change", {"client": "assistant", "unit": unit, "mode": mode},
                           confirm=lambda: authority)

    def test_grant_then_green_operations_with_history(self):
        self.assertEqual(self.change("cups.service", "start")["error"], "system_service_profile_inactive_or_changed")
        self.assertFalse(self.runner("system_service_targets", {"units": ["ssh.service"]})["ok"])
        self.assertEqual(self.approve(self.payload(), passkey=False)["error"],
                         "system_service_profile_requires_passkey")
        granted = self.approve(self.payload())
        self.assertTrue(granted["result"]["ok"], granted)
        self.assertIn("existing (often administrator) privileges", " ".join(granted["summary"]))
        started = self.change("cups.service", "start")
        self.assertTrue(started["ok"], started)
        self.assertEqual(started["result"]["activity"], "active")
        self.assertIn(["/usr/bin/systemctl", "--system", "--no-pager", "--job-mode=fail", "start", "--", "cups.service"],
                      self.systemd.calls)
        self.assertEqual(self.change("cups.service", "enable")["result"]["startup"], "enabled")
        # Not granted: operation, unit, other client authority, confirmation.
        self.assertEqual(self.change("cups.service", "restart")["error"], "system_service_profile_inactive_or_changed")
        self.assertEqual(self.change("openrgb.service", "stop")["error"], "system_service_profile_inactive_or_changed")
        self.assertEqual(self.change("cups.service", "stop", authority="d" * 64)["error"],
                         "system_service_profile_inactive_or_changed")
        self.assertEqual(self.runner("system_service_change", {"client": "assistant", "unit": "cups.service",
                                                               "mode": "stop"})["error"],
                         "software_dispatch_confirmation_required")
        # A changed definition stops the grant for that unit.
        self.systemd.units["cups.service"]["exec"] = "/usr/sbin/cupsd -l --debug"
        self.assertEqual(self.change("cups.service", "stop")["error"], "system_service_profile_inactive_or_changed")
        history = self.runner("system_service_profile", {"client": "assistant"})["result"]["history"]
        self.assertEqual([h["outcome"] for h in history if h["outcome"] == "done"], ["done", "done"])
        from stynpilot import managed_activity
        self.assertFalse(managed_activity.held(self.state))

    def test_suspend_and_revoke(self):
        self.assertTrue(self.approve(self.payload())["result"]["ok"])
        self.assertTrue(self.approve(self.payload("suspend"))["result"]["ok"])
        self.assertEqual(self.change("cups.service", "start")["error"], "system_service_profile_inactive_or_changed")
        self.assertTrue(self.approve(self.payload("resume"))["result"]["ok"])
        self.assertTrue(self.change("cups.service", "start")["ok"])
        self.assertTrue(self.approve(self.payload("revoke"))["result"]["ok"])
        self.assertIsNone(self.runner("system_service_profile", {"client": "assistant"})["result"]["grant"])

    def test_refused_while_power_change_pending(self):
        from stynpilot.broker import power
        self.assertTrue(self.approve(self.payload())["result"]["ok"])
        power.arm(self.state, "ab" * 32, {"mode": "reboot", "client": "x", "delay_minutes": 5}, "boot")
        self.assertEqual(self.change("cups.service", "start")["error"], "power_change_pending")
        self.assertTrue(self.runner("system_service_profile", {"client": "assistant"})["ok"])


if __name__ == "__main__":
    unittest.main()
