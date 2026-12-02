"""Dev61: monitoring and alerts, restart recovery, USB devices, Steam/Proton status and game launch."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from stynpilot import monitoring


def fake_run(outputs):
    def run(argv, timeout=10):
        key = " ".join(argv)
        for match, answer in outputs.items():
            if match in key:
                return answer
        return 0, "", ""
    return run


class MonitoringTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "monitor"
        self.proc = Path(temp.name) / "proc"
        (self.proc / "sys/kernel/random").mkdir(parents=True)
        self.boot("11111111-1111-1111-1111-111111111111")
        self.clock = [1000.0]
        self.snapshot = {"disk_used_percent": 50.0, "memory_used_percent": 40.0, "cpu_temperature_c": 50.0}
        self.outputs = {"is-active stynpilot-installer": (0, "active\n", "")}

    def boot(self, value):
        (self.proc / "sys/kernel/random/boot_id").write_text(value + "\n")

    def monitor(self, **kw):
        return monitoring.Monitor(self.folder, run=fake_run(self.outputs), clock=lambda: self.clock[0], uid=1000,
                                  snapshot=lambda: dict(self.snapshot), proc=self.proc,
                                  reboot_flag=str(self.folder / "no-such-flag"), **kw)

    def test_a_healthy_computer_has_no_alerts(self):
        result = self.monitor().tick()
        self.assertEqual(result, {"new": [], "active": 0, "restarted": False})
        self.assertEqual(self.monitor().report()["active"], [])

    def test_alerts_are_actionable_tracked_and_resolved(self):
        self.snapshot["disk_used_percent"] = 96.0
        self.outputs["--user --failed"] = (0, "openrgb.service loaded failed failed OpenRGB\n", "")
        self.outputs["systemctl --failed"] = (0, "tailscaled.service loaded failed failed Tailscale\n", "")
        monitor = self.monitor()
        first = monitor.tick()
        self.assertEqual(sorted(first["new"]), ["disk.full", "unit.failed:tailscaled.service",
                                                "unit.failed:user:openrgb.service"])
        report = monitor.report()
        self.assertEqual(report["counts"]["critical"], 2)              # disk >= 95 and a critical system unit
        self.assertTrue(all(alert["next"] for alert in report["active"]))
        self.assertEqual(report["active"][0]["level"], "critical")
        self.clock[0] = 1300.0
        self.assertEqual(monitor.tick()["new"], [])                     # same problems: nothing new
        self.snapshot["disk_used_percent"] = 60.0
        self.outputs.pop("--user --failed")
        self.outputs.pop("systemctl --failed")
        monitor.tick()
        report = monitor.report()
        self.assertEqual(report["active"], [])
        self.assertEqual({a["id"] for a in report["resolved"]}, {"disk.full", "unit.failed:tailscaled.service",
                                                                 "unit.failed:user:openrgb.service"})
        self.assertEqual(next(a for a in report["resolved"] if a["id"] == "disk.full")["first_seen"], 1000.0)

    def test_security_updates_ssh_failures_and_a_stopped_installer(self):
        self.outputs["is-active stynpilot-installer"] = (3, "inactive\n", "")
        self.outputs["_SYSTEMD_UNIT=ssh.service"] = (0, "Failed password for root\n" * 25, "")
        with patch.object(monitoring.os, "access", return_value=True):
            self.outputs[monitoring.APT_CHECK] = (0, "", "12;3")
            ids = set(self.monitor().tick()["new"])
        self.assertEqual(ids, {"stynpilot.installer", "security.ssh_failures", "updates.security"})

    def test_after_a_restart_the_vm_service_comes_back_only_if_it_was_in_use(self):
        recovered = []
        monitor = self.monitor(recover_vm_session=lambda: recovered.append(1))
        with patch("stynpilot.vms._socket_ready", return_value=False, create=True):
            monitor.tick()
            self.assertEqual(recovered, [])                             # VMs never used: nothing started
            monitor.expect("vm_session")
            self.boot("22222222-2222-2222-2222-222222222222")
            result = monitor.tick()
        self.assertTrue(result["restarted"])
        self.assertEqual(recovered, [1])
        kinds = [event["kind"] for event in monitor.report()["events"]]
        self.assertEqual(kinds[:2], ["recovered", "restart_detected"])

    def test_a_failed_recovery_becomes_an_alert(self):
        def broken():
            raise RuntimeError("x")
        monitor = self.monitor(recover_vm_session=broken)
        monitor.expect("vm_session")
        with patch("stynpilot.vms._socket_ready", return_value=False, create=True):
            self.assertIn("recovery.vm_session", monitor.tick()["new"])

    def test_a_broken_check_does_not_hide_the_others(self):
        self.snapshot["cpu_temperature_c"] = 96.0
        run = fake_run(self.outputs)

        def flaky(argv, timeout=10):
            if "--failed" in argv:
                raise OSError("boom")
            return run(argv, timeout)
        monitor = monitoring.Monitor(self.folder, run=flaky, clock=lambda: 1.0, uid=1000,
                                     snapshot=lambda: dict(self.snapshot), proc=self.proc,
                                     reboot_flag=str(self.folder / "none"))
        self.assertEqual(monitor.tick()["new"], ["temperature.high"])

    def test_the_log_file_is_private(self):
        self.monitor().tick()
        self.assertEqual(os.stat(self.folder / "alerts.json").st_mode & 0o777, 0o600)
        json.loads((self.folder / "alerts.json").read_text())


class UnavailableChecksTests(MonitoringTests):
    def test_prior_warning_survives_failed_check(self):
        monitor = self.monitor()
        self.snapshot["disk_used_percent"] = 95
        self.outputs["--user --failed"] = (0, "openrgb.service loaded failed failed OpenRGB\n", "")
        self.outputs["systemctl --failed"] = (0, "NetworkManager.service loaded failed failed network\n", "")
        monitor.tick()
        self.assertEqual(set(a["id"] for a in monitor.report()["active"]),
                         {"disk.full", "unit.failed:NetworkManager.service", "unit.failed:user:openrgb.service"})
        self.clock[0] += 300
        self.snapshot.pop("disk_used_percent")
        self.outputs["systemctl --failed"] = (1, "", "unavailable")
        self.outputs["--user --failed"] = (0, "", "")
        monitor.tick()
        report = monitor.report()
        self.assertEqual(set(a["id"] for a in report["active"]),
                         {"disk.full", "unit.failed:NetworkManager.service"})
        self.assertEqual(report["checks"]["disk"]["status"], "unavailable")
        self.assertEqual(report["checks"]["disk"]["last_success"], 1000.0)
        self.assertEqual(report["checks"]["user_units"]["status"], "ok")
        self.snapshot["disk_used_percent"] = 42
        self.outputs["systemctl --failed"] = (0, "", "")
        monitor.tick()
        self.assertEqual(monitor.report()["active"], [])

    def test_ssh_unreadable_does_not_resolve_existing_alert(self):
        monitor = self.monitor()
        self.outputs["_SYSTEMD_UNIT=ssh.service"] = (0, "Failed password\n" * 21, "")
        monitor.tick()
        self.outputs["_SYSTEMD_UNIT=ssh.service"] = (0, "", "insufficient permissions")
        monitor.tick()
        self.assertIn("security.ssh_failures", {a["id"] for a in monitor.report()["active"]})
        self.assertEqual(monitor.report()["checks"]["ssh"]["status"], "unavailable")
