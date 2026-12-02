"""Dev61: monitoring and alerts, restart recovery, USB devices, Steam/Proton status and game launch."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from stynpilot import desktop_session, monitoring, steam_games, usb_devices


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
        with patch("stynpilot.vms._socket_ready", return_value=False):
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
        with patch("stynpilot.vms._socket_ready", return_value=False):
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


class USBTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sys, self.proc = self.root / "sys", self.root / "proc"
        (self.proc / "self").mkdir(parents=True)
        (self.proc / "swaps").write_text("Filename Type Size Used Priority\n")
        self.disk("sda", usb=False, removable="0")
        self.disk("sdb", usb=True, removable="1", parts=("sdb1",))
        (self.proc / "self/mounts").write_text("/dev/sda2 / ext4 rw 0 0\n/dev/sdb1 /media/owner/STICK vfat rw 0 0\n")

    def disk(self, name, *, usb, removable, parts=()):
        real = self.root / "devices" / ("usb1/1-1/host" if usb else "pci0000/ata1/host") / name
        real.mkdir(parents=True)
        (real / "model").write_text("Stick\n")
        block = self.sys / "block" / name
        block.mkdir(parents=True)
        (block / "device").symlink_to(real)
        (block / "removable").write_text(removable + "\n")
        (block / "size").write_text("30000000\n")
        for part in parts:
            (block / part).mkdir()

    def test_only_a_removable_usb_drive_without_system_files_is_ejectable(self):
        found = {d["device"]: d for d in usb_devices.drives(self.sys, self.proc)}
        self.assertTrue(found["sdb"]["ejectable"])
        self.assertEqual(found["sdb"]["partitions"][0]["mounted_at"], ["/media/owner/STICK"])
        self.assertFalse(found["sda"]["ejectable"])
        (self.proc / "self/mounts").write_text("/dev/sdb1 / ext4 rw 0 0\n")
        self.assertFalse(usb_devices.drives(self.sys, self.proc)[1]["ejectable"])

    def test_eject_unmounts_then_powers_off_through_udisks(self):
        calls = []
        mounts = {"sdb": (), "sdb1": ("/media/owner/STICK",)}

        def proof(*args, **kwargs):
            return {"identity": ("usb", 42), "mounted": dict(mounts),
                    "aliases": {"sdb": "/dev/disk/by-id/usb-stick",
                                "sdb1": "/dev/disk/by-id/usb-stick-part1"}}

        def run(argv, **kw):
            calls.append(argv[1:4])
            if argv[1] == "unmount":
                mounts["sdb1"] = ()
            return SimpleNamespace(returncode=0, stderr=b"")
        with patch.object(usb_devices.os, "access", return_value=True):
            result = usb_devices.eject("sdb", sys_root=self.sys, proc_root=self.proc, run=run, prove=proof)
        self.assertEqual(result["unmounted"], ["sdb1"])
        self.assertEqual(calls, [["unmount", "-b", "/dev/disk/by-id/usb-stick-part1"],
                                 ["power-off", "-b", "/dev/disk/by-id/usb-stick"]])
        for device, code in (("sda", "usb_device_not_ejectable"), ("sdz", "usb_device_not_found"),
                             ("../x", "usb_device_invalid")):
            with self.subTest(device=device), self.assertRaisesRegex(usb_devices.USBError, code):
                usb_devices.eject(device, sys_root=self.sys, proc_root=self.proc, run=run, prove=proof)

    def test_a_busy_drive_is_reported_not_forced(self):
        run = lambda argv, **kw: SimpleNamespace(returncode=1, stderr=b"Error unmounting: target is busy")
        def proof(*args, **kwargs):
            return {"identity": ("usb", 42), "mounted": {"sdb1": ("/media/owner/STICK",)},
                    "aliases": {"sdb": "/dev/disk/by-id/usb-stick",
                                "sdb1": "/dev/disk/by-id/usb-stick-part1"}}
        with patch.object(usb_devices.os, "access", return_value=True), \
                self.assertRaisesRegex(usb_devices.USBError, "usb_device_busy"):
            usb_devices.eject("sdb", sys_root=self.sys, proc_root=self.proc, run=run, prove=proof)


class SteamTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        apps = self.home / ".local/share/Steam/steamapps"
        (apps / "common/Proton 9.0").mkdir(parents=True)
        (self.home / ".local/share/Steam/compatibilitytools.d/GE-Proton9-20").mkdir(parents=True)
        self.manifest(apps, "570", "Dota 2", "4")
        self.manifest(apps, "1493710", "Proton Experimental", "4")
        self.manifest(apps, "730", "Counter-Strike 2", "6")
        (apps / "libraryfolders.vdf").write_text('"libraryfolders"\n{\n "0"\n {\n  "path"  "%s"\n }\n}\n'
                                                 % (self.home / ".local/share/Steam"))

    @staticmethod
    def manifest(apps, appid, name, flags):
        (apps / ("appmanifest_%s.acf" % appid)).write_text(
            '"AppState"\n{\n\t"appid"\t\t"%s"\n\t"name"\t\t"%s"\n\t"StateFlags"\t\t"%s"\n\t"SizeOnDisk"\t\t"2000000000"\n}\n'
            % (appid, name, flags))

    def test_games_proton_and_runtimes_are_listed(self):
        found = steam_games.status(self.home, proc=self.home / "noproc")
        games = {g["appid"]: g for g in found["games"]}
        self.assertEqual(games["570"]["state"], "installed")
        self.assertEqual(games["730"]["state"], "update required")
        self.assertEqual([r["name"] for r in found["runtimes"]], ["Proton Experimental"])
        self.assertEqual({p["name"] for p in found["proton"]}, {"Proton 9.0", "GE-Proton9-20"})

    def test_only_an_installed_ready_game_can_be_launched(self):
        self.assertEqual(steam_games.launch_argument(self.home, "570"), ("steam://rungameid/570", "Dota 2"))
        for appid, code in (("730", "game_not_ready_update_required"), ("1493710", "game_not_installed"),
                            ("999", "game_not_installed"), ("57 0", "game_appid_invalid")):
            with self.subTest(appid=appid), self.assertRaisesRegex(steam_games.GameError, code):
                steam_games.launch_argument(self.home, appid)

    def test_no_steam_library_says_what_to_do(self):
        empty = steam_games.status(self.home / "elsewhere")
        self.assertFalse(empty["library_found"])
        self.assertTrue(empty["next"])

    def test_desktop_launch_accepts_only_a_steam_game_link(self):
        seen = []
        run = lambda argv, timeout=20, env=None: seen.append(argv) or (0, "")
        desktop_session.launch(1000, "/usr/share/applications/steam.desktop", "steam", run=run,
                               link="steam://rungameid/570")
        self.assertEqual(seen[0][-2:], ["/usr/share/applications/steam.desktop", "steam://rungameid/570"])
        for link in ("steam://install/570", "https://x", "steam://rungameid/570;rm"):
            with self.subTest(link=link), self.assertRaisesRegex(desktop_session.DesktopError, "desktop_link_invalid"):
                desktop_session.launch(1000, "/x.desktop", "steam", run=run, link=link)


if __name__ == "__main__":
    unittest.main()
