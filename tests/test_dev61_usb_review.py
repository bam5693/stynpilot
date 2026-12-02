"""Dev61 USB safety regression tests; no physical device is touched."""
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from stynpilot import usb_devices, usb_eject_safety as safety


class ProofTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.sys, self.proc = root / "sys", root / "proc"
        self.disk = self.sys / "block/sdb"
        self.part = self.disk / "sdb1"
        (self.part / "holders").mkdir(parents=True)
        (self.disk / "holders").mkdir()
        physical = root / "usb1/1-1"
        physical.mkdir(parents=True)
        for field in ("idVendor", "idProduct", "busnum", "devnum"):
            (physical / field).write_text("1")
        (self.disk / "device").symlink_to(physical)
        for path, value in ((self.disk / "removable", "1"), (self.disk / "diskseq", "42"),
                            (self.disk / "dev", "8:16"), (self.part / "dev", "8:17"),
                            (self.part / "partition", "1")):
            path.write_text(value)
        (self.proc / "self").mkdir(parents=True)
        self.mounts = self.proc / "self/mountinfo"
        self.mounts.write_text("30 20 8:17 / /media/owner/STICK rw - vfat /dev/disk/by-id/usb-stick-part1 rw\n")
        (self.proc / "swaps").write_text("Filename Type Size Used Priority\n")
        self.host_mounts = ["/media/owner/STICK"]
        self.properties = {}

    def query(self, path, interface, prop):
        name = path.rsplit("/", 1)[1]
        if (name, prop) in self.properties:
            return self.properties[name, prop]
        values = {"DeviceNumber": os.makedev(8, 17 if name == "sdb1" else 16),
                  "HintSystem": False, "Drive": "/org/freedesktop/UDisks2/drives/stick",
                  "ConnectionBus": "usb", "Removable": True, "CanPowerOff": True, "SiblingId": "",
                  "IdUsage": "filesystem" if name == "sdb1" else "", "MountPoints": self.host_mounts}
        return values[prop]

    def prove(self):
        return safety.prove("sdb", sys_root=self.sys, proc_root=self.proc, query=self.query,
                            alias=lambda name, number: "/dev/disk/by-id/usb-" + name,
                            username="owner", swaps=lambda proc: set())

    def test_normal_usb_mount_uses_stable_alias(self):
        got = self.prove()
        self.assertEqual(got["mounted"]["sdb1"], ("/media/owner/STICK",))
        self.assertEqual(got["aliases"]["sdb"], "/dev/disk/by-id/usb-sdb")

    def test_system_alias_refused_by_device_number_not_source_name(self):
        self.mounts.write_text("30 20 8:17 / / rw - ext4 /dev/disk/by-uuid/root rw\n")
        self.host_mounts = ["/"]
        with self.assertRaisesRegex(safety.UnsafeUSB, "not a removable-media mount"):
            self.prove()

    def test_dm_holder_refused(self):
        (self.part / "holders/dm-0").mkdir()
        with self.assertRaisesRegex(safety.UnsafeUSB, "dependent"):
            self.prove()

    def test_unknown_or_disagreeing_host_mounts_refused(self):
        self.host_mounts = []
        with self.assertRaisesRegex(safety.UnsafeUSB, "disagrees"):
            self.prove()

    def test_udisks_system_flag_refused(self):
        self.properties["sdb1", "HintSystem"] = True
        with self.assertRaisesRegex(safety.UnsafeUSB, "system disk"):
            self.prove()

    def test_other_physical_lun_refused(self):
        sibling = self.sys / "block/sdc"
        sibling.mkdir()
        (sibling / "device").symlink_to((self.disk / "device").resolve())
        with self.assertRaisesRegex(safety.UnsafeUSB, "shared USB device"):
            self.prove()


class EjectTests(unittest.TestCase):
    def setUp(self):
        self.drive = {"device":"sdb", "ejectable":True, "mounted_at":[], "partitions":[{"name":"sdb1","mounted_at":["/media/owner/STICK"]}]}
        self.mounts = {"sdb":(), "sdb1":("/media/owner/STICK",)}
        self.identity = ("usb", "42", "drive")
        self.calls = []

    def proof(self, *a, **kw):
        return {"identity":self.identity, "mounted":dict(self.mounts),
                "aliases":{"sdb":"/dev/disk/by-id/usb-test", "sdb1":"/dev/disk/by-id/usb-test-part1"}}

    def run_command(self, argv, **kw):
        self.calls.append(argv)
        if argv[1] == "unmount":
            self.mounts["sdb1"] = ()
        return SimpleNamespace(returncode=0, stderr=b"")

    def eject(self, runner=None):
        with patch.object(usb_devices, "drives", return_value=[self.drive]), patch.object(usb_devices.os, "access", return_value=True):
            return usb_devices.eject("sdb", prove=self.proof, run=runner or self.run_command)

    def test_revalidates_and_uses_alias(self):
        self.assertTrue(self.eject()["powered_off"])
        self.assertEqual([c[1:4] for c in self.calls],
                         [["unmount","-b","/dev/disk/by-id/usb-test-part1"],
                          ["power-off","-b","/dev/disk/by-id/usb-test"]])

    def test_hotplug_after_unmount_refuses_power_off(self):
        def changed(argv, **kw):
            result = self.run_command(argv, **kw)
            self.identity = ("usb", "43", "drive")
            return result
        with self.assertRaisesRegex(usb_devices.USBError, "usb_device_changed"):
            self.eject(changed)
        self.assertEqual(len(self.calls), 1)

    def test_busy_does_not_power_off(self):
        def busy(argv, **kw):
            self.calls.append(argv)
            return SimpleNamespace(returncode=1, stderr=b"target is busy")
        with self.assertRaisesRegex(usb_devices.USBError, "usb_device_busy"):
            self.eject(busy)
        self.assertEqual(len(self.calls), 1)
