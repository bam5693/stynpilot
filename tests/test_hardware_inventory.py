import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import hardware_inventory as hw


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class HardwareInventoryTests(unittest.TestCase):
    def test_sysfs_inventory_is_typed_bounded_and_has_no_serials(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_root, proc = Path(tmp) / "sys", Path(tmp) / "proc"
            chip = sys_root / "class/hwmon/hwmon0"
            write(chip / "name", "nct6799")
            write(chip / "temp1_input", "41500")
            write(chip / "temp1_label", "CPUTIN")
            write(chip / "fan2_input", "1180")
            write(chip / "pwm2", "128")
            dev = sys_root / "bus/usb/devices/1-4"
            write(dev / "idVendor", "1b1c")
            write(dev / "idProduct", "0c3f")
            write(dev / "product", "iCUE H150i\x1b[31m")
            write(dev / "serial", "SECRET-SERIAL")
            write(sys_root / "bus/usb/devices/usb1/idVendor", "zzzz")
            write(sys_root / "class/rfkill/rfkill0/type", "bluetooth")
            write(sys_root / "class/rfkill/rfkill0/soft", "1")
            write(sys_root / "class/rfkill/rfkill0/hard", "0")
            (sys_root / "class/bluetooth/hci0").mkdir(parents=True)
            write(proc / "asound/cards", " 0 [Generic        ]: HDA-Intel - HD-Audio Generic\n")
            write(sys_root / "class/drm/card1-DP-1/status", "connected")
            write(sys_root / "class/drm/card1-DP-1/modes", "2560x1440\n1920x1080\n")
            write(sys_root / "class/power_supply/AC/online", "1")
            got = hw.inventory(sys_root=sys_root, proc_root=proc, tools={"openrgb": str(Path(tmp) / "none")})
        self.assertEqual(got["sensors"][0]["temperatures_c"], {"CPUTIN": 41.5})
        self.assertEqual(got["sensors"][0]["fans_rpm"], {"fan2": 1180})
        self.assertEqual(got["sensors"][0]["pwm_percent"], {"pwm2": 50})
        self.assertEqual([d["id"] for d in got["usb"]], ["1b1c:0c3f"])
        self.assertEqual(got["usb"][0]["product"], "iCUE H150i")
        self.assertEqual(got["radios"]["rfkill"][0], {"type": "bluetooth", "soft_blocked": True, "hard_blocked": False})
        self.assertEqual(got["radios"]["bluetooth_controllers"], ["hci0"])
        self.assertEqual(got["audio"][0]["id"], "Generic")
        self.assertEqual(got["displays"][0]["preferred_mode"], "2560x1440")
        self.assertTrue(got["power_supplies"][0]["online"])
        self.assertEqual(got["control_tools"], {"openrgb": False})
        self.assertFalse(got["controls_delegated"])
        self.assertNotIn("SECRET", repr(got))

    def test_missing_trees_are_empty_not_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            got = hw.inventory(sys_root=tmp, proc_root=tmp, tools={})
        self.assertEqual((got["sensors"], got["usb"], got["audio"], got["displays"]), ([], [], [], []))


if __name__ == "__main__":
    unittest.main()
