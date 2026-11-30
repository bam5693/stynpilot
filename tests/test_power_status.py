import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import power_status


class PowerStatusTests(unittest.TestCase):
    def test_fail_closed_read_only_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scheduled"
            self.assertEqual(power_status.status(path), {"scheduled": None})
            path.write_text("USEC=1800000000000000\nWARN_WALL=1\nMODE=reboot\n")
            self.assertEqual(power_status.status(path), {"scheduled": "reboot", "at_epoch": 1800000000})
            path.write_text("garbage")
            self.assertEqual(power_status.status(path)["scheduled"], "unknown")
            path.unlink()
            os.mkdir(path)
            self.assertEqual(power_status.status(path)["scheduled"], "unknown")


if __name__ == "__main__":
    unittest.main()
