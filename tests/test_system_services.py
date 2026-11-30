import unittest

from stynpilot import system_services as s

UNITS = """ssh.service loaded active running OpenBSD Secure Shell server
NetworkManager.service loaded active running Network Manager
bad\x1bunit.service loaded active running nope
cups.service loaded failed failed CUPS Scheduler \x1b[31m(red)
getty@tty1.service loaded active running Getty on tty1
"""
FILES = """ssh.service enabled enabled
NetworkManager.service enabled enabled
cups.service disabled enabled
apache2.service disabled enabled
getty@.service enabled enabled
"""


class SystemServiceTests(unittest.TestCase):
    def fake(self, outputs):
        calls = []

        def run(argv, timeout=10):
            calls.append(argv)
            return outputs[argv[2]]
        return run, calls

    def test_discover_merges_startup_state_and_sanitizes(self):
        run, calls = self.fake({"list-units": (0, UNITS), "list-unit-files": (0, FILES)})
        result = s.discover(run)
        rows = {r["unit"]: r for r in result["services"]}
        self.assertEqual(set(rows), {"ssh.service", "NetworkManager.service", "cups.service", "getty@tty1.service"})
        self.assertEqual((rows["cups.service"]["active"], rows["cups.service"]["startup"]), ("failed", "disabled"))
        self.assertNotIn("\x1b", repr(result))
        self.assertEqual(result["installed_not_loaded"], ["apache2.service"])
        self.assertEqual(result["summary"]["failed"], 1)
        self.assertTrue(all(argv[0] == "/usr/bin/systemctl" and argv[1] == "--system" for argv in calls))
        self.assertFalse(any(verb in argv for argv in calls for verb in ("start", "stop", "restart", "enable")))

    def test_status_is_exact_and_typed(self):
        out = ("Id=ssh.service\nDescription=OpenBSD Secure Shell server\nLoadState=loaded\nActiveState=active\n"
               "SubState=running\nUnitFileState=enabled\nResult=success\nNRestarts=0\nMemoryCurrent=[not set]\n"
               "TasksCurrent=3\n")
        run, calls = self.fake({"show": (0, out)})
        got = s.status("ssh.service", run)
        self.assertEqual((got["active"], got["startup"], got["tasks"], got["memory_bytes"]), ("active", "enabled", 3, None))
        self.assertEqual(calls[0][-2:], ["--", "ssh.service"])
        for bad in ("ssh", "../x.service", "-H.service", "a b.service", 3):
            with self.assertRaises(s.ServiceQueryError):
                s.status(bad, run)
        run, _ = self.fake({"show": (0, out.replace("Id=ssh.service", "Id=other.service"))})
        with self.assertRaises(s.ServiceQueryError):
            s.status("ssh.service", run)

    def test_failures_are_typed(self):
        run, _ = self.fake({"list-units": (1, "")})
        with self.assertRaises(s.ServiceQueryError) as caught:
            s.discover(run)
        self.assertEqual(caught.exception.code, "system_service_query_failed")


if __name__ == "__main__":
    unittest.main()
