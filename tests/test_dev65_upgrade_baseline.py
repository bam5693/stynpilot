"""Dev65: a configured installer must be running AND answering before a self-upgrade, or the upgrade is refused.

Found by the live lab (dev64-live-lab-handoff, L2 job 043dd4e3): the worker checks the NEW installer's health only
when it restarts it, and it restarted it only when it had been running before. An installer that was configured but
not healthy before the upgrade therefore let a deliberately broken package through as ok=true with no rollback.
"""
import getpass
import tempfile
import unittest
from pathlib import Path

from stynpilot.broker import upgrade as up


class Machine:
    def __init__(self):
        self.active, self.enabled, self.calls = "active", "enabled", []
        self.dir = Path(tempfile.mkdtemp())
        self.owner_uid = None

    def run(self, argv, timeout=120):
        self.calls.append(argv)
        if "is-active" in argv:
            return (0 if self.active == "active" else 3), self.active + "\n"
        if "is-enabled" in argv:
            return (0 if self.enabled == "enabled" else 1), self.enabled + "\n"
        raise AssertionError("unexpected command: %r" % (argv,))


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.machine = Machine()
        self.addCleanup(__import__("shutil").rmtree, self.machine.dir, True)
        self.config = self.machine.dir / "installer.json"
        self.answers = []

    def upgrader(self, answers=True, **options):
        def answer(path, uid, gid):
            self.answers.append((path, uid, gid))
            return answers
        opts = {"owner_user": getpass.getuser(), "installer_config": self.config, "installer_answers": answer,
                "socket_path": "/run/x.sock", "disk_reserve": 0}
        opts.update(options)
        return up.Upgrader(self.machine, options=opts)

    def test_configured_installer_must_be_running_and_answering(self):
        self.config.write_text("{}")
        for active, answers in (("inactive", True), ("activating", True), ("failed", True), ("active", False)):
            with self.subTest(active=active, answers=answers):
                self.machine.active = active
                with self.assertRaisesRegex(up.UpgradeRefused, "installer_not_healthy_before_upgrade"):
                    self.upgrader(answers=answers)._baseline_installer(1000, 1000)
        self.machine.active = "active"
        self.assertEqual(self.upgrader()._baseline_installer(1000, 1000), (True, True))
        self.assertEqual(self.answers[-1], ("/run/x.sock", 1000, 1000))     # asked as the owner, like the worker

    def test_enabled_unit_counts_as_configured_even_without_the_settings_file(self):
        self.machine.active, self.machine.enabled = "inactive", "enabled"
        with self.assertRaisesRegex(up.UpgradeRefused, "installer_not_healthy_before_upgrade"):
            self.upgrader()._baseline_installer(1000, 1000)

    def test_a_never_set_up_package_is_not_restarted_and_not_refused(self):
        self.machine.active, self.machine.enabled = "inactive", "disabled"     # right after 'apt install', on purpose
        self.assertEqual(self.upgrader()._baseline_installer(1000, 1000), (False, False))
        self.assertEqual(self.answers, [])

    def test_no_restart_mode_checks_nothing(self):
        self.config.write_text("{}")
        self.machine.active = "failed"
        self.assertEqual(self.upgrader(restart=False)._baseline_installer(1000, 1000), (False, False))
        self.assertEqual((self.machine.calls, self.answers), ([], []))

    def test_prepare_refuses_before_downloading_and_leaves_no_job(self):
        self.config.write_text("{}")
        self.machine.active = "failed"
        u = self.upgrader()
        u.download = lambda *a: self.fail("downloaded although the installer was not healthy")
        with self.assertRaisesRegex(up.UpgradeRefused, "installer_not_healthy_before_upgrade"):
            u.prepare("a" * 64, {"manifest": {"size": 1, "version": "9"}}, "1")
        self.assertFalse(u.job_dir("a" * 64).exists())



class WorkerDefenseTests(unittest.TestCase):
    """Second line: even a job file that says 'configured but not restarted' is refused before dpkg is touched."""

    def test_worker_refuses_a_job_that_would_skip_the_installer_health_check(self):
        from stynpilot.upgrade_worker import Worker
        job = {"job_dir": "/nonexistent", "new_deb": "/n", "new_sha256": "a", "old_deb": "/o", "old_sha256": "b",
               "from_version": "1", "installer_configured": True, "restart_installer": False, "query_extra": []}
        worker = Worker(job, run=lambda argv, timeout=0: (0, "1"), hash_file=lambda p: {"/n": "a", "/o": "b"}[p])
        self.assertEqual(worker.verify_inputs(), "configured_installer_would_not_be_health_checked")
        job["restart_installer"] = True
        self.assertIsNone(worker.verify_inputs())
        del job["installer_configured"]                   # a job written by an older installer: unchanged behaviour
        job["restart_installer"] = False
        self.assertIsNone(worker.verify_inputs())


if __name__ == "__main__":
    unittest.main()
