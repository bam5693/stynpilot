"""Dev57: computer control, live-qualification fixes (Claude).

- OpenRGB runs in a short-lived unit of the owner's user manager (the sandboxed owner service cannot open the USB
  lighting controller or write OpenRGB's settings), with stable failure reasons.
- Reviewed engine installs for VMs (libvirt user session) and rootless Podman containers, as catalog entries.
"""
import unittest
from unittest.mock import patch

from stynpilot import catalog, containers as ct, hardware_controls as hw, impact


class RgbTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(hw.os, "access", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_openrgb_runs_in_its_own_user_unit(self):
        calls = []

        def run(argv, timeout=20, env=None):
            calls.append((argv, timeout, env))
            return 0, ""
        self.assertEqual(hw.apply_owner("rgb.color", {"color": "0050FF"}, 1000, run=run), {"color": "#0050FF"})
        (argv, timeout, env), = calls
        self.assertEqual(argv[:6], ["/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet"])
        self.assertRegex(argv[6], r"^--unit=stynpilot-rgb-[0-9a-f]{8}\.service$")
        self.assertEqual(argv[7:], ["--property=RuntimeMaxSec=60", "--", "/usr/bin/openrgb", "--noautoconnect",
                                    "--mode", "static", "--color", "0050FF"])
        self.assertEqual(env["XDG_RUNTIME_DIR"], "/run/user/1000")
        self.assertGreater(timeout, 60)

    def test_failure_reasons(self):
        for text, code in (("hidapi: failed to open /dev/hidraw3: Permission denied", "rgb_device_permission_denied"),
                           ("No devices detected", "rgb_no_supported_devices"),
                           ("something else", "rgb_change_failed"), ("", "rgb_change_failed")):
            with self.subTest(text=text), self.assertRaises(hw.HardwareError) as caught:
                hw.apply_owner("rgb.color", {"color": "000000"}, 1000, run=lambda *a, **k: (1, text))
            self.assertEqual(caught.exception.code, code)


class EngineCatalogTests(unittest.TestCase):
    def test_vm_manager_is_session_only(self):
        entry = catalog.entry("vm-manager")
        self.assertEqual(entry["kind"], "apt")
        self.assertEqual(set(entry["packages"]), {"libvirt-daemon", "libvirt-daemon-driver-qemu", "libvirt-clients"})
        self.assertNotIn("libvirt-daemon-system", entry["packages"])

    def test_rootless_podman_entry(self):
        entry = catalog.entry("rootless-podman")
        self.assertEqual(set(entry["packages"]), {"podman", "uidmap", "passt"})
        self.assertFalse(any(name.startswith("docker") for name in entry["packages"]))

    def test_ai_named_installs_of_engines_stay_refused(self):
        for name in ("libvirt-daemon", "libvirt-daemon-system", "podman", "docker.io"):
            with self.subTest(name=name):
                self.assertEqual(impact.refusal_for(name), "container_runtime")


class RootlessPodmanTests(unittest.TestCase):
    def test_socket_started_only_when_asked_and_podman_installed(self):
        started = []
        sockets = set()

        def run(argv, **kwargs):
            started.append(argv)
            sockets.add("/run/user/1000/podman/podman.sock")

        exists = lambda path: path in sockets
        with patch.object(ct.os.path, "exists", side_effect=exists), \
                patch.object(ct.os, "access", side_effect=lambda path, mode: path == ct.PODMAN):
            with self.assertRaises(ct.ContainerError):
                ct.engine_env(1000, run=run)                      # a read never starts anything
            self.assertEqual(started, [])
            env, engine = ct.engine_env(1000, start=True, run=run)
        self.assertEqual(started, [["/usr/bin/systemctl", "--user", "start", "podman.socket"]])
        self.assertEqual((engine, env["DOCKER_HOST"]), ("rootless", "unix:///run/user/1000/podman/podman.sock"))

    def test_no_podman_no_start_and_system_docker_needs_owner_access(self):
        started = []
        with patch.object(ct.os.path, "exists", return_value=False), \
                patch.object(ct.os, "access", return_value=False):
            with self.assertRaisesRegex(ct.ContainerError, "container_engine_unavailable"):
                ct.engine_env(1000, start=True, run=lambda argv, **k: started.append(argv))
        self.assertEqual(started, [])


if __name__ == "__main__":
    unittest.main()
