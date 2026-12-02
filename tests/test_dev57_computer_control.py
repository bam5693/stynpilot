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


class SelfGrantTests(unittest.TestCase):
    """Installer side of GREEN routine permissions, through the REAL validators and grant books (review 2026-12-02):
    the owner's revocation, suspension and global pause can never be undone by an assistant."""
    ME, OTHER = "tpc_cMg4qXKu6y1PQbQSCa4PvC", "tpc_qWdxKoWdhJoj3Ejhv3BQC5"

    def setUp(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import Mock
        from stynpilot.broker.executor import Executor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.executor = Executor(state_dir=Path(tmp.name), owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock())
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.executor._no_other_change = Mock()

    def payload(self, action, mode, client, **extra):
        from datetime import datetime, timedelta, timezone
        book = self.executor._grant_book_for(action)
        names = {"hardware_profile": "hardware-controls", "desktop_app_profile": "desktop-applications",
                 "screen_profile": "screen-control"}
        out = {"kind": "runner", "action": action, "name": names.get(action, action), "owner": "owner",
               "device": "dtdev_SYNTHETIC900", "client": client, "mode": mode, "days": 7 if mode == "grant" else 0,
               "revision": book.status(client)["revision"],
               "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        if mode == "grant" and action == "hardware_profile":
            out.update(authority="a" * 64, targets={"audio.volume": hw.digest("audio.volume")}, operations=["set"])
        out.update(extra)
        return out

    def self_grant(self, payload, caller=None):
        from stynpilot.broker.executor import ExecutionDenied
        try:
            return self.executor._self_grant({"client": caller or self.ME, "payload": payload})
        except ExecutionDenied as denied:
            return denied.code

    def owner_decides(self, payload):
        """What an owner-approved request (single or batch step) does after the passkey proof."""
        return self.executor._runner_do(payload)

    def active(self, client):
        grant = self.executor.hardware.status(client)["grant"]
        return bool(grant and grant["active"])

    def test_own_hardware_grant_and_own_revoke_are_green(self):
        result = self.self_grant(self.payload("hardware_profile", "grant", self.ME))
        self.assertEqual((result["ok"], result["approved_by"]), (True, "self_grant_green"), result)
        self.assertTrue(self.active(self.ME))
        result = self.self_grant(self.payload("hardware_profile", "revoke", self.ME))
        self.assertTrue(result["ok"], result)
        self.assertFalse(self.active(self.ME))
        self.assertTrue(self.self_grant(self.payload("hardware_profile", "grant", self.ME))["ok"])   # own revoke: no veto

    def test_owner_revocation_stands_until_the_owner_grants_again(self):
        self.owner_decides(self.payload("hardware_profile", "grant", self.ME))
        self.owner_decides(self.payload("hardware_profile", "revoke", self.ME))
        self.assertEqual(self.self_grant(self.payload("hardware_profile", "grant", self.ME)),
                         "self_grant_needs_owner_approval")
        self.assertFalse(self.active(self.ME))
        self.owner_decides(self.payload("hardware_profile", "grant", self.ME))      # the owner changes his mind
        self.self_grant(self.payload("hardware_profile", "revoke", self.ME))
        self.assertTrue(self.self_grant(self.payload("hardware_profile", "grant", self.ME))["ok"])

    def test_owner_suspension_and_global_pause_stand(self):
        from stynpilot.broker import automation_policy
        self.owner_decides(self.payload("hardware_profile", "suspend", self.ME))
        self.assertEqual(self.self_grant(self.payload("hardware_profile", "grant", self.ME)),
                         "self_grant_needs_owner_approval")
        self.assertEqual(self.self_grant(self.payload("hardware_profile", "resume", self.ME)),
                         "self_grant_needs_owner_approval")
        self.owner_decides(self.payload("hardware_profile", "resume", self.ME))
        with self.executor.runs._tx() as db:
            db.execute("UPDATE automation_policy SET paused=1 WHERE id=1")
        self.assertTrue(automation_policy.status(self.executor.runs)["paused"])
        self.assertEqual(self.self_grant(self.payload("hardware_profile", "grant", self.ME)),
                         "self_grant_needs_owner_approval")

    def test_still_owner_only(self):
        for payload in (self.payload("desktop_app_profile", "grant", self.ME, authority="a" * 64,
                                     targets={"org.kde.kcalc": "b" * 64}, operations=["launch"]),
                        self.payload("screen_profile", "grant", self.ME),
                        self.payload("hardware_profile", "suspend", self.ME),
                        self.payload("hardware_profile", "grant", self.OTHER),          # someone else's grant
                        self.payload("hardware_profile", "revoke", self.OTHER)):
            with self.subTest(action=payload["action"], mode=payload["mode"], client=payload["client"]):
                self.assertEqual(self.self_grant(payload), "self_grant_needs_owner_approval")
        self.assertIsNone(self.executor.hardware.status(self.ME)["grant"])

    def test_a_malformed_payload_is_refused_by_the_real_validator(self):
        from stynpilot.broker.executor import ExecutionDenied
        bad = self.payload("hardware_profile", "grant", self.ME, targets={"audio.volume": "0" * 64})
        self.assertEqual(self.self_grant(bad), "hardware_profile_invalid")
        stale = self.payload("hardware_profile", "grant", self.ME, revision=99)
        self.assertEqual(self.self_grant(stale), "hardware_profile_changed")
        self.assertIsNone(self.executor.hardware.status(self.ME)["grant"])
        self.assertTrue(issubclass(ExecutionDenied, Exception))

    def test_project_rules(self):
        from unittest.mock import Mock
        self.executor.jobs = Mock()
        self.executor.jobs.project_grants.return_value.read.return_value = {"clients": [self.ME, self.OTHER]}
        self.executor._check_payload = Mock(side_effect=lambda payload: payload)
        self.executor._runner_do = Mock(return_value={"ok": True})
        base = {"kind": "runner", "action": "project_access", "name": "future", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": self.ME}
        self.assertTrue(self.self_grant(dict(base, workspace_clients=[self.OTHER]))["ok"])     # leave
        for clients in ([self.ME, self.OTHER, "tpc_ThirdAssistant0000000"], [self.ME]):         # add / remove other
            self.assertEqual(self.self_grant(dict(base, workspace_clients=clients)), "self_grant_needs_owner_approval")


if __name__ == "__main__":
    unittest.main()
