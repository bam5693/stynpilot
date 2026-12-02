"""Dev59: container and VM operations work on real authorized folders, not only installs and grants."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

try:
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None

PRIVATE = "dev56test-dev-" + "a" * 32


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class ContainerOperateTests(unittest.TestCase):
    if create_server is not None:
        call, d, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        (self.projects / PRIVATE).mkdir()
        self.mine = ["app", PRIVATE]
        original = self.broker.runner

        def runner(call, args=None):
            if call == "status":                       # computed without a client: no private folders
                self.broker.calls.append((call, dict(args or {})))
                return {"enabled": True, "gate_open": True, "workspaces": ["app"]}
            if call == "workspaces":
                self.broker.calls.append((call, dict(args or {})))
                return {"workspaces": [{"name": w, "enrolled_at": 1} for w in self.mine]}
            if call == "container_record":
                self.broker.calls.append((call, dict(args or {})))
                return {"ok": True}
            return original(call, args)
        self.broker.runner = runner
        self.admitted = []
        self.broker.hardware_call = lambda call, client, args, confirm=None: (
            self.admitted.append((call, client, args)) or {"audit_id": "a" * 32})
        self.server = self.make_server()
        for target, value in ((("engine_env",), ({"PATH": "/usr/bin"}, "rootless")),):
            p = patch("stynpilot.containers.engine_env", return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def invoke(self, target, operation="status"):
        return self.call("stynpilot_invoke", self.d(operation="containers.operate", version=1,
                                                     arguments={"target": target, "operation": operation}), "claude")

    def test_a_private_project_folder_of_the_caller_is_accepted(self):
        with patch("stynpilot.containers.operate", return_value={"ok": True, "output": "up"}) as operate:
            result = self.invoke(PRIVATE + ":dev57-container-smoke/compose.yaml", "up")
        self.assertTrue(result["ok"], result)
        self.assertEqual(operate.call_args.args[1], str(self.projects / PRIVATE))
        (call, client, args), = self.admitted
        self.assertEqual((call, args["operation"]), ("container_admit", "up"))
        asked = [a for c, a in self.broker.calls if c == "workspaces"]
        self.assertTrue(asked and all(a.get("client") for a in asked))      # always this caller's own list

    def test_a_folder_the_caller_is_not_authorized_for_is_refused_before_admission(self):
        self.mine = ["app"]
        with patch("stynpilot.containers.operate") as operate:
            result = self.invoke(PRIVATE + ":compose.yaml", "up")
        self.assertFalse(result["ok"])
        self.assertIn("container_workspace_not_authorized", str(result))
        operate.assert_not_called()
        self.assertEqual(self.admitted, [])


class VMRuntimeTests(unittest.TestCase):
    """Dev59: the libvirt session service runs as a persistent user unit; create/delete only disposable test VMs."""

    def setUp(self):
        import tempfile
        from stynpilot import vms
        self.vms = vms
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.calls, self.defined, self.socket = [], {}, [False]
        for name, value in (("_socket_ready", lambda uid: self.socket[0]),):
            p = patch.object(vms, name, side_effect=value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(vms.os, "access", side_effect=lambda path, mode: path in (vms.DAEMONS[0], vms.QEMU_IMG))
        p.start()
        self.addCleanup(p.stop)

    def run_(self, argv, **kw):
        from types import SimpleNamespace
        self.calls.append(argv)
        ok = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        if argv[0] == "/usr/bin/systemd-run":
            self.socket[0] = True
            return ok
        if argv[0] == self.vms.QEMU_IMG:
            open(argv[5], "wb").close()
            return ok
        verb, rest = argv[4], argv[5:]
        if verb == "define":
            xml = open(rest[0]).read()
            name = xml.split("<name>")[1].split("</name>")[0]
            self.defined[name] = xml
            return ok
        if verb == "domstate":
            name = rest[-1]
            if name not in self.defined:
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"error: failed to get domain")
            return SimpleNamespace(returncode=0, stdout=b"shut off\n", stderr=b"")
        if verb == "dumpxml":
            name = rest[-1]
            return SimpleNamespace(returncode=0 if name in self.defined else 1,
                                   stdout=self.defined.get(name, "").encode(), stderr=b"")
        if verb == "undefine":
            self.defined.pop(rest[-1], None)
            return ok
        if verb == "list":
            return SimpleNamespace(returncode=0, stdout="\n".join(self.defined).encode(), stderr=b"")
        return ok

    def test_the_session_service_is_started_once_as_a_user_unit(self):
        self.assertEqual(self.vms.listing(1000, run=self.run_), [])
        starts = [c for c in self.calls if c[0] == "/usr/bin/systemd-run"]
        self.assertEqual(starts, [["/usr/bin/systemd-run", "--user", "--quiet", "--collect",
                                   "--unit=" + self.vms.SESSION_UNIT, "--property=Restart=on-failure",
                                   "--property=KillMode=process", "--",
                                   self.vms.DAEMONS[0]]])
        self.vms.listing(1000, run=self.run_)
        self.assertEqual(len([c for c in self.calls if c[0] == "/usr/bin/systemd-run"]), 1)

    def test_a_leftover_socket_with_no_daemon_behind_it_is_not_ready(self):
        import socket
        import tempfile
        from stynpilot import vms
        with tempfile.TemporaryDirectory() as folder:
            stale = os.path.join(folder, "libvirt-sock")
            dead = socket.socket(socket.AF_UNIX)
            dead.bind(stale)
            dead.close()                                   # file stays, nobody listens: connection refused
            live_path = os.path.join(folder, "virtqemud-sock")
            live = socket.socket(socket.AF_UNIX)
            live.bind(live_path)
            live.listen(1)
            self.addCleanup(live.close)
            self.assertTrue(os.path.exists(stale))
            self.assertFalse(vms._live(stale))
            self.assertTrue(vms._live(live_path))
            self.assertFalse(vms._live(os.path.join(folder, "missing")))

    def test_the_daemon_matching_the_client_socket_is_started(self):
        with patch.object(self.vms, "_client_socket", return_value=("/run/user/1000/libvirt/libvirt-sock",
                                                                     self.vms.DAEMONS[1])), \
                patch.object(self.vms.os, "access", side_effect=lambda path, mode: True):
            self.assertEqual(self.vms._pick_daemon(1000), self.vms.DAEMONS[1])
        with patch.object(self.vms, "_client_socket", return_value=(None, None)), \
                patch.object(self.vms.os, "access", side_effect=lambda path, mode: path == self.vms.DAEMONS[0]):
            self.assertEqual(self.vms._pick_daemon(1000), self.vms.DAEMONS[0])

    def test_a_daemon_that_never_answers_reports_its_unit_state(self):
        from types import SimpleNamespace
        run = lambda argv, **kw: SimpleNamespace(returncode=0, stderr=b"",
                                                 stdout=b"ActiveState=failed\nResult=exit-code\n")
        with self.assertRaises(self.vms.VMError) as caught:
            self.vms.ensure_session(1000, run=run, wait=0.5, sleep=lambda s: None)
        self.assertIn("ActiveState=failed Result=exit-code", caught.exception.detail)

    def test_a_failing_list_reports_libvirt_s_reason_without_the_home_folder(self):
        from types import SimpleNamespace
        self.socket[0] = True
        home = os.path.expanduser("~")
        fail = lambda argv, **kw: SimpleNamespace(returncode=1, stdout=b"",
                                                  stderr=("error: cannot open %s/.cache/libvirt" % home).encode())
        with self.assertRaises(self.vms.VMError) as caught:
            self.vms.listing(1000, run=fail)
        self.assertEqual(caught.exception.code, "vm_manager_unavailable")
        self.assertIn("~/.cache/libvirt", caught.exception.detail)
        self.assertNotIn(home + "/", caught.exception.detail)

    def test_create_snapshot_revert_and_delete_a_disposable_test_machine(self):
        made = self.vms.operate(1000, "sp-test", "create", home=self.home, run=self.run_)
        self.assertTrue(made["ok"], made)
        xml = self.defined["sp-test"]
        self.assertEqual(self.vms.check_definition(xml, self.home), [])           # passes the start-time checks
        self.assertNotIn("<interface", xml)
        self.assertNotIn("<graphics", xml)
        disk = self.vms._test_disk(self.home, "sp-test")
        self.assertTrue(os.path.isfile(disk))
        for operation, snapshot in (("start", None), ("snapshot", "clean"), ("revert", "clean"), ("force-off", None)):
            with self.subTest(operation=operation):
                self.assertTrue(self.vms.operate(1000, "sp-test", operation, snapshot, home=self.home,
                                                 run=self.run_)["ok"])
        self.assertTrue(self.vms.operate(1000, "sp-test", "delete", home=self.home, run=self.run_)["ok"])
        self.assertNotIn("sp-test", self.defined)
        self.assertFalse(os.path.exists(disk))

    def test_create_and_delete_are_limited_to_stynpilot_test_machines(self):
        with self.assertRaisesRegex(self.vms.VMError, "vm_test_name_must_start_with_sp"):
            self.vms.operate(1000, "windows", "create", home=self.home, run=self.run_)
        self.defined["sp-mine"] = "<domain><name>sp-mine</name></domain>"        # owner's own machine, no marker
        self.defined["windows"] = "<domain><name>windows</name></domain>"
        for name in ("sp-mine", "windows"):
            with self.subTest(name=name), self.assertRaisesRegex(self.vms.VMError,
                                                                 "vm_delete_only_stynpilot_test_machines"):
                self.vms.operate(1000, name, "delete", home=self.home, run=self.run_)
        self.assertIn("sp-mine", self.defined)
        self.vms.operate(1000, "sp-test", "create", home=self.home, run=self.run_)
        with self.assertRaisesRegex(self.vms.VMError, "vm_already_exists"):
            self.vms.operate(1000, "sp-test", "create", home=self.home, run=self.run_)


if __name__ == "__main__":
    unittest.main()
