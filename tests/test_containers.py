"""Dev46: Compose project lifecycle in authorized workspaces within a passkey grant."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from stynpilot import containers as ct

AUTHORITY = "c" * 64


def config(**svc):
    return {"services": {"web": {"image": "nginx", **svc}}}


class ValidationTests(unittest.TestCase):
    def test_escape_attempts_are_refused(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(ct.validate(config(volumes=[{"type": "bind", "source": root + "/html", "target": "/x"},
                                                         {"type": "volume", "source": "data", "target": "/d"}]), root), [])
            for svc, problem in (({"privileged": True}, "privileged:web"), ({"cap_add": ["SYS_ADMIN"]}, "cap_add:web"),
                                 ({"devices": ["/dev/sda"]}, "devices:web"), ({"network_mode": "host"}, "network_mode_host:web"),
                                 ({"pid": "host"}, "pid_host:web"), ({"security_opt": ["seccomp=unconfined"]}, "security_opt:web"),
                                 ({"volumes": [{"type": "bind", "source": "/etc", "target": "/e"}]}, "bind_outside_project:web"),
                                 ({"volumes": [{"type": "bind", "source": root + "/../x", "target": "/e"}]},
                                  "bind_outside_project:web"),
                                 ({"volumes": [{"type": "bind", "source": root + "/docker.sock", "target": "/s"}]},
                                  "engine_socket_mount:web")):
                self.assertIn(problem, ct.validate(config(**svc), root), svc)
        for bad in ("ws:../compose.yaml", "ws:compose.sh", "WS:compose.yaml", "ws:a/b/c/d/e/f/compose.yaml"):
            with self.assertRaises(ct.ContainerError):
                ct.split_target(bad)
        self.assertEqual(ct.project_name("my-app:deploy/compose.yaml"), "sp-my-app-deploy")

    def test_up_refuses_before_running_anything(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            if "config" in argv:
                return SimpleNamespace(returncode=0, stdout=json.dumps(config(privileged=True)).encode())
            return SimpleNamespace(returncode=0, stdout=b"")
        with patch.object(ct, "engine_env", return_value=({"PATH": "/usr/bin"}, "rootless")), \
                tempfile.TemporaryDirectory() as root:
            result = ct.operate("ws:compose.yaml", root, "up", 1000, run=run)
            self.assertEqual(result["refused"], ["privileged:web"])
            self.assertFalse(any("up" in c for c in calls))
            calls.clear()
            run_ok = lambda argv, **kw: calls.append(argv) or SimpleNamespace(
                returncode=0, stdout=json.dumps(config()).encode() if "config" in argv else b"started")
            self.assertTrue(ct.operate("ws:compose.yaml", root, "up", 1000, run=run_ok)["ok"])
            self.assertEqual(calls[-1][:2], ["/usr/bin/systemd-run", "--user"])
            self.assertEqual(calls[-1][-3:], ["up", "-d", "--remove-orphans"])


class ContainerGrantFlow(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.projects = Path(temp.name) / "projects"
        (self.projects / "shop").mkdir(parents=True)
        (self.projects / "shop" / "compose.yaml").write_text("services: {web: {image: nginx}}\n")
        self.executor = Executor(state_dir=self.state, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.executor.jobs = Mock(projects_dir=str(self.projects),
                                  workspaces=Mock(return_value=[{"path": str(self.projects / "shop")}]))
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)

    def runner(self, call, args, confirm=None):
        return self.service.handle({"op": "runner", "call": call, "args": args}, confirm=confirm)

    def approve(self, payload):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        with patch.object(self.executor, "_prove", return_value=("p-" + os.urandom(6).hex(), {"kid": "f"})), \
                patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_pins_compose_and_env(self):
        self.assertFalse(self.runner("container_digest", {"target": "other:compose.yaml"})["ok"])
        digest = self.runner("container_digest", {"target": "shop:compose.yaml"})["result"]["sha256"]
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "runner", "action": "container_profile", "name": "container-projects", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": "grant", "days": 7,
                   "expires_at": expires, "authority": AUTHORITY, "operations": ["up", "status"],
                   "targets": {"shop:compose.yaml": digest}, "revision": 0}
        granted = self.approve(payload)
        self.assertTrue(granted["result"]["ok"], granted)
        self.assertIn("Docker socket", " ".join(granted["summary"]))
        args = {"client": "assistant", "target": "shop:compose.yaml", "operation": "up"}
        self.assertTrue(self.runner("container_admit", args, confirm=lambda: AUTHORITY)["ok"])
        self.assertEqual(self.runner("container_admit", dict(args, operation="down"),
                                     confirm=lambda: AUTHORITY)["error"], "container_profile_inactive_or_changed")
        (self.projects / "shop" / ".env").write_text("TOKEN=x\n")
        self.assertEqual(self.runner("container_admit", args, confirm=lambda: AUTHORITY)["error"],
                         "container_profile_inactive_or_changed")


if __name__ == "__main__":
    unittest.main()
