"""Dev46: per-user Flathub applications inside an owner passkey grant."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot import flatpak_apps as fp

AUTHORITY = "c" * 64


class FakeFlatpak:
    def __init__(self, remotes=()):
        self.remotes, self.apps, self.calls = set(remotes), {}, []

    def __call__(self, argv, timeout=60, env=None):
        self.calls.append(argv)
        assert env["XDG_RUNTIME_DIR"] == "/run/user/1000"
        if argv[0] == "/usr/bin/systemd-run":
            body = argv[argv.index("--") + 3:]
            if body[0] == "install":
                self.apps[body[-1]] = "1.0"
            elif body[0] == "uninstall":
                self.apps.pop(body[-1], None)
            return 0, ""
        verb = argv[2]
        if verb == "remotes":
            return 0, "".join(r + "\n" for r in self.remotes)
        if verb == "remote-add":
            self.remotes.add(argv[-2])
            return 0, ""
        if verb == "list":
            return 0, "".join("%s\t%s\tflathub\n" % kv for kv in self.apps.items())
        if verb == "info":
            return 0, "[Context]\nshared=network;ipc;\nsockets=x11;wayland;\n"
        raise AssertionError(argv)


class FlatpakTests(unittest.TestCase):
    def test_ids_and_operations(self):
        for good in ("org.gimp.GIMP", "com.valvesoftware.Steam", "org.mozilla.firefox"):
            self.assertTrue(fp.valid(good), good)
        for bad in ("gimp", "org.gimp", "../org.x.y", "org.x.y;rm", "-org.x.y", None):
            self.assertFalse(fp.valid(bad), bad)
        fake = FakeFlatpak()
        done = fp.change(1000, "install", "org.gimp.GIMP", run=fake)
        self.assertEqual((done["installed"], done["version"]), (True, "1.0"))
        self.assertIn("sockets=x11;wayland;", done["permissions"])
        self.assertIn(["/usr/bin/flatpak", "--user", "remote-add", "--if-not-exists", "flathub", fp.REMOTE_URL],
                      fake.calls)
        install = [c for c in fake.calls if c[0] == "/usr/bin/systemd-run"][0]
        self.assertIn("--property=RuntimeMaxSec=1800", install)
        self.assertEqual(install[-6:], ["--user", "install", "--noninteractive", "--or-update", "flathub",
                                        "org.gimp.GIMP"])
        self.assertEqual(fp.change(1000, "uninstall", "org.gimp.GIMP", run=fake), {"app_id": "org.gimp.GIMP",
                                                                                  "installed": False})
        with self.assertRaises(fp.FlatpakError):
            fp.change(1000, "update", "org.gimp.GIMP", run=fake)      # not installed: failure, not success
        with self.assertRaises(fp.FlatpakError):
            fp.change(1000, "repair", "org.gimp.GIMP", run=fake)


class FlatpakGrantFlow(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=self.state, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)

    def runner(self, call, args, confirm=None):
        return self.service.handle({"op": "runner", "call": call, "args": args}, confirm=confirm)

    def approve(self, targets, passkey=True):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "runner", "action": "flatpak_profile", "name": "flatpak-apps", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": "grant", "days": 7,
                   "expires_at": expires, "authority": AUTHORITY, "operations": ["install"], "targets": targets,
                   "revision": self.runner("flatpak_profile", {"client": "assistant"})["result"]["revision"]}
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "f"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_grant_and_admit(self):
        self.assertFalse(self.approve({"org.gimp.GIMP": "0" * 64})["ok"])            # digest must be the fixed one
        self.assertEqual(self.approve({"org.gimp.GIMP": fp.digest("org.gimp.GIMP")}, passkey=False)["error"],
                         "flatpak_profile_requires_passkey")
        granted = self.approve({"org.gimp.GIMP": fp.digest("org.gimp.GIMP")})
        self.assertTrue(granted["result"]["ok"], granted)
        self.assertIn("no administrator rights", " ".join(granted["summary"]))
        args = {"client": "assistant", "target": "org.gimp.GIMP", "operation": "install"}
        admitted = self.runner("flatpak_admit", args, confirm=lambda: AUTHORITY)
        self.assertTrue(admitted["ok"], admitted)
        self.assertTrue(self.runner("flatpak_record", {"client": "assistant", "audit_id": admitted["result"]["audit_id"],
                                                       "outcome": "done"})["ok"])
        for bad in (dict(args, operation="uninstall"), dict(args, target="org.mozilla.firefox")):
            self.assertEqual(self.runner("flatpak_admit", bad, confirm=lambda: AUTHORITY)["error"],
                             "flatpak_profile_inactive_or_changed")
        self.assertEqual(self.runner("flatpak_admit", args)["error"], "software_dispatch_confirmation_required")


if __name__ == "__main__":
    unittest.main()
