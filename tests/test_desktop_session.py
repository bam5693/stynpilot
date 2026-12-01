"""Dev46: desktop application launch/close in the owner's unlocked session, within a passkey grant."""
import hashlib
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot import desktop_session as ds

AUTHORITY = "c" * 64
ENTRY = "[Desktop Entry]\nType=Application\nName=Text Editor\nExec=gnome-text-editor %U\n"


def sessions(rows):
    """rows: list of (id, uid, props)"""
    def run(argv, timeout=20, env=None):
        if argv[1] == "list-sessions":
            return 0, "".join("%s %s owner seat0 tty2\n" % (sid, uid) for sid, uid, _ in rows)
        if argv[1] == "show-session":
            props = {sid: p for sid, _, p in rows}[argv[2]]
            return 0, "".join("%s=%s\n" % kv for kv in props.items())
        raise AssertionError(argv)
    return run


class SessionTests(unittest.TestCase):
    def test_lock_and_activity_gate(self):
        ok = {"Type": "wayland", "Active": "yes", "LockedHint": "no", "State": "active", "Remote": "no"}
        state = ds.session_state(1000, run=sessions([("2", 1000, ok)]))
        self.assertTrue(state["ready"])
        self.assertEqual(ds.session_state(1000, run=sessions([("2", 1000, dict(ok, LockedHint="yes"))]))["blocked"],
                         "desktop_session_locked")
        self.assertEqual(ds.session_state(1000, run=sessions([("2", 1000, dict(ok, Active="no"))]))["blocked"],
                         "desktop_session_not_active")
        self.assertEqual(ds.session_state(1000, run=sessions([("2", 1000, dict(ok, LockedHint=""))]))["blocked"],
                         "desktop_session_locked")                    # unknown lock state counts as locked
        for other in ([("3", 1001, ok)], [("2", 1000, dict(ok, Type="tty"))], [("2", 1000, dict(ok, Remote="yes"))]):
            self.assertEqual(ds.session_state(1000, run=sessions(other))["blocked"], "no_graphical_session")

    def test_locate_pins_the_entry_and_refuses_terminal_apps(self):
        with tempfile.TemporaryDirectory() as tmp:
            user, system = Path(tmp) / "user", Path(tmp) / "system"
            user.mkdir()
            system.mkdir()
            (system / "org.gnome.TextEditor.desktop").write_text(ENTRY)
            (system / "htop.desktop").write_text(ENTRY.replace("Exec=", "Terminal=true\nExec="))
            srcs = (("user", user), ("system", system))
            path, digest, _ = ds.locate(tmp, "org.gnome.TextEditor", sources=srcs, links=())
            self.assertEqual(digest, hashlib.sha256(ENTRY.encode()).hexdigest())
            (user / "org.gnome.TextEditor.desktop").write_text(ENTRY.replace("Text Editor", "Other"))
            self.assertNotEqual(ds.locate(tmp, "org.gnome.TextEditor", sources=srcs, links=())[1], digest)
            for app, code in (("htop", "desktop_terminal_apps_not_delegated"), ("missing", "desktop_app_not_found"),
                              ("../etc", "desktop_app_invalid")):
                with self.assertRaises(ds.DesktopError) as caught:
                    ds.locate(tmp, app, sources=srcs, links=())
                self.assertEqual(caught.exception.code, code)

    def test_launch_close_only_own_unit(self):
        calls, units = [], {}

        def run(argv, timeout=20, env=None):
            calls.append(argv)
            self.assertEqual(env["XDG_RUNTIME_DIR"], "/run/user/1000")
            if argv[0] == "/usr/bin/systemd-run":
                units[[a for a in argv if a.startswith("--unit=")][0][7:]] = "active"
                return 0, ""
            if argv[2] == "list-units":
                return 0, "".join("%s loaded %s running StyNpilot\n" % (u, a) for u, a in units.items())
            if argv[2] == "stop":
                units.pop(argv[-1])
                return 0, ""
            raise AssertionError(argv)
        unit = ds.launch(1000, "/usr/share/applications/org.gnome.TextEditor.desktop", "org.gnome.TextEditor", run=run)
        self.assertTrue(ds.unit_app(unit, "org.gnome.TextEditor"))
        self.assertFalse(ds.unit_app(unit, "org.gnome"))
        self.assertIn("--property=ExitType=cgroup", calls[0])
        self.assertEqual(calls[0][-3:], ["/usr/bin/gio", "launch", "/usr/share/applications/org.gnome.TextEditor.desktop"])
        self.assertTrue(ds.tracked(1000, unit, run=run))
        self.assertEqual(ds.close(1000, unit, run=run), {"closed": True, "outcome": "done"})
        self.assertEqual(ds.close(1000, unit, run=run)["outcome"], "not_running_or_moved")
        with self.assertRaises(ds.DesktopError):
            ds.close(1000, "gnome-shell.service", run=run)


class DesktopGrantFlow(unittest.TestCase):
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
        self.digests = {"org.gnome.TextEditor": "a" * 64}
        patcher = patch.object(self.executor, "_desktop_digest", side_effect=lambda app: self.digests[app])
        patcher.start()
        self.addCleanup(patcher.stop)
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)

    def runner(self, call, args, confirm=None):
        return self.service.handle({"op": "runner", "call": call, "args": args}, confirm=confirm)

    def approve(self, mode="grant", passkey=True):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "runner", "action": "desktop_app_profile", "name": "desktop-applications", "owner": "owner",
                   "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": mode,
                   "days": 7 if mode == "grant" else 0, "expires_at": expires,
                   "revision": self.runner("desktop_app_profile", {"client": "assistant"})["result"]["revision"]}
        if mode == "grant":
            payload.update(authority=AUTHORITY, operations=["launch"],
                           targets=self.runner("desktop_app_targets", {"app_ids": ["org.gnome.TextEditor"]})["result"])
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "fixture"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def admit(self, app="org.gnome.TextEditor", operation="launch", authority=AUTHORITY):
        return self.runner("desktop_app_admit", {"client": "assistant", "app_id": app, "operation": operation},
                           confirm=lambda: authority)

    def test_grant_admit_record(self):
        self.assertEqual(self.admit()["error"], "desktop_app_profile_inactive_or_changed")
        self.assertEqual(self.approve(passkey=False)["error"], "desktop_app_profile_requires_passkey")
        granted = self.approve()
        self.assertTrue(granted["result"]["ok"], granted)
        self.assertIn("Nothing opens while the screen is locked", " ".join(granted["summary"]))
        admitted = self.admit()
        self.assertTrue(admitted["ok"], admitted)
        self.assertEqual(admitted["result"]["sha256"], "a" * 64)
        audit = admitted["result"]["audit_id"]
        self.assertTrue(self.runner("desktop_app_record", {"client": "assistant", "audit_id": audit,
                                                           "outcome": "done"})["ok"])
        self.assertFalse(self.runner("desktop_app_record", {"client": "assistant", "audit_id": audit,
                                                            "outcome": "done"})["ok"])    # once only
        self.assertEqual(self.admit(operation="close")["error"], "desktop_app_profile_inactive_or_changed")
        self.assertEqual(self.admit(authority="d" * 64)["error"], "desktop_app_profile_inactive_or_changed")
        self.digests["org.gnome.TextEditor"] = "b" * 64
        self.assertEqual(self.admit()["error"], "desktop_app_profile_inactive_or_changed")
        history = self.runner("desktop_app_profile", {"client": "assistant"})["result"]["history"]
        self.assertEqual([h["outcome"] for h in history], ["done"])
        self.assertTrue(self.approve("revoke")["result"]["ok"])
        self.assertIsNone(self.runner("desktop_app_profile", {"client": "assistant"})["result"]["grant"])


if __name__ == "__main__":
    unittest.main()
