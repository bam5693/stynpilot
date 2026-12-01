"""Dev46: reusable owner-approved command adapters."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from stynpilot import adapters as ad

AUTHORITY = "c" * 64
ECHO = {"name": "say-level", "scope": "owner", "executable": "/usr/bin/echo",
        "args": ["level", "--level={level}", "{mode}", "{tag}"],
        "params": {"level": {"int": [0, 10]}, "mode": {"enum": ["quiet", "loud"]}, "tag": {"pattern": "[a-z]{1,8}"}},
        "timeout": 5, "description": "test"}


class DefinitionTests(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(ad.argv(ECHO, {"level": 3, "mode": "loud", "tag": "abc"}),
                         ["/usr/bin/echo", "level", "--level=3", "loud", "abc"])
        for values, code in (({"level": 11, "mode": "loud", "tag": "a"}, "adapter_param_out_of_range"),
                             ({"level": 1, "mode": "x", "tag": "a"}, "adapter_param_not_allowed"),
                             ({"level": 1, "mode": "loud", "tag": "a; rm"}, "adapter_param_not_allowed"),
                             ({"level": 1, "mode": "loud"}, "adapter_params_invalid")):
            with self.assertRaises(ad.AdapterError) as caught:
                ad.argv(ECHO, values)
            self.assertEqual(caught.exception.code, code)
        for bad, code in ((dict(ECHO, executable="/bin/bash"), "adapter_executable_is_a_command_runner"),
                          (dict(ECHO, executable="/usr/bin/python3"), "adapter_executable_is_a_command_runner"),
                          (dict(ECHO, executable="/home/x/tool"), "adapter_executable_not_allowed"),
                          (dict(ECHO, scope="root", executable="/opt/x/tool"), "adapter_executable_not_allowed"),
                          (dict(ECHO, args=["{nope}"]), "adapter_slot_undeclared"),
                          (dict(ECHO, args=["x{level}y"]), "adapter_slot_undeclared"),
                          (dict(ECHO, args=["{level}"]), "adapter_param_unused"),
                          (dict(ECHO, timeout=10000), "adapter_definition_invalid")):
            with self.assertRaises(ad.AdapterError) as caught:
                ad.check_definition(bad)
            self.assertEqual(caught.exception.code, code, bad)

    def test_digest_pins_definition_and_program(self):
        first = ad.digest(ECHO)
        self.assertEqual(first, ad.digest(dict(ECHO)))
        self.assertNotEqual(first, ad.digest(dict(ECHO, timeout=6)))
        with patch.object(ad, "program_digest", return_value="f" * 64):
            self.assertNotEqual(first, ad.digest(ECHO))

    def test_owner_run_uses_a_bounded_user_unit(self):
        seen = {}

        def run(argv, **kw):
            seen["argv"] = argv
            return SimpleNamespace(returncode=0, stdout=b"ok token=ghp_" + b"a" * 36 + b"\n")
        definition = dict(ECHO, scope="owner")
        result = ad.run_owner(definition, {"level": 1, "mode": "quiet", "tag": "a"}, 1000, run=run)
        self.assertEqual(result["exit_code"], 0)
        self.assertNotIn("ghp_" + "a" * 36, result["output"])
        self.assertIn("--property=RuntimeMaxSec=5", seen["argv"])
        self.assertEqual(seen["argv"][-5:], ["/usr/bin/echo", "level", "--level=1", "quiet", "a"])


class AdapterGrantFlow(unittest.TestCase):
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

    def approve(self, payload):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        with patch.object(self.executor, "_prove", return_value=("p-" + os.urandom(6).hex(), {"kid": "f"})), \
                patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def payload(self, definition, digest=None):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "adapter_profile", "name": "command-adapters", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": "grant", "days": 7,
                "expires_at": expires, "authority": AUTHORITY, "operations": ["run"],
                "targets": {definition["name"]: digest or ad.digest(definition)},
                "definitions": {definition["name"]: ad.check_definition(definition)},
                "revision": self.runner("adapter_profile", {"client": "assistant"})["result"]["revision"]}

    def test_root_adapter_end_to_end(self):
        # Arbitrary root commands are rejected before an approval can be filed.
        with self.assertRaisesRegex(ad.AdapterError, "adapter_root_requires_typed_operation"):
            self.payload(dict(ECHO, scope="root"))
        radio = {"name": "radio-status", "scope": "root", "executable": "/usr/sbin/rfkill",
                 "args": ["--json", "list"], "params": {}, "timeout": 5}
        # Mock only the host program's bytes and execution, not grant validation or the broker.
        with patch.object(ad, "program_digest", return_value="f" * 64), \
                patch.object(ad, "run_root", return_value={"exit_code": 0, "output": "{}\n",
                                                             "truncated": False, "redacted": {}}) as run:
            self.assertFalse(self.approve(self.payload(radio, digest="0" * 64))["ok"])
            granted = self.approve(self.payload(radio))
            self.assertTrue(granted["result"]["ok"], granted)
            self.assertIn("as ADMINISTRATOR", " ".join(granted["summary"]))
            args = {"client": "assistant", "definition": radio, "values": {}}
            done = self.runner("adapter_root_run", args, confirm=lambda: AUTHORITY)
            self.assertTrue(done["ok"], done)
            self.assertEqual(done["result"]["output"], "{}\n")
            self.assertEqual(run.call_count, 1)
            self.assertEqual(self.runner("adapter_root_run", dict(args, definition=dict(radio, timeout=9)),
                                         confirm=lambda: AUTHORITY)["error"], "adapter_profile_inactive_or_changed")
            self.assertEqual(self.runner("adapter_admit", args, confirm=lambda: AUTHORITY)["error"],
                             "adapter_scope_mismatch")
            self.assertFalse(self.runner("adapter_root_run", dict(args, definition=dict(radio, args=["unblock", "all"])),
                                         confirm=lambda: AUTHORITY)["ok"])
            self.assertEqual(run.call_count, 1)
            history = self.runner("adapter_profile", {"client": "assistant"})["result"]["history"]
            self.assertEqual([h["outcome"] for h in history], ["done"])


if __name__ == "__main__":
    unittest.main()
