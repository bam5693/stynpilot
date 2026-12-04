"""Dev40 #4: the fixed, owner-approved Ollama containment change and its exact rollback (fake user manager)."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot import local_ai_containment as containment
from stynpilot.managed_activity import ActivityError

UID = 1000
GROUP = "/user.slice/user-1000.slice/user@1000.service/app.slice/stynpilot-local-ollama.service"
LIVE = {"MemoryHigh": "infinity", "MemoryMax": "9663676416", "MemorySwapMax": "infinity",
        "CPUQuotaPerSecUSec": "6s", "TasksMax": "15841"}


class FakeManager:
    """A user systemd manager: ``set-property`` changes the unit's properties and its cgroup controls."""
    def __init__(self, ignore=()):
        self.props = dict(LIVE, ActiveState="active", ControlGroup=GROUP)
        self.calls, self.ignore = [], set(ignore)

    def __call__(self, uid, argv):
        assert uid == UID
        self.calls.append(argv)
        if argv[0] == "show":
            return "".join("%s=%s\n" % (k, self.props[k]) for k in containment.PROPERTIES)
        assert argv[:2] == ["set-property", "stynpilot-local-ollama.service"]
        for item in argv[2:]:
            key, value = item.split("=", 1)
            if key in self.ignore:
                continue
            if key == "CPUQuota":
                self.props["CPUQuotaPerSecUSec"] = "infinity" if not value else "%gs" % (int(value[:-1]) / 100)
            else:
                self.props[key] = {"7G": str(7 << 30), "9G": str(9 << 30)}.get(value, value)
        return ""

    def read(self, path, limit):
        name = Path(path).name
        p = self.props
        value = {"memory.high": p["MemoryHigh"], "memory.max": p["MemoryMax"], "memory.swap.max": p["MemorySwapMax"],
                 "pids.max": p["TasksMax"], "memory.current": "2197405696"}.get(name)
        if name == "cpu.max":
            quota = p["CPUQuotaPerSecUSec"]
            value = "max 100000" if quota == "infinity" else "%d 100000" % (float(quota[:-1]) * 100000)
        return ("max" if value == "infinity" else value).encode() + b"\n"


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        self.saved = []

    def test_applies_exactly_the_readiness_limits_live_and_records_what_was_there(self):
        manager = FakeManager()
        done = containment.apply(UID, persist=self.saved.append, systemctl=manager, read=manager.read)
        self.assertEqual(done["before"], LIVE)
        self.assertEqual(manager.calls[1], ["set-property", "stynpilot-local-ollama.service", *containment.LIMITS])
        self.assertEqual(done["limits"]["memory_high_bytes"], 7 << 30)
        self.assertEqual(done["limits"]["memory_swap_max_bytes"], 0)
        self.assertEqual(done["limits"]["cpu_quota_us"], 400000)
        self.assertTrue(all("restart" not in call for call in manager.calls))
        restored = containment.roll_back(UID, done["before"], systemctl=manager, read=manager.read)
        self.assertEqual(restored["restored"], LIVE)
        self.assertEqual({k: manager.props[k] for k in LIVE}, LIVE)
        self.assertIn("CPUQuota=600%", manager.calls[-2])

    def test_a_limit_that_does_not_take_effect_is_put_back_before_reporting(self):
        manager = FakeManager(ignore={"TasksMax"})
        with self.assertRaisesRegex(ActivityError, "local_ai_containment_not_applied_restored"):
            containment.apply(UID, persist=self.saved.append, systemctl=manager, read=manager.read)
        self.assertEqual({k: manager.props[k] for k in LIVE}, LIVE)

    def test_a_failed_put_back_is_reported_as_unverified(self):
        manager = FakeManager(ignore={"TasksMax"})
        original = manager.__call__

        def stuck(uid, argv):
            if argv[0] == "set-property" and "CPUQuota=600%" in argv:
                return ""                                   # the put-back silently does nothing
            return original(uid, argv)
        with self.assertRaisesRegex(ActivityError, "local_ai_containment_rollback_unverified"):
            containment.apply(UID, persist=self.saved.append, systemctl=stuck, read=manager.read)

    def test_before_values_are_recorded_before_any_change(self):
        manager = FakeManager()
        order = []
        original = manager.__call__

        def watched(uid, argv):
            order.append(argv[0])
            return original(uid, argv)
        containment.apply(UID, persist=lambda before: order.append(("persist", dict(before))), systemctl=watched,
                          read=manager.read)
        self.assertEqual(order[:2], ["show", ("persist", LIVE)])
        self.assertEqual(order[2], "set-property")

    def test_any_failure_after_the_change_is_put_back_and_proven_on_the_real_cgroup(self):
        for failure in (OSError("lost"), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"), RuntimeError("x")):
            with self.subTest(failure=type(failure).__name__):
                manager = FakeManager()
                original = manager.__call__
                state = {"applied": False}

                def flaky(uid, argv):
                    out = original(uid, argv)
                    if argv[0] == "set-property" and not state["applied"]:
                        state["applied"] = True
                        raise failure                       # the change WAS made, then the helper failed
                    return out
                with self.assertRaisesRegex(ActivityError, "local_ai_containment_not_applied_restored"):
                    containment.apply(UID, persist=self.saved.append, systemctl=flaky, read=manager.read)
                self.assertEqual({k: manager.props[k] for k in LIVE}, LIVE)

    def test_a_put_back_that_systemd_reports_but_the_cgroup_does_not_show_is_unverified(self):
        manager = FakeManager()
        real_read = manager.read

        def stale_cgroup(path, limit):               # memory.high never takes effect, pids.max stays at the new value
            name = Path(path).name
            return {"memory.high": b"max\n", "pids.max": b"128\n"}.get(name) or real_read(path, limit)
        with self.assertRaisesRegex(ActivityError, "local_ai_containment_rollback_unverified"):
            containment.apply(UID, persist=self.saved.append, systemctl=manager, read=stale_cgroup)
        self.assertEqual(self.saved, [LIVE])                 # the original values are durable for the owner

    def test_stopped_service_or_foreign_cgroup_changes_nothing(self):
        for change in ({"ActiveState": "inactive"}, {"ControlGroup": "/system.slice/other.service"}):
            manager = FakeManager()
            manager.props.update(change)
            with self.assertRaisesRegex(ActivityError, "local_ai_service_not_running"):
                containment.apply(UID, persist=self.saved.append, systemctl=manager, read=manager.read)
            self.assertEqual(len(manager.calls), 1)

    def test_rollback_values_are_strictly_validated(self):
        self.assertIn("CPUQuota=", containment.restorable({**LIVE, "CPUQuotaPerSecUSec": "infinity"}))
        self.assertIn("CPUQuota=150%", containment.restorable({**LIVE, "CPUQuotaPerSecUSec": "1.500000s"}))
        self.assertIn("CPUQuota=50%", containment.restorable({**LIVE, "CPUQuotaPerSecUSec": "500ms"}))
        for bad in ({**LIVE, "MemoryMax": "9G; rm"}, {**LIVE, "TasksMax": "-1"}, {**LIVE, "extra": "1"},
                    {**LIVE, "CPUQuotaPerSecUSec": "1.0000001s"}, {**LIVE, "CPUQuotaPerSecUSec": "5us"}, "x"):
            with self.subTest(bad=bad), self.assertRaises(ActivityError):
                containment.restorable(bad)


class ExecutorContainmentTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.executor = Executor(state_dir=self.root, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=UID)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.service = BrokerService(socket_path=self.root / "socket", executor=self.executor, allowed_uid=1)
        self.manager = FakeManager()
        apply, roll_back = containment.apply, containment.roll_back
        for name, fn in (("apply", lambda uid, **kw: apply(uid, systemctl=self.manager, read=self.manager.read, **kw)),
                         ("roll_back", lambda uid, before: roll_back(uid, before, systemctl=self.manager,
                                                                     read=self.manager.read))):
            patcher = patch.object(containment, name, fn)
            patcher.start()
            self.addCleanup(patcher.stop)

    def payload(self, **extra):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "local_ai_contain", "name": "stynpilot-local-ollama", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": "assistant", "expires_at": expires, **extra}

    def run_approved(self, payload, passkey=True):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "fixture"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_passkey_approved_containment_then_exact_rollback(self):
        from stynpilot.broker.executor import payload_hash
        payload = self.payload()
        for bad in (self.payload(name="ollama"), self.payload(extra=1), self.payload(client="x" * 200),
                    self.payload(expires_at="2000-01-01T00:00:00Z"),
                    self.payload(action="local_ai_contain_rollback", contain_request="0" * 64)):
            self.assertFalse(self.run_approved(bad)["ok"], bad)
        self.assertEqual(self.run_approved(payload, passkey=False)["error"], "local_ai_containment_requires_passkey")
        self.assertEqual(len(self.manager.calls), 0)
        answer = self.run_approved(payload)
        self.assertTrue(answer["result"]["ok"], answer)
        self.assertIn("7 GiB", " ".join(answer["summary"]))
        self.assertEqual(answer["result"]["before"], LIVE)
        self.assertFalse(self.run_approved(payload).get("ok"))            # one approval, one change
        undo = self.payload(action="local_ai_contain_rollback", contain_request=payload_hash(payload)[0])
        result = self.run_approved(undo)
        self.assertTrue(result["result"]["ok"], result)
        self.assertEqual({k: self.manager.props[k] for k in LIVE}, LIVE)

    def test_after_a_crash_the_recorded_values_can_still_be_put_back(self):
        from stynpilot.broker.executor import payload_hash
        from stynpilot.managed_activity import ActivityError as managed_activity_error
        payload = self.payload()

        def dies(uid, persist, **_):                          # Dev67: apply() also receives policy-sized limits
            fields = containment.show(uid, self.manager)
            before = {k: fields[k] for k in LIVE}
            persist(before)                                   # recorded, then the change, then the process dies
            self.manager(uid, ["set-property", "stynpilot-local-ollama.service", *containment.LIMITS])
            raise managed_activity_error("local_ai_containment_unverified")
        with patch.object(containment, "apply", dies):
            answer = self.run_approved(payload)
        self.assertFalse(answer["result"]["ok"])
        self.assertTrue(answer["result"].get("needs_owner_intervention"), answer)
        self.assertNotEqual(self.manager.props["TasksMax"], LIVE["TasksMax"])        # limits really changed
        undo = self.payload(action="local_ai_contain_rollback", contain_request=payload_hash(payload)[0])
        for record in (self.root / "attention").glob("*.json"):                        # owner looked at it
            (self.root / "attention-resolved").mkdir(exist_ok=True)
            record.rename(self.root / "attention-resolved" / record.name)
        result = self.run_approved(undo)
        self.assertTrue(result["result"]["ok"], result)
        self.assertEqual({k: self.manager.props[k] for k in LIVE}, LIVE)

    def test_refused_while_an_inference_or_lab_job_holds_the_computer(self):
        from stynpilot import managed_activity
        with patch.object(managed_activity, "current", return_value={"kind": "inference", "job_id": "a" * 32}):
            self.assertEqual(self.run_approved(self.payload())["error"], "local_ai_or_lab_activity_running")
        self.assertEqual(self.manager.calls, [])


if __name__ == "__main__":
    unittest.main()
