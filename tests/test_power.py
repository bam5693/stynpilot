"""Dev46: owner-approved planned restart/shutdown held by a durable admission fence (review R2)."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from stynpilot.broker import power

BOOT = "0f0e0d0c-0b0a-4908-8706-050403020100"
OTHER = "11111111-2222-4333-8444-555555555555"
RID = "ab" * 32


class Clock:
    def __init__(self, t=1_800_000_000):
        self.t = t

    def __call__(self):
        return self.t


class PowerFenceUnitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        os.chmod(self.state, 0o700)
        self.clock = Clock()
        self.calls = []
        self.run = lambda argv, **kw: self.calls.append(argv) or SimpleNamespace(returncode=0)

    def arm(self, mode="reboot", delay=2):
        return power.arm(self.state, RID, {"mode": mode, "client": "assistant", "delay_minutes": delay}, BOOT,
                         clock=self.clock)

    def test_bounds(self):
        for bad in ({"mode": "reboot", "delay_minutes": 0}, {"mode": "kexec", "delay_minutes": 5},
                    {"mode": "reboot", "delay_minutes": 61}, {"mode": "reboot", "delay_minutes": True}):
            with self.assertRaises(power.PowerError):
                power.check(bad)

    def test_fence_admits_only_reads_cancels_and_finishes(self):
        self.assertTrue(power.admits(self.state, {"op": "runner", "call": "run"}))
        self.arm()
        self.assertTrue(power.fenced(self.state))
        for allowed in ({"op": "status"}, {"op": "runner", "call": "power_cancel"},
                        {"op": "runner", "call": "jobs"}, {"op": "runner", "call": "inference_finish"}):
            self.assertTrue(power.admits(self.state, allowed), allowed)
        for refused in ({"op": "runner", "call": "run"}, {"op": "runner", "call": "coding_run"},
                        {"op": "runner", "call": "inference_claim"}, {"op": "runner", "call": "lab_start"},
                        {"op": "runner", "call": "local_ai_runtime_start"}, {"op": "challenge"},
                        {"op": "runner_admin"}, {"op": "runner", "call": "a_future_call"}, {"op": None}, None):
            self.assertFalse(power.admits(self.state, refused), refused)
        with self.assertRaises(power.PowerError):
            self.arm()                                            # one pending change at a time

    def test_due_time_runs_fixed_command_only_when_quiet(self):
        self.arm()
        self.assertIsNone(power.tick(self.state, boot=BOOT, quiet=lambda: None, run=self.run, clock=self.clock))
        self.clock.t += 120
        self.assertEqual(power.tick(self.state, boot=BOOT, quiet=lambda: None, run=self.run, clock=self.clock),
                         "started")
        self.assertEqual(self.calls, [["/usr/bin/systemctl", "reboot"]])
        self.assertEqual(power.read(self.state)["state"], "executing")
        with self.assertRaises(power.PowerError):
            power.cancel(self.state)                              # too late once started
        # After the restart: settled from the previous boot, fence lifted.
        self.assertEqual(power.tick(self.state, boot=OTHER, quiet=lambda: None, run=self.run, clock=self.clock),
                         "completed")
        self.assertFalse(power.fenced(self.state))
        self.assertEqual([r["outcome"] for r in power.history(self.state)], ["started", "completed"])

    def test_busy_at_due_time_abandons_and_keeps_computer_on(self):
        self.arm("poweroff")
        self.clock.t += 120

        def busy():
            raise power.PowerError("runner_jobs_still_running")
        outcome = power.tick(self.state, boot=BOOT, quiet=busy, run=self.run, clock=self.clock)
        self.assertEqual(outcome, "abandoned_busy:runner_jobs_still_running")
        self.assertEqual(self.calls, [])
        self.assertFalse(power.fenced(self.state))

    def test_missed_window_failed_command_and_other_reboot(self):
        self.arm()
        self.clock.t += 120 + power.GRACE + 1
        self.assertEqual(power.tick(self.state, boot=BOOT, quiet=lambda: None, run=self.run, clock=self.clock),
                         "missed_computer_stays_on")
        self.assertEqual(self.calls, [])
        self.arm()
        self.clock.t += 120
        failing = lambda argv, **kw: SimpleNamespace(returncode=1)
        self.assertEqual(power.tick(self.state, boot=BOOT, quiet=lambda: None, run=failing, clock=self.clock),
                         "failed_to_start")
        self.assertFalse(power.fenced(self.state))
        self.arm()
        self.assertEqual(power.tick(self.state, boot=OTHER, quiet=lambda: None, run=self.run, clock=self.clock),
                         "superseded_by_other_restart")

    def test_executing_that_never_restarts_is_settled_failed(self):
        self.arm()
        self.clock.t += 120
        power.tick(self.state, boot=BOOT, quiet=lambda: None, run=self.run, clock=self.clock)
        self.clock.t += power.EXECUTING_TIMEOUT - 1
        self.assertIsNone(power.tick(self.state, boot=BOOT, quiet=lambda: None, run=self.run, clock=self.clock))
        self.clock.t += 2
        self.assertEqual(power.tick(self.state, boot=BOOT, quiet=lambda: None, run=self.run, clock=self.clock),
                         "failed_to_start")
        self.assertEqual(len(self.calls), 1)

    def test_cancel_is_exact_and_never_touches_systemd(self):
        self.assertEqual(power.cancel(self.state), {"cancelled": False, "reason": "nothing_pending"})
        self.arm()
        with self.assertRaises(power.PowerError):
            power.cancel(self.state, "cd" * 32)
        self.assertTrue(power.fenced(self.state))
        self.assertEqual(power.cancel(self.state, RID), {"cancelled": True, "request_id": RID})
        self.assertFalse(power.fenced(self.state))
        self.assertEqual(self.calls, [])

    def test_unreadable_record_fails_closed(self):
        path = self.state / power.FENCE
        path.write_text("{not json")
        os.chmod(path, 0o600)
        self.assertFalse(power.admits(self.state, {"op": "runner", "call": "run"}))
        self.assertIsNone(power.tick(self.state, boot=BOOT, quiet=lambda: None, run=self.run, clock=self.clock))
        self.assertEqual(self.calls, [])
        status = power.status(self.state, system=lambda: {"scheduled": None}, clock=self.clock)
        self.assertEqual(status["stynpilot"]["state"], "unknown")
        self.assertTrue(power.cancel(self.state)["cancelled"])  # the owner can always lift it (keeps the computer on)
        self.assertFalse(power.fenced(self.state))

    def test_status_reports_both_schedules(self):
        self.arm()
        self.clock.t += 30
        status = power.status(self.state, system=lambda: {"scheduled": "poweroff", "at_epoch": 5}, clock=self.clock)
        self.assertEqual(status["stynpilot"]["seconds_left"], 90)
        self.assertEqual(status["stynpilot"]["request_id"], RID)
        self.assertEqual(status["system_schedule"]["scheduled"], "poweroff")


class ExecutorPowerTests(unittest.TestCase):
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
        boot = patch("stynpilot.inference_settlement.boot_id", return_value=BOOT)
        boot.start()
        self.addCleanup(boot.stop)

    def payload(self, **extra):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "power_change", "name": "this-computer", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": "reboot", "delay_minutes": 2,
                "expires_at": expires, **extra}

    def run_approved(self, payload, passkey=True):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "fixture"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_passkey_quiet_fence_and_broker_admission(self):
        from stynpilot import managed_activity, root_restore
        for bad in (self.payload(delay_minutes=0), self.payload(mode="kexec"), self.payload(name="pi"),
                    self.payload(extra=1)):
            self.assertFalse(self.run_approved(bad)["ok"], bad)
        self.assertEqual(self.run_approved(self.payload(), passkey=False)["error"], "power_change_requires_passkey")
        with root_restore.admission(self.state, exclusive=True):
            managed_activity.claim(self.state, "inference", "a" * 32)
        held = self.run_approved(self.payload(delay_minutes=3))
        self.assertFalse(held["result"]["ok"], held)
        self.assertFalse(power.fenced(self.state))
        with root_restore.admission(self.state, exclusive=True):
            managed_activity.finish(self.state, "inference", "a" * 32)
        done = self.run_approved(self.payload())
        self.assertTrue(done["result"]["ok"], done)
        self.assertIn("no assistant can start new work", " ".join(done["summary"]))
        self.assertTrue(power.fenced(self.state))
        # While fenced: work and new approvals are refused by the broker itself; reads still answer.
        self.assertEqual(self.service.handle({"op": "runner", "call": "run", "args": {}})["error"],
                         "power_change_pending")
        self.assertEqual(self.service.handle({"op": "challenge", "payload": self.payload(mode="poweroff"),
                                              "decision": "approve"})["error"], "power_change_pending")
        status = self.service.handle({"op": "runner", "call": "power_status", "args": {}})
        self.assertEqual(status["result"]["stynpilot"]["state"], "scheduled")
        rid = status["result"]["stynpilot"]["request_id"]
        bad = self.service.handle({"op": "runner", "call": "power_cancel", "args": {"request_id": "x"}})
        self.assertFalse(bad["ok"])
        reply = self.service.handle({"op": "runner", "call": "power_cancel", "args": {"request_id": rid}})
        self.assertEqual(reply["result"], {"cancelled": True, "request_id": rid})
        self.assertNotEqual(self.service.handle({"op": "runner", "call": "run", "args": {}}).get("error"),
                            "power_change_pending")

    def test_service_tick_runs_only_at_due_time_and_rechecks_quiet(self):
        from stynpilot import managed_activity, root_restore
        self.assertTrue(self.run_approved(self.payload())["result"]["ok"])
        calls = []
        run = lambda argv, **kw: calls.append(argv) or SimpleNamespace(returncode=0)
        due = power.read(self.state)["due_at"]
        self.assertIsNone(self.service.power_tick(run=run, clock=lambda: due - 1))
        with root_restore.admission(self.state, exclusive=True):
            managed_activity.claim(self.state, "inference", "b" * 32)   # e.g. started out-of-band
        outcome = self.service.power_tick(run=run, clock=lambda: due + 1)
        self.assertEqual(outcome, "abandoned_busy:managed_activity_busy")
        self.assertEqual(calls, [])
        self.assertFalse(power.fenced(self.state))


if __name__ == "__main__":
    unittest.main()
