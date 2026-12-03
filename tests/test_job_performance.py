import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from stynpilot.job_performance import JobTelemetry
from stynpilot.broker.jobs import JobRunner, LocalBackend


class Source:
    def __init__(self, *samples):
        self.samples = iter(samples)

    def sample(self):
        value = next(self.samples)
        if isinstance(value, Exception):
            raise value
        return value


class PerformanceTests(unittest.TestCase):
    def test_summary_and_finish_are_stable(self):
        now = [10]
        t = JobTelemetry("a" * 32, host=Source({"memory_used_percent": 25}, {"memory_used_percent": 35}),
                         job=Source({"memory_bytes": 100}, {"memory_bytes": 200, "cpu_busy_cores": 1.5}),
                         clock=lambda: now[0])
        t.sample()
        now[0] = 15
        t.sample()
        t.finish()
        now[0] = 20
        t.finish()
        t.sample()
        result = t.report()
        self.assertEqual(result["elapsed_seconds"], 5)
        self.assertEqual(result["host"]["metrics"]["memory_used_percent"]["mean"], 30)
        self.assertEqual(result["job"]["metrics"]["memory_bytes"]["peak"], 200)
        self.assertEqual(result["job"]["metrics"]["cpu_busy_cores"]["missing"], 1)
        self.assertEqual(result["job"]["samples"], 2)
        self.assertTrue(result["sampling_finished"])
        json.dumps(result, allow_nan=False)

    def test_failures_are_missing_not_zero(self):
        t = JobTelemetry("a" * 32, host=Source(OSError()), job=Source({"memory_bytes": 0}))
        t.sample()
        t.finish()
        result = t.report()
        self.assertEqual(result["sample_errors"], 1)
        self.assertIsNone(result["host"]["metrics"]["cpu_busy_percent"]["mean"])
        self.assertEqual(result["job"]["metrics"]["memory_bytes"]["mean"], 0)

    def test_thread_stops_and_does_not_record_after_finish(self):
        seen = threading.Event()

        class Signal:
            def sample(self):
                seen.set()
                return {}

        t = JobTelemetry("a" * 32, host=Signal(), job=Source({}), interval=5)
        t.start()
        self.assertTrue(seen.wait(2))
        t.finish()
        t.thread.join(2)
        self.assertFalse(t.thread.is_alive())
        self.assertTrue(t.report()["sampling_finished"])

    def test_terminal_attempt_and_coverage_for_short_job(self):
        ready = threading.Event()
        class Job:
            populated = True
            closed = False
            def __init__(self):
                self.calls = 0
            def sample(self):
                self.calls += 1
                if self.calls == 1:
                    ready.set()
                    return {"cpu_usage_usec": 1}
                self.populated = False
                return {"cpu_usage_usec": 900}
        t = JobTelemetry("a" * 32, host=Source({"memory_used_percent": 20}), job=Job())
        t.start()
        self.assertTrue(ready.wait(2))
        t.finish()
        t.thread.join(2)
        report = t.report()
        self.assertTrue(report["sampling_finished"])
        self.assertFalse(report["coverage_complete"])
        self.assertTrue(report["coverage"]["terminal_sample_attempted"])
        self.assertTrue(report["coverage"]["terminal_sample_has_data"])
        self.assertEqual(report["job"]["metrics"]["cpu_usage_usec"]["last"], 900)
        self.assertEqual(report["host"]["samples"], 1)

    def test_no_host_samples_after_empty_cgroup(self):
        class Job:
            populated = False
            closed = False
            def sample(self):
                return {"cpu_usage_usec": 900}
        t = JobTelemetry("a" * 32, host=Source({"memory_used_percent": 20}), job=Job())
        t.sample()
        t.finish()
        report = t.report()
        self.assertEqual(report["host"]["samples"], 0)
        self.assertEqual(report["coverage"]["job_samples_with_data"], 1)
        self.assertTrue(report["coverage"]["empty_cgroup_snapshot"])
        self.assertFalse(report["coverage_complete"])

    def test_blocked_sample_is_not_reported_as_finished(self):
        entered, release = threading.Event(), threading.Event()
        class Job:
            def sample(self):
                entered.set()
                release.wait(2)
                return {"cpu_usage_usec": 1}
        t = JobTelemetry("a" * 32, host=Source({}), job=Job())
        t.start()
        try:
            self.assertTrue(entered.wait(2))
            t.finish()
            frozen = t.report()
            self.assertTrue(frozen["collection_frozen"])
            self.assertFalse(frozen["sampling_finished"])
            self.assertFalse(frozen["coverage_complete"])
            self.assertEqual(frozen["coverage"]["job_samples_with_data"], 0)
        finally:
            release.set()
            t.thread.join(2)
        self.assertEqual(t.report(), frozen)

    def test_checkpoint_cadence_and_failure_isolation(self):
        now = [10]
        reports = []
        t = JobTelemetry("a" * 32, host=Source({}), job=Source({}),
                         clock=lambda: now[0], checkpoint=reports.append)
        t.sample()
        t.maybe_checkpoint()
        now[0] = 39
        t.maybe_checkpoint()
        self.assertEqual(len(reports), 1)
        now[0] = 40
        t.maybe_checkpoint()
        self.assertEqual(len(reports), 2)
        self.assertFalse(reports[-1]["sampling_finished"])
        t.finish()
        now[0] = 80
        t.maybe_checkpoint()
        self.assertEqual(len(reports), 2)

    def test_checkpoint_failure_is_reported_and_retry_can_succeed(self):
        now = [10]
        saved = []
        def persist(report):
            if not saved:
                saved.append(None)
                raise OSError("simulated full disk")
            saved.append(report)
        t = JobTelemetry("a" * 32, host=Source({}), job=Source({}),
                         clock=lambda: now[0], checkpoint=persist)
        t.sample()
        t.maybe_checkpoint()
        self.assertEqual(t.report()["checkpoint_failures"], 1)
        self.assertIsNone(t.report()["last_checkpoint_elapsed_seconds"])
        now[0] = 40
        t.maybe_checkpoint()
        self.assertEqual(t.report()["checkpoint_failures"], 1)
        self.assertEqual(t.report()["last_checkpoint_elapsed_seconds"], 30)
        self.assertEqual(saved[-1]["last_checkpoint_elapsed_seconds"], 30)

    def test_runner_checkpoint_survives_reopen_and_cannot_replace_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            r = JobRunner(state, owner_uid=os.getuid(), home=tmp,
                          backend=LocalBackend(), gate=False)
            ident = "d" * 32
            r._db.execute("insert into jobs(id,workspace,recipe,argv,state,quiesced) values(?,?,?,?,?,1)",
                          (ident, tmp, "pytest", "[]", "running"))
            report = {"schema": 1, "sampling_finished": False}
            r._performance_checkpoint(ident, report)
            r._db.execute("update jobs set state='lost' where id=?", (ident,))
            r._db.close()
            r = JobRunner(state, owner_uid=os.getuid(), home=tmp,
                          backend=LocalBackend(), gate=False)
            try:
                r._performance_checkpoint(ident, {"schema": 99})
                self.assertEqual(r.status(ident)["performance"], report)
            finally:
                r._db.close()

    def test_old_rows_have_no_report_and_new_report_is_decoded(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = JobRunner(Path(tmp) / "state", owner_uid=os.getuid(), home=tmp,
                          backend=LocalBackend(), gate=False)
            self.addCleanup(r._db.close)
            ident = "c" * 32
            r._db.execute("insert into jobs(id,workspace,recipe,argv,state,quiesced) values(?,?,?,?,?,1)",
                          (ident, tmp, "pytest", "[]", "done"))
            self.assertIsNone(r.status(ident)["performance"])
            r._db.execute("update jobs set performance_json=? where id=?",
                          ('{"schema":1}', ident))
            self.assertEqual(r.status(ident)["performance"], {"schema": 1})
            self.assertNotIn("performance_json", r.status(ident))
            r._db.execute("update jobs set performance_json='bad' where id=?", (ident,))
            self.assertIsNone(r.status(ident)["performance"])
