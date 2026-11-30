"""Offline Stage 3 recovery with real encrypted archives, SQLite and file locks in temporary directories."""
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from stynpilot import root_restore as rr
from stynpilot import statelock, vault
from stynpilot.broker.executor import Runs
from stynpilot.broker.passkeys import PasskeyStore
from stynpilot.ledger import InstallLedger
from stynpilot.requests import request_id
from stynpilot.restore_service import complete_checks
from stynpilot.broker import selftest


class PowerLoss(BaseException):
    pass


class Services:
    def __init__(self, state, health):
        self.state, self.health = state, iter(health)

    def stop(self):
        assert rr.held(self.state)

    def start(self):
        assert rr.start_allowed(self.state)

    def start_safe(self):
        assert rr.held(self.state)

    def healthy(self, probe):
        assert rr.probe_allowed(self.state, probe)
        return next(self.health)


class RestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.runs = Runs(self.state / "runs.sqlite3")
        self.keys = PasskeyStore(self.state / "passkeys.sqlite3", rp_id="example.test", origin="https://example.test")
        self.ledger = InstallLedger(self.state / "installs.sqlite3")
        for name in rr.MEMBERS[1:]:
            (self.state / name).mkdir(mode=0o700)
        self.record = self.state / "attention" / "old.json"
        self.record.write_text('{"example":true}')
        self.config = self.state / "installer.json"
        self.config.write_text('{"setting":"old"}')
        self.v = vault.Vault(side="root", state_dir=self.state, folder=self.state / "vault",
                             extras=[("installer.json", self.config, "json", True, {"setting"})], version="test")
        old = self.v.backup_now()
        self.assertTrue(old["ok"], old)
        self.archive = old["backup"]
        self.record.unlink()
        self.config.write_text('{"setting":"current"}')

    def approve(self):
        details = self.v._run("restore_preview", args={"archive": self.archive})
        self.assertIn("settings_differences", details)
        payload = dict(details, kind="backup", side="root", action="restore_root", owner="owner", device="test",
                       expires_at="2099-01-01T00:00:00Z")
        self.rid = request_id(payload)[0]
        challenge = self.runs.issue(self.rid, "approve")
        self.runs.consume(challenge=challenge, request_id=self.rid, decision="approve", proof="synthetic-" + self.rid,
                          kind=rr.KIND, restore_payload=payload)
        rr.wake(self.state, self.rid, payload)
        self.tx = rr.control(self.state) / self.rid
        return payload

    def work(self, health=(True,), checkpoint=lambda step: None):
        rr.worker(self.v, Services(self.state, health), checkpoint)

    def test_archive_restored_safety_retained_settings_unchanged(self):
        self.assertEqual(self.approve()["settings_differences"], ["installer.json"])
        self.work()
        self.assertEqual(self.record.read_text(), '{"example":true}')
        self.assertEqual(self.config.read_text(), '{"setting":"current"}')
        safety = rr._read(self.tx / "safety.json")
        self.assertEqual(vault._file_sha(self.tx / safety["archive"]), safety["sha256"])
        self.assertTrue((self.tx / "original" / "installs.sqlite3").exists())
        self.assertFalse(rr.held(self.state))
        self.assertEqual(self.runs.status(self.rid)["state"], "done")
        self.assertEqual(rr._generation(self.state), 1)

    def test_failed_health_rolls_back_before_gate_opens(self):
        self.approve()
        self.work((False, True))
        self.assertFalse(self.record.exists())
        self.assertTrue((self.tx / "failed" / "attention" / "old.json").exists())
        self.assertFalse(rr.held(self.state))
        self.assertEqual(self.runs.status(self.rid)["result"]["restore"], "rolled_back")

    def test_failed_rollback_health_holds_gate(self):
        self.approve()
        with self.assertRaises(rr.ERROR):
            self.work((False, False))
        self.assertTrue(rr.held(self.state))
        reply = rr.safe_reply(self.state, {"op": "status", "request_id": self.rid})
        self.assertEqual(reply["status"]["state"], "needs_owner_intervention")

    def test_safe_socket_start_failure_keeps_durable_trigger(self):
        self.approve()
        services = Services(self.state, (False, False))
        with mock.patch.object(services, "start_safe", side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                rr.worker(self.v, services)
        control = rr.control(self.state)
        self.assertTrue((control / "pending.json").exists())
        self.assertTrue((control / "safe.json").exists())
        self.work()
        self.assertTrue((control / "stalled.json").exists())
        self.assertFalse((control / "pending.json").exists())
        self.assertTrue(rr.held(self.state))

    def test_tampered_archive_refused_before_switch(self):
        self.approve()
        with (self.v.folder / self.archive).open("ab") as out:
            out.write(b"changed")
        self.work()
        self.assertFalse(self.record.exists())
        self.assertFalse((self.tx / "original").exists())
        self.assertEqual(self.runs.status(self.rid)["state"], "failed")

    def test_incomplete_safety_never_switches(self):
        self.approve()
        self.config.unlink()
        self.work()
        self.assertFalse(self.record.exists())
        self.assertFalse((self.tx / "original").exists())

    def test_authority_and_settings_change_after_approval_refused(self):
        self.approve()
        with self.runs._tx() as db:
            db.execute("INSERT INTO runs VALUES ('other','proof','install','done',NULL,1,2)")
        self.work()
        self.assertEqual(self.runs.status(self.rid)["result"]["stopped"], "approved_restore_changed")
        self.assertFalse(self.record.exists())

    def test_power_loss_at_each_forward_phase(self):
        self.approve()
        reached = []
        for expected in ("prepare", "secure", "switch", "verify", "done"):
            def crash(step):
                reached.append(step)
                self.assertEqual(expected, step)
                raise PowerLoss()
            with self.assertRaises(PowerLoss):
                self.work(checkpoint=crash)
            self.assertTrue(rr.held(self.state))
        self.work()
        self.assertTrue(self.record.exists())
        self.assertEqual(self.runs.status(self.rid)["state"], "done")
        self.assertEqual(len(reached), 5)

    def test_interruption_between_every_rename_and_rollback_phase(self):
        self.approve()
        real_move = rr._rename
        for step in ("switch", "rollback"):
            def halt(s):
                if s == step:
                    raise PowerLoss()
            with self.assertRaises(PowerLoss):
                self.work((False,), halt)
            for _ in range(6):
                def move_then_crash(source, dest):
                    real_move(source, dest)
                    raise PowerLoss()
                with mock.patch.object(rr, "_rename", move_then_crash), self.assertRaises(PowerLoss):
                    self.work()
        with self.assertRaises(PowerLoss):
            self.work(checkpoint=lambda s: (_ for _ in ()).throw(PowerLoss()))
        self.work()
        self.assertFalse(self.record.exists())
        self.assertFalse(rr.held(self.state))

    def test_replay_security_tables_are_monotonic(self):
        with self.runs._tx() as db:
            db.execute("INSERT INTO runs VALUES ('spent','old-proof','install','done',NULL,1,2)")
        with rr._db(self.state / "passkeys.sqlite3", True) as db:
            for cid in ("a", "b", "c"):
                db.execute("INSERT INTO passkeys VALUES (?,?,?,'phone',0,0,'',7,1,1,?,'owner','hash',1,0)",
                           (cid, cid, "public", 2 if cid == "a" else None))
        self.archive = self.v.backup_now()["backup"]
        with self.runs._tx() as db:
            db.execute("DELETE FROM runs WHERE request_id='spent'")
        with rr._db(self.state / "passkeys.sqlite3", True) as db:
            db.execute("UPDATE passkeys SET revoked=NULL,sign_count=4 WHERE credential_id='a'")
            db.execute("UPDATE passkeys SET revoked=9,sign_count=8 WHERE credential_id='b'")
            db.execute("DELETE FROM passkeys WHERE credential_id='c'")
        self.keys.open_window("ab"*32, "pending", "owner")
        self.runs.issue("cd"*32, "approve")
        self.approve()
        self.work((False, True))
        self.assertEqual(self.runs.status("spent")["result"]["stopped"], "historical_approval_spent")
        with rr._db(self.state / "passkeys.sqlite3") as db:
            self.assertEqual(db.execute("SELECT revoked,sign_count,quarantined FROM passkeys ORDER BY credential_id").fetchall(),
                             [(2, 7, 0), (9, 8, 0), (None, 7, 1)])
            self.assertFalse(db.execute("SELECT 1 FROM windows WHERE closed IS NULL").fetchone())
        self.assertTrue(self.keys.audit_ok())
        with self.runs._tx() as db:
            self.assertFalse(db.execute("SELECT 1 FROM challenges WHERE used IS NULL").fetchone())

    def test_backup_and_restore_admission_conflict(self):
        with rr.admission(self.state):
            with self.assertRaises(statelock.Busy):
                with rr.admission(self.state, exclusive=True):
                    self.fail()
        self.approve()
        self.assertEqual(self.v.backup_now()["error"], "root_restore_in_progress")
        self.assertEqual(self.v.recheck()["error"], "root_restore_in_progress")

    def test_rollback_after_safety_creation_fails(self):
        self.approve()
        with mock.patch.object(self.v, "_create", side_effect=OSError("full")):
            self.work()
        self.assertFalse(self.record.exists())
        self.assertFalse((self.tx / "original").exists())

    def test_confinement_requires_full_current_results(self):
        from stynpilot import __version__
        result = dict(ok=True, ran=True, version=__version__, passed=list(selftest.REQUIRED + selftest.OPTIONAL + selftest.STRICT_REQUIRED),
                      failed=[], unverified=[])
        self.assertTrue(complete_checks(result, __version__.replace(".dev", "~dev")))
        self.assertFalse(complete_checks(result, "0.1.0~dev22"))
        self.assertFalse(complete_checks(result, None))
        for changes in ({"version": "old"}, {"passed": result["passed"][:-1]}, {"unverified": ["limit_io"]}, {"failed": ["identity"]}):
            self.assertFalse(complete_checks(dict(result, **changes), __version__.replace(".dev", "~dev")))


    def test_enospc_releases_reserved_blocks_for_durable_safe_state(self):
        import errno
        self.approve()
        reserve = rr.control(self.state) / rr.RESERVE
        self.assertGreaterEqual(reserve.stat().st_blocks * 512, rr.RESERVE_BYTES)
        original = rr._manifest_hash(self.state)
        real_write = rr._write

        def full_write(path, data):
            if reserve.exists() and (path.name == "safe.json" or isinstance(data, dict) and data.get("phase") == "verify_original"):
                raise OSError(errno.ENOSPC, "filesystem full")
            return real_write(path, data)

        with mock.patch.object(rr, "_write", full_write), mock.patch.object(rr, "_trees",
                  side_effect=OSError(errno.ENOSPC, "filesystem full")), self.assertRaises(OSError):
            self.work()
        self.assertFalse(reserve.exists())
        self.assertFalse((rr.control(self.state) / "pending.json").exists())
        self.assertTrue((rr.control(self.state) / "safe.json").exists())
        self.assertEqual(rr._manifest_hash(self.state), original)
        self.assertFalse(rr.safe_reply(self.state, {"op": "runner", "call": "status"})["result"]["gate_open"])

    def test_repeated_worker_loss_reuses_safety_and_latches_safe_mode(self):
        self.approve()
        before = rr._manifest_hash(self.state)
        with mock.patch.object(rr, "_trees", side_effect=PowerLoss):
            for _ in range(3):
                with self.assertRaises(PowerLoss):
                    self.work()
        self.assertEqual(len(list(self.tx.glob("*.stynvault"))), 1)
        self.assertEqual(len(list(self.v.folder.glob("*.stynvault"))), 2)
        with self.assertRaisesRegex(rr.ERROR, "restore_worker_retry_limit"):
            self.work()
        self.assertEqual(rr._manifest_hash(self.state), before)
        self.assertFalse((self.tx / "staging").exists())
        self.assertFalse((rr.control(self.state) / "pending.json").exists())
        self.assertTrue(rr.held(self.state))


class ApprovalBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_broker
        if test_broker.jwt is None:
            raise unittest.SkipTest("needs PyJWT and cryptography")
        test_broker.BrokerTests.setUpClass()

    def setUp(self):
        import test_broker
        from types import SimpleNamespace
        from test_passkey_integration import Enrolling
        from stynpilot.broker.service import BrokerService
        fixture = test_broker.BrokerTests("runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.ex = fixture.executor
        self.addCleanup(self.close_executor)
        keys = Enrolling()
        self.ex.passkeys = keys.new_store(self.ex.dir)
        self.phone = keys.enroll(self.ex.passkeys)
        self.ex.jobs = SimpleNamespace(enabled=lambda: True, _live={})
        self.ex.restore_available = lambda: True
        self.v = self.ex.vault = vault.Vault(side="root", state_dir=self.ex.dir, folder=self.ex.dir / "vault", isolate=True)
        self.door = BrokerService(socket_path=fixture.tmp / "sock", executor=self.ex, allowed_uid=os.getuid())
        archive = self.v.backup_now()["backup"]
        self.payload = dict(self.door.handle({"op": "restore_preview", "archive": archive})["result"],
                            kind="backup", action="restore_root", side="root", owner=self.ex.owner,
                            device=self.ex.device, expires_at="2099-01-01T00:00:00Z")
        self.rid = request_id(self.payload)[0]
        self.challenge = self.door.handle({"op": "challenge", "payload": self.payload, "decision": "approve"})["challenge"]["challenge"]
        self.oidc = fixture.proof(self.payload, self.challenge)

    def close_executor(self):
        if self.ex._alive is not None:
            os.close(self.ex._alive)
            self.ex._alive = None

    def decide(self, payload=None, proof=None):
        from test_passkey_integration import proof_for
        return self.door.handle({"op": "backup_admin", "payload": self.payload if payload is None else payload,
                                 "proof": proof or proof_for(self.phone, self.payload, self.challenge), "challenge": self.challenge})

    def test_exact_passkey_then_restart_settles_real_request(self):
        self.assertFalse(self.decide(proof=self.oidc)["ok"])
        for edits in ({"sha256": "0"*64}, {"scope": "settings"}, {"generation": 20}, {"side": "owner"}):
            self.assertFalse(self.decide(dict(self.payload, **edits))["ok"])
        self.assertTrue(self.decide()["result"]["pending"])
        self.assertFalse(self.decide()["ok"])
        self.assertEqual(self.ex.status(self.rid)["state"], "running")
        for op in ("release_resume", "passkey_complete", "release_prepare", "vault_backup", "install"):
            self.assertEqual(self.door.handle({"op": op})["error"], "root_restore_in_progress")
        self.assertFalse(self.door.handle({"op": "runner", "call": "selftest"})["ok"])

        class Restart(Services):
            def stop(inner):
                super().stop()
                if self.ex._alive is not None:
                    os.close(self.ex._alive)
                    self.ex._alive = None

            def start(inner):
                from stynpilot.broker.executor import Executor
                super().start()
                self.ex = Executor(state_dir=self.v.state_dir, owner=self.ex.owner, device=self.ex.device,
                                   verifier=self.ex.verifier, require_root=False, root_vault=self.v)

        rr.worker(self.v, Restart(self.ex.dir, [True]))
        self.assertEqual(self.ex.status(self.rid)["state"], "done")
        self.assertFalse(rr.held(self.ex.dir))

    def test_owner_decision_refused_if_watcher_or_idle_runner_unavailable(self):
        self.ex.restore_available = lambda: False
        self.assertEqual(self.decide()["error"], "independent_restore_worker_unavailable")
        self.ex.restore_available = lambda: True
        self.ex.jobs._live["test"] = True
        self.assertEqual(self.decide()["error"], "restore_requires_idle_installer_and_runner")
        self.assertFalse(rr.held(self.ex.dir))

    def enable_inference_fixture(self):
        from contextlib import nullcontext
        self.ex.inference_settlement_fence = nullcontext
        # Synthetic broker fixture: the networkless runner masks /proc/sys.
        # Native boot identity is tested separately in installed-runtime qualification.
        boot = mock.patch("stynpilot.inference_settlement.boot_id", return_value="11111111-2222-3333-4444-555555555555")
        boot.start()
        self.addCleanup(boot.stop)
        self.ex.jobs.projects_dir = str(self.ex.dir / "projects")
        self.ex.jobs.version = "test"
        self.ex.jobs.selftest_state = lambda: {"ran": True, "ok": True, "version": "test"}
        self.ex.jobs.workspaces = lambda: [{"path": self.ex.jobs.projects_dir + "/local-ai-pilot"}]

    def inference_call(self, name, job="a"*32):
        return self.door.handle({"op": "runner", "call": name, "args": {"job_id": job}})

    def test_managed_inference_claim_blocks_restore_before_proof_is_spent(self):
        from stynpilot.broker.service import BrokerService
        self.enable_inference_fixture()
        self.assertTrue(self.inference_call("inference_claim")["ok"])
        self.assertTrue(self.inference_call("inference_validate")["ok"])
        self.assertFalse(self.inference_call("inference_validate", "b"*32)["ok"])
        enrolled = self.ex.jobs.workspaces
        self.ex.jobs.workspaces = lambda: []
        self.assertFalse(self.inference_call("inference_validate")["ok"])
        self.ex.jobs.workspaces = enrolled
        self.assertFalse(self.inference_call("inference_claim", "b"*32)["ok"])
        self.assertFalse(self.inference_call("inference_finish", "b"*32)["ok"])
        self.assertEqual(self.decide()["error"], "restore_requires_idle_managed_activity")
        self.assertEqual(self.ex.status(self.rid)["state"], "not_started")
        self.assertFalse(rr.held(self.ex.dir))
        self.door = BrokerService(socket_path=self.door.path, executor=self.ex, allowed_uid=os.getuid())
        self.assertEqual(self.decide()["error"], "restore_requires_idle_managed_activity")
        from stynpilot import managed_activity
        with mock.patch("stynpilot.inference_settlement.verify_idle",
                        side_effect=managed_activity.ActivityError("inference_quiescence_unverified")):
            self.assertEqual(self.inference_call("inference_finish")["error"], "inference_quiescence_unverified")
        self.assertTrue(managed_activity.held(self.ex.dir))
        with mock.patch("stynpilot.inference_settlement.verify_idle") as idle:
            self.assertTrue(self.inference_call("inference_finish")["ok"])
            idle.assert_called_once_with(self.ex.owner_uid)
        self.assertTrue(self.decide()["result"]["pending"])
        self.assertFalse(self.inference_call("inference_claim")["ok"])

    def test_dev45_idle_probe_records_typed_evidence_and_never_clears(self):
        from stynpilot import managed_activity, inference_settlement as settle
        self.enable_inference_fixture()
        self.assertTrue(self.inference_call("inference_claim")["ok"])
        refused = settle.IdleUnverified({"reason": "resident_memory_high", "samples": 4, "memory_resident": 3 << 30})
        with mock.patch("stynpilot.inference_settlement.verify_idle", side_effect=refused) as idle:
            self.assertEqual(self.inference_call("inference_idle_probe")["error"], "inference_quiescence_unverified")
            self.assertEqual(idle.call_args.kwargs["deadline"], settle.PROBE_DEADLINE)
        self.assertTrue(managed_activity.held(self.ex.dir))
        status = self.door.handle({"op": "runner", "call": "inference_claim_status", "args": {}})["result"]
        self.assertEqual(status["claim"], {"kind": "inference", "job_id": "a"*32})
        self.assertEqual(status["settlement_evidence"]["reason"], "resident_memory_high")
        self.assertEqual(status["settlement_evidence"]["memory_resident"], 3 << 30)
        self.assertFalse(self.inference_call("inference_idle_probe", "b"*32)["ok"])          # exact claim only
        with mock.patch("stynpilot.inference_settlement.verify_idle", return_value={"reason": None, "outcome": "idle",
                                                                                     "samples": 2}):
            self.assertTrue(self.inference_call("inference_idle_probe")["ok"])
            self.assertTrue(managed_activity.held(self.ex.dir))                              # probe never clears
            self.assertTrue(self.inference_call("inference_finish")["ok"])
        self.assertFalse(managed_activity.held(self.ex.dir))
        status = self.door.handle({"op": "runner", "call": "inference_claim_status", "args": {}})["result"]
        self.assertIsNone(status["claim"])
        self.assertEqual(status["settlement_evidence"]["outcome"], "idle")

    def test_dev45_claim_from_a_previous_boot_settles_without_idle_proof(self):
        from stynpilot import managed_activity, inference_settlement as settle
        self.enable_inference_fixture()
        with mock.patch("stynpilot.inference_settlement.boot_id", return_value="11111111-2222-3333-4444-555555555555"):
            self.assertTrue(self.inference_call("inference_claim")["ok"])
        self.assertTrue(os.path.lexists(os.path.join(self.ex.dir, settle.BINDING)))
        with mock.patch("stynpilot.inference_settlement.boot_id", return_value="11111111-2222-3333-4444-555555555555"), \
                mock.patch("stynpilot.inference_settlement.verify_idle",
                           side_effect=settle.IdleUnverified({"reason": "model_worker_present"})):
            self.assertFalse(self.inference_call("inference_finish")["ok"])         # same boot: proof still required
        self.assertTrue(managed_activity.held(self.ex.dir))
        with mock.patch("stynpilot.inference_settlement.boot_id", return_value="99999999-2222-3333-4444-555555555555"), \
                mock.patch("stynpilot.inference_settlement.verify_idle") as idle:
            self.assertTrue(self.inference_call("inference_idle_probe")["ok"])
            self.assertTrue(self.inference_call("inference_finish")["ok"])
            idle.assert_not_called()
        self.assertFalse(managed_activity.held(self.ex.dir))
        self.assertFalse(os.path.lexists(os.path.join(self.ex.dir, settle.BINDING)))
        status = self.door.handle({"op": "runner", "call": "inference_claim_status", "args": {}})["result"]
        self.assertEqual(status["settlement_evidence"]["outcome"], "previous_boot")

    def coding_claim(self, coding="c" * 32):
        return self.door.handle({"op": "runner", "call": "inference_claim",
                                 "args": {"job_id": "a" * 32, "coding_job_id": coding}})

    def test_dev45_coding_claim_needs_the_bound_coding_job_proven_stopped(self):
        """Review B1: idle Ollama alone never settles a coding reservation."""
        from stynpilot import managed_activity
        from stynpilot.broker.jobs import JobError
        self.enable_inference_fixture()
        self.assertTrue(self.coding_claim()["ok"])
        idle = {"reason": None, "outcome": "idle", "samples": 2}
        running = {"job_id": "c" * 32, "state": "running", "stopped": False}
        with mock.patch("stynpilot.inference_settlement.verify_idle", return_value=idle), \
                mock.patch.object(self.ex.jobs, "coding_state", create=True, return_value=running), \
                mock.patch.object(self.ex.jobs, "settle", create=True) as settle:
            for call in ("inference_idle_probe", "inference_finish"):
                self.assertEqual(self.inference_call(call)["error"], "coding_job_not_proven_stopped")
            settle.assert_not_called()                                           # never force-stopped
        self.assertTrue(managed_activity.held(self.ex.dir))
        cancelled = {"job_id": "c" * 32, "state": "cancelled", "stopped": False}  # cancel written, unit not yet gone
        with mock.patch("stynpilot.inference_settlement.verify_idle", return_value=idle), \
                mock.patch.object(self.ex.jobs, "coding_state", create=True, return_value=cancelled):
            self.assertFalse(self.inference_call("inference_finish")["ok"])
        stopped = {"job_id": "c" * 32, "state": "done", "stopped": True}
        with mock.patch("stynpilot.inference_settlement.verify_idle", return_value=idle), \
                mock.patch.object(self.ex.jobs, "coding_state", create=True, return_value=stopped), \
                mock.patch.object(self.ex.jobs, "settle", create=True) as settle:
            self.assertTrue(self.inference_call("inference_finish")["ok"])
            settle.assert_not_called()
        self.assertFalse(managed_activity.held(self.ex.dir))
        # Lost start reply / never started: recorded settled ONLY at the exclusive finish, then cleared.
        self.assertTrue(self.coding_claim("d" * 32)["ok"])
        with mock.patch("stynpilot.inference_settlement.verify_idle", return_value=idle), \
                mock.patch.object(self.ex.jobs, "coding_state", create=True, side_effect=JobError("unknown_job")), \
                mock.patch.object(self.ex.jobs, "settle", create=True,
                                  return_value={"job_id": "d" * 32, "state": "abandoned", "stopped": True}) as settle:
            self.assertTrue(self.inference_call("inference_idle_probe")["ok"])
            settle.assert_not_called()                                           # the probe writes nothing
            self.assertTrue(self.inference_call("inference_finish")["ok"])
            settle.assert_called_once_with("d" * 32)

    def test_dev45_unbound_legacy_claim_and_mismatched_coding_start_are_refused(self):
        from stynpilot import managed_activity
        self.enable_inference_fixture()
        managed_activity.claim(self.ex.dir, "inference", "a" * 32)              # a Dev44 claim: no binding
        with mock.patch("stynpilot.inference_settlement.verify_idle") as idle:
            for call in ("inference_idle_probe", "inference_finish"):
                self.assertEqual(self.inference_call(call)["error"], "inference_claim_unbound_needs_owner_settlement")
            idle.assert_not_called()
        self.assertTrue(managed_activity.held(self.ex.dir))
        managed_activity.finish(self.ex.dir, "inference", "a" * 32)
        self.assertTrue(self.coding_claim()["ok"])
        reply = self.door.handle({"op": "runner", "call": "coding_run", "args": {
            "workspace": "local-ai-pilot", "recipe": "opencode-run", "args": ["t.md"], "relay_id": "a" * 32,
            "job_id": "e" * 32}})
        self.assertFalse(reply["ok"])
        self.assertIn(reply["error"], ("coding_job_not_bound_to_the_inference_claim", "workspace_not_authorized"))

    def test_dev45_claim_binding_failure_leaves_no_claim(self):
        from stynpilot import managed_activity
        self.enable_inference_fixture()
        with mock.patch("stynpilot.inference_settlement.bind", side_effect=OSError("disk")):
            self.assertEqual(self.inference_call("inference_claim")["error"], "inference_claim_binding_failed")
        self.assertFalse(managed_activity.held(self.ex.dir))

    def test_dev45_readers_wait_briefly_for_a_settlement_check(self):
        import threading
        from stynpilot import root_restore
        self.enable_inference_fixture()
        held = threading.Event()
        release = threading.Event()
        def holder():
            with root_restore.admission(self.ex.dir, exclusive=True):
                held.set()
                release.wait(5)
        thread = threading.Thread(target=holder)
        thread.start()
        held.wait(5)
        threading.Timer(0.3, release.set).start()
        try:
            reply = self.door.handle({"op": "runner", "call": "inference_claim_status", "args": {}})
        finally:
            release.set()
            thread.join()
        self.assertTrue(reply["ok"], reply)

    def test_dev45_approval_paths_still_refuse_immediately_while_busy(self):
        from stynpilot import root_restore
        from stynpilot.broker import service
        with root_restore.admission(self.ex.dir, exclusive=False):
            start = time.monotonic()
            with self.assertRaises(Exception) as caught:
                with service._admitted(self.ex.dir, True, 0):
                    pass
            self.assertEqual(getattr(caught.exception, "code", None), "restore_admission_busy")
            self.assertLess(time.monotonic() - start, 1)

    def test_inference_and_recovery_admission_race(self):
        import threading
        from test_passkey_integration import proof_for
        self.enable_inference_fixture()
        proof = proof_for(self.phone, self.payload, self.challenge)
        barrier = threading.Barrier(3)
        replies = {}
        def inference():
            barrier.wait()
            replies["inference"] = self.inference_call("inference_claim")
        def restore():
            barrier.wait()
            replies["restore"] = self.decide(proof=proof)
        threads = [threading.Thread(target=fn) for fn in (inference, restore)]
        for t in threads:
            t.start()
        barrier.wait()
        for t in threads:
            t.join(10)
        self.assertEqual(set(replies), {"inference", "restore"})
        self.assertEqual(sum(x["ok"] for x in replies.values()), 1, replies)
        from stynpilot import managed_activity
        self.assertNotEqual(managed_activity.held(self.ex.dir), rr.held(self.ex.dir))

    def settlement_request(self, job="a"*32):
        from test_passkey_integration import proof_for
        payload = dict(kind="runner", action="settle_inference", name=job,
                       owner=self.ex.owner, device=self.ex.device,
                       expires_at="2099-01-01T00:00:00Z")
        reply = self.door.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        self.assertTrue(reply["ok"], reply)
        challenge = reply["challenge"]["challenge"]
        proof = proof_for(self.phone, payload, challenge)
        return {"op": "runner_admin", "payload": payload, "proof": proof, "challenge": challenge}

    def test_settlement_exact_passkey_and_quiescence_required(self):
        from stynpilot import managed_activity
        self.enable_inference_fixture()
        self.ex.owner_uid = 1000
        self.assertTrue(self.inference_call("inference_claim")["ok"])
        request = self.settlement_request()
        with mock.patch("stynpilot.inference_settlement.stop_and_verify") as stop:
            altered = dict(request, payload=dict(request["payload"], name="b"*32))
            self.assertFalse(self.door.handle(altered)["ok"])
            self.assertFalse(self.door.handle(dict(request, proof="invalid"))["ok"])
            stop.assert_not_called()
            self.assertTrue(managed_activity.held(self.ex.dir))
            self.assertEqual(self.ex.status(request_id(request["payload"])[0])["state"], "not_started")
            result = self.door.handle(request)
            self.assertTrue(result["ok"] and result["result"]["ok"], result)
            stop.assert_called_once_with(1000)
            self.assertFalse(managed_activity.held(self.ex.dir))
            self.assertFalse(self.door.handle(request)["ok"])

    def test_settlement_busy_worker_refuses_before_spending_proof(self):
        from stynpilot import managed_activity
        self.enable_inference_fixture()
        self.ex.owner_uid = 1000
        self.assertTrue(self.inference_call("inference_claim")["ok"])
        request = self.settlement_request()
        from contextlib import contextmanager, nullcontext
        @contextmanager
        def busy():
            raise managed_activity.ActivityError("inference_worker_busy")
            yield
        self.ex.inference_settlement_fence = busy
        with mock.patch("stynpilot.inference_settlement.stop_and_verify") as stop:
            self.assertEqual(self.door.handle(request)["error"], "inference_worker_busy")
            stop.assert_not_called()
            self.assertTrue(managed_activity.held(self.ex.dir))
            self.assertEqual(self.ex.status(request_id(request["payload"])[0])["state"], "not_started")
            self.ex.inference_settlement_fence = nullcontext
            result = self.door.handle(request)
            self.assertTrue(result["ok"] and result["result"]["ok"], result)
            stop.assert_called_once_with(1000)

    def test_settlement_failure_retains_claim_and_recovery_gate(self):
        from stynpilot import managed_activity
        self.enable_inference_fixture()
        self.ex.owner_uid = 1000
        self.assertTrue(self.inference_call("inference_claim")["ok"])
        request = self.settlement_request()
        with mock.patch("stynpilot.inference_settlement.stop_and_verify",
                        side_effect=managed_activity.ActivityError("inference_quiescence_unverified")):
            result = self.door.handle(request)
            self.assertTrue(result["ok"], result)
            self.assertFalse(result["result"]["ok"])
            self.assertEqual(result["result"]["stopped"], "inference_quiescence_unverified")
        self.assertTrue(managed_activity.held(self.ex.dir))
        # The failed, spent settlement changes the security history. The old
        # restore preview must be rejected; a fresh valid preview must still
        # be blocked by the durable activity claim before spending its proof.
        self.assertEqual(self.decide()["error"], "backup_request_invalid")
        preview = self.door.handle({"op": "restore_preview", "archive": self.payload["archive"]})
        self.assertTrue(preview["ok"], preview)
        self.payload = dict(preview["result"], kind="backup", action="restore_root", side="root",
                            owner=self.ex.owner, device=self.ex.device, expires_at="2099-01-01T00:00:00Z")
        self.rid = request_id(self.payload)[0]
        reply = self.door.handle({"op": "challenge", "payload": self.payload, "decision": "approve"})
        self.assertTrue(reply["ok"], reply)
        self.challenge = reply["challenge"]["challenge"]
        self.assertEqual(self.decide()["error"], "restore_requires_idle_managed_activity")
        self.assertEqual(self.ex.status(self.rid)["state"], "not_started")

    def test_unspent_intent_recovers_without_stopping_installer(self):
        with mock.patch.object(self.ex.runs, "consume", side_effect=PowerLoss()), self.assertRaises(PowerLoss):
            self.decide()
        self.assertTrue(rr.held(self.ex.dir))
        services = mock.Mock()
        rr.worker(self.v, services)
        services.stop.assert_not_called()
        self.assertFalse(rr.held(self.ex.dir))
        self.assertEqual(self.ex.status(self.rid)["state"], "not_started")


class ProcessRecoveryTests(unittest.TestCase):
    def test_worker_killed_after_first_rename_resumes_from_disk(self):
        import multiprocessing
        fixture = RestoreTests("runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.approve()

        def kill_worker():
            original = rr._rename
            def interrupted(source, dest):
                original(source, dest)
                if dest.parent.name == "original":
                    os._exit(73)
            with mock.patch.object(rr, "_rename", interrupted):
                fixture.work()

        proc = multiprocessing.get_context("fork").Process(target=kill_worker)
        proc.start()
        proc.join(15)
        self.assertEqual(proc.exitcode, 73)
        self.assertFalse((fixture.state / rr.MEMBERS[0]).exists())
        self.assertFalse(rr.start_allowed(fixture.state))
        fixture.work()
        self.assertEqual(fixture.runs.status(fixture.rid)["state"], "done")
        self.assertTrue(fixture.record.exists())

    def test_power_loss_before_proof_spend_allows_original_service_to_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            root = rr._folder(rr.control(state))
            rr._write(root / "pending.json", {"phase": "approved", "rid": "a"*64})
            self.assertTrue(rr.start_allowed(state))
            Runs(state / "runs.sqlite3")
            rr.worker(vault.Vault(side="root", state_dir=state, folder=state / "vault"), mock.Mock())
            self.assertFalse(rr.held(state))


class RecoveryEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.f = RestoreTests("runTest")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_incomplete_missing_key_and_wrong_side_refused(self):
        v = self.f.v
        for name in ("../" + self.f.archive, self.f.archive.replace("root-", "owner-")):
            self.assertEqual(v._run("restore_preview", args={"archive": name})["error"], "invalid_root_archive")
        self.f.config.unlink()
        new = v.backup_now()
        self.assertFalse(new["complete"])
        self.assertEqual(v._run("restore_preview", args={"archive": new["backup"]})["error"], "complete_verified_archive_required")
        v.key_file.rename(v.folder / "unavailable-test-key")
        self.assertIn("error", v._run("restore_preview", args={"archive": self.f.archive}))
        self.assertFalse(rr.held(self.f.state))

    def test_pinned_safety_corruption_detected_on_worker_resume(self):
        f = self.f
        f.approve()
        def halt(phase):
            if phase == "secure":
                raise PowerLoss()
        with self.assertRaises(PowerLoss):
            f.work(checkpoint=halt)
        safety = rr._read(f.tx / "safety.json")
        (f.tx / safety["archive"]).write_bytes(b"damaged synthetic backup")
        f.work()
        self.assertFalse(f.record.exists())
        self.assertEqual(f.runs.status(f.rid)["result"]["stopped"], "verified_safety_backup_changed")

    def test_missing_generation_history_cannot_reuse_first_generation(self):
        self.f.approve()
        self.f.work()
        (rr.control(self.f.state) / "generation.json").unlink()
        result = self.f.v._run("restore_preview", args={"archive": self.f.archive})
        self.assertEqual(result["error"], "restore_generation_missing")

    def test_failed_rollback_reports_through_read_only_socket(self):
        f = self.f
        f.approve()
        with self.assertRaises(rr.ERROR):
            f.work((False, False))
        status = rr.safe_reply(f.state, {"op": "status", "request_id": f.rid})
        self.assertEqual(status["status"]["result"]["restore"], "safe_recovery")
        self.assertFalse(rr.safe_reply(f.state, {"op": "runner", "call": "status"})["result"]["gate_open"])
        self.assertFalse(rr.safe_reply(f.state, {"op": "backup_admin"})["ok"])
        self.assertFalse((rr.control(f.state) / "pending.json").exists())


class OwnerReceiptTests(unittest.TestCase):
    def test_exact_terminal_evidence_corrects_uncertain_restore_only(self):
        from types import SimpleNamespace
        from stynpilot.requests import RequestStore
        with tempfile.TemporaryDirectory() as tmp:
            store = RequestStore(Path(tmp) / "requests.sqlite3", clock=lambda: 1)
            payload = dict(kind="backup", action="restore_root", side="root", generation=3)
            row, _ = store.submit(kind="backup", software="restore", device="test", owner="owner",
                                  proposer=SimpleNamespace(client="client", name="client"), payload=payload, summary=[], expires=100)
            rid = row["request_id"]
            store.transition(rid, "pending", "approved")
            store.transition(rid, "approved", "needs_owner_intervention")
            result = dict(action="restore_root", side="root", ok=True, restore="done", generation=3)
            for changes in ({"generation": 4}, {"side": "owner"}, {"action": "rotate_key"}):
                self.assertFalse(store.settle_restore(rid, dict(state="done", result=dict(result, **changes))))
            self.assertTrue(store.settle_restore(rid, dict(state="done", result=result)))
            self.assertEqual(store.status(rid, owner="owner", device="test")["result"]["generation"], 3)


class OwnerExclusionTests(unittest.TestCase):
    def test_durable_root_handoff_excludes_owner_rotation_until_verified_outcome(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            def fresh():
                return vault.Vault(side="owner", state_dir=state, folder=state / "vault", clock=lambda: 100)
            rid, other = "a"*64, "b"*64
            fresh().reserve_root_restore(rid, 101)
            for record in ({"state": "not_started"}, {"state": "running"}, {"state": "done", "result": {"action": "rotate_key"}}):
                fresh().reconcile_restore_intent(lambda _: record)
                self.assertEqual(fresh().prepare_rotation("normal", other, 105)["error"], "root_restore_in_progress")
            fresh().reconcile_restore_intent(lambda _: {"state": "done", "result": {"action": "restore_root"}})
            self.assertTrue(fresh().prepare_rotation("normal", other, 105)["ok"])
            with self.assertRaisesRegex(vault.VaultError, "owner_key_rotation_in_progress"):
                fresh().reserve_root_restore(rid, 101)



class RestoreCapacityAndVersionTests(unittest.TestCase):
    def test_combined_capacity_checks_precede_archive_decode(self):
        fixture = RestoreTests("runTest")
        fixture.setUp()
        try:
            size = (fixture.v.folder / fixture.archive).stat().st_size
            live, _ = vault._state_sizes(fixture.state, "root")
            fixture.v.limits["gather"] = size + live - 1
            with mock.patch.object(fixture.v, "_verify") as decode:
                result = fixture.v._run("restore_preview", args={"archive": fixture.archive})
                assert result["error"] == "combined_restore_too_large"
                decode.assert_not_called()
            fixture.v.limits["gather"] = vault.MAX_GATHER
            with mock.patch.object(fixture.v, "space", return_value=type("Space", (), {"free": vault.SPACE_MARGIN})()):
                result = fixture.v._run("restore_preview", args={"archive": fixture.archive})
                assert result["error"] == "insufficient_combined_restore_storage"
        finally:
            fixture.doCleanups()


    def test_fresh_package_launcher_ignores_equal_size_equal_mtime_legacy_bytecode(self):
        import subprocess
        import sys
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        tmp_path = Path(directory.name)
        package = tmp_path / "stynpilot"
        package.mkdir()
        version = package / "__init__.py"
        (package / "cli.py").write_text("def main():\n    from . import __version__\n    print(__version__)\n")
        version.write_text('__version__ = "0.1.0.dev22"\n')
        os.utime(version, (1763769600, 1763769600))
        subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import stynpilot",
                        str(tmp_path)], check=True)
        version.write_text(version.read_text().replace("dev22", "dev25"))
        os.utime(version, (1763769600, 1763769600))
        launcher = (Path(__file__).resolve().parents[1] / "packaging" / "stynpilot-launcher").read_text()
        launcher = launcher.replace("/usr/lib/stynpilot/lib", str(tmp_path))
        output = subprocess.check_output([sys.executable, "-IB", "-c", launcher], text=True)
        assert output.strip() == "0.1.0.dev25"


class BatchEvidenceSurvivesRestore(unittest.TestCase):
    """Dev39 review S1: restoring root state never lets a finished or unverified batch step run again."""

    def ledger(self, path, rows):
        import sqlite3
        from stynpilot.broker.executor import Runs
        Runs(path)                                            # creates the current schema
        db = sqlite3.connect(path)
        db.executemany("INSERT INTO batch_steps VALUES (?,?,?,?,?,?,?)",
                       [(m, s, "b" * 64, state, None, 1.0, None) for m, s, state in rows])
        db.commit()
        return db

    def test_union_only_tightens_and_marks_archived_running_steps_unverified(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        from stynpilot import root_restore
        from stynpilot.broker.executor import Runs
        with tempfile.TemporaryDirectory() as tmp:
            m1, m2, m3 = "1" * 64, "2" * 64, "3" * 64
            old = self.ledger(Path(tmp) / "old.sqlite3", [(m1, 0, "done"), (m1, 1, "running"), (m2, 0, "unverified"),
                                                           (m2, 1, "failed"), (m3, 0, "failed")])
            live = self.ledger(Path(tmp) / "live.sqlite3", [(m1, 0, "done"), (m2, 0, "failed"), (m2, 1, "done"),
                                                            (m3, 0, "done")])
            root_restore._batch_union(old, live)
            live.commit()
            runs = Runs(Path(tmp) / "live.sqlite3")
            state = lambda m, s: runs.batch_step(m, s)["state"]
            self.assertEqual(state(m1, 0), "done")
            self.assertEqual(state(m1, 1), "unverified")       # archived only, was mid-run: never retried
            self.assertEqual(state(m2, 0), "unverified")       # live 'failed' gives way to stronger archived evidence
            self.assertEqual(state(m2, 1), "done")             # live 'done' is never weakened by an older 'failed'
            self.assertEqual(state(m3, 0), "done")
            root_restore._batch_union(old, live)               # idempotent, no duplicates
            self.assertEqual(live.execute("SELECT COUNT(*) FROM batch_steps").fetchone()[0], 5)
            legacy = sqlite3.connect(Path(tmp) / "legacy.sqlite3")
            legacy.execute("CREATE TABLE runs (request_id TEXT)")
            root_restore._batch_union(legacy, live)            # archives from before batches change nothing
            bad = self.ledger(Path(tmp) / "bad.sqlite3", [(m3, 1, "mystery")])
            with self.assertRaises(root_restore.ERROR):
                root_restore._batch_union(bad, live)

    def test_a_batch_with_incomplete_evidence_never_resumes(self):
        import tempfile
        from pathlib import Path
        from stynpilot.broker.executor import Runs
        with tempfile.TemporaryDirectory() as tmp:
            runs = Runs(Path(tmp) / "runs.sqlite3")
            manifest, batch = "4" * 64, "5" * 64
            runs.batch_step_start(manifest, 0, batch)
            runs.batch_step_finish(manifest, 0, "done", {"ok": True})
            self.assertTrue(runs.batch_unfinished(manifest))   # its batch run left no record (e.g. lost in recovery)
            self.assertFalse(runs.batch_unfinished("6" * 64))
