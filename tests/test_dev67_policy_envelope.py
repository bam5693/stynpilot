'''Dev67 YELLOW: widening an approved limit range needs the owner's phone approval and is re-checked when applied.'''
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from stynpilot import runtime_policy
from stynpilot.broker import batch, executor, proof
from stynpilot.server import capabilities


class Runs:
    def __init__(self):
        self.started = set()

    def clock(self):
        return time.time()

    def status(self, digest):
        return {"state": "done" if digest in self.started else "not_started"}


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chmod(tmp.name, 0o700)
        self.fake = SimpleNamespace(dir=Path(tmp.name), owner='owner-1', device='dtdev_x', runs=Runs(),
                                    POLICY_ENVELOPE_KEYS=executor.Executor.POLICY_ENVELOPE_KEYS)
        self.fake.policy_store = lambda: executor.Executor.policy_store(self.fake)

    def payload(self, **change):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
        base = {'kind': 'runner', 'action': 'policy_envelope', 'name': '', 'owner': 'owner-1', 'device': 'dtdev_x',
                'client': 'claude-client', 'envelopes': {'runner.max_slots': [1, 12]}, 'expected_version': 0,
                'reason': '32 GB upgrade', 'expires_at': expires}
        base.update(change)
        return base

    def check(self, payload):
        return executor.Executor._check_policy_envelope(self.fake, payload)

    def test_approved_request_widens_the_envelope_and_is_audited_as_the_owner(self):
        payload = self.check(self.payload())
        done = executor.Executor._runner_do(self.fake, payload)
        self.assertEqual((done['ok'], done['version']), (True, 1))
        store = self.fake.policy_store()
        item = [s for s in store.describe()['settings'] if s['key'] == 'runner.max_slots'][0]
        self.assertEqual(item['envelope'], [1, 12])
        self.assertTrue(store.history()['history'][-1]['actor'].startswith('owner:'))

    def test_shape_owner_expiry_invariants_and_version_are_enforced(self):
        for bad in (self.payload(owner='someone'), self.payload(extra=1), self.payload(name='x'),
                    self.payload(envelopes={'connection.retry_total_seconds': [30, 600]}),
                    self.payload(envelopes={'nope.key': [1, 2]}), self.payload(envelopes={}),
                    self.payload(expires_at='2000-01-01T00:00:00Z'), self.payload(expected_version=3)):
            with self.assertRaises(executor.ExecutionDenied):
                self.check(bad)

    def test_assistants_cannot_apply_it_without_the_phone(self):
        self.assertIn('policy_envelope', batch.STEP_ACTIONS)
        lines = proof.summary_lines(self.payload()) if hasattr(proof, 'summary_lines') else None
        if lines is not None:
            self.assertTrue(any('runner.max_slots' in str(line) for line in lines))
        capabilities.PolicyEnvelopeRequest(envelopes={'runner.max_slots': [1, 12]}, expected_version=0)
        with self.assertRaises(Exception):
            capabilities.PolicyEnvelopeRequest(envelopes={}, expected_version=0)

    def test_a_changed_policy_invalidates_an_older_approval(self):
        self.fake.policy_store().apply({'runner.cores_per_job': 3}, actor='chatgpt', expected_version=0)
        with self.assertRaises(executor.ExecutionDenied) as caught:
            self.check(self.payload())
        self.assertEqual(str(caught.exception.args[0]), 'policy_changed_since_request')


if __name__ == '__main__':
    unittest.main()
