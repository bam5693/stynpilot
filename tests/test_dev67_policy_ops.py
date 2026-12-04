'''Dev67: runtime policy through the broker (executor calls) with GREEN-only changes and visible refusals.'''
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot import runtime_policy
from stynpilot.broker import executor, power
from stynpilot.server import capabilities


class ExecutorPolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chmod(tmp.name, 0o700)
        self.fake = SimpleNamespace(dir=Path(tmp.name))
        self.fake.policy_store = lambda: executor.Executor.policy_store(self.fake)

    def call(self, call, **args):
        return executor.Executor._policy_call(self.fake, call, args)

    def test_describe_apply_history_and_rollback(self):
        described = self.call('policy_describe', client='claude-client', category='runner')
        self.assertEqual({s['key'] for s in described['settings']}, {'runner.max_slots', 'runner.cores_per_job',
                                                                   'runner.time_scale_percent', 'runner.memory_scale_percent',
                                                                   'runner.provisioned_slots', 'runner.max_job_cores'})
        self.assertTrue(described['grants_no_permissions'])
        applied = self.call('policy_apply', client='claude-client', changes={'runner.cores_per_job': 3},
                            expected_version=0, reason='test')
        self.assertEqual(applied['version'], 1)
        history = self.call('policy_history', client='chatgpt-client', limit=10)
        self.assertEqual(history['history'][-1]['actor'], 'claude-client')
        self.call('policy_rollback', client='chatgpt-client', to_version=0, expected_version=1, reason='undo')
        store = runtime_policy.PolicyStore(self.fake.dir / 'runtime-policy.json')
        self.assertEqual(store.effective('runner.cores_per_job'), 2)

    def test_refusals_are_explained_and_change_nothing(self):
        refused = self.call('policy_apply', client='claude-client', changes={'runner.max_slots': 30},
                            expected_version=0, reason='')
        self.assertEqual((refused['ok'], refused['error'], refused['changed_nothing']), (False, 'change_refused', True))
        self.assertEqual(refused['detail']['needs_owner_approval'][0]['key'], 'runner.max_slots')
        preview = self.call('policy_preview', client='claude-client', changes={'connection.retry_total_seconds': 900})
        self.assertEqual(preview['refused'][0]['code'], 'outside_safety_invariant')
        with self.assertRaises(executor.ExecutionDenied):
            self.call('policy_apply', client='claude-client', changes={'runner.cores_per_job': 3})   # missing keys
        with self.assertRaises(executor.ExecutionDenied):
            self.call('policy_describe', client='bad client!', category='')

    def test_reads_are_allowed_during_a_planned_change_but_changes_are_not(self):
        self.assertTrue({'policy_describe', 'policy_preview', 'policy_history'} <= power.FENCED_CALLS)
        self.assertFalse({'policy_apply', 'policy_reset', 'policy_rollback'} & power.FENCED_CALLS)

    def test_inputs_are_strict(self):
        capabilities.PolicyApply(changes={'runner.cores_per_job': 3}, expected_version=0)
        for bad in ({'changes': {}, 'expected_version': 0}, {'changes': {'a.b': 1}, 'expected_version': -1},
                    {'changes': {'a.b': 1}, 'expected_version': 0, 'extra': 1}):
            with self.assertRaises(Exception):
                capabilities.PolicyApply(**bad)


if __name__ == '__main__':
    unittest.main()
