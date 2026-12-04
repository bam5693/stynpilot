'''Dev67: runtime policy (GREEN inside the envelope, YELLOW to widen it, BLACK hard bounds) and the shared resource plan.'''
import json
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import resource_plan, runtime_policy as rp
from stynpilot.runtime_policy import AUTO, PolicyError, PolicyStore

RYZEN = {'cpus': 24, 'memory_total_mb': 31800, 'memory_available_mb': 28900, 'root_free_mb': 800000,
         'load1': 0.4, 'memory_pressure_avg10': 0.0, 'io_pressure_avg10': 0.0}
OLD_16GB = dict(RYZEN, memory_total_mb=15800, memory_available_mb=12000)


class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        Clock.now += 1
        return Clock.now


class PolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chmod(tmp.name, 0o700)
        self.path = Path(tmp.name) / 'policy.json'
        self.store = PolicyStore(self.path, clock=Clock())

    def denied(self, code, fn, *args, **kwargs):
        with self.assertRaises(PolicyError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_auto_values_follow_hardware_upgrades_without_any_setting_change(self):
        before = self.store.effective('lab.guest_memory_mb', OLD_16GB)
        after = self.store.effective('lab.guest_memory_mb', RYZEN)
        self.assertEqual((before, after), (5120, 10496))
        self.assertEqual(self.store.effective('runner.max_slots', RYZEN), 8)          # clamped to the envelope
        item = [s for s in self.store.describe(RYZEN)['settings'] if s['key'] == 'runner.max_slots'][0]
        self.assertEqual(item['reason'], 'auto_from_hardware+clamped_to_envelope')
        self.assertEqual(self.store.effective('lab.guest_memory_mb'), 3072)         # unknown facts: safe fallback

    def test_green_change_inside_envelope_is_atomic_versioned_and_audited(self):
        result = self.store.apply({'runner.max_slots': 4, 'telemetry.interval_seconds': 10},
                                  actor='claude', expected_version=0, reason='quieter sampling', facts=RYZEN)
        self.assertEqual(result['version'], 1)
        self.assertEqual(self.store.effective('runner.max_slots', RYZEN), 4)
        self.assertEqual(self.store.effective('telemetry.interval_seconds'), 10.0)
        entry = self.store.history()['history'][-1]
        self.assertEqual((entry['actor'], entry['kind'], entry['reason']), ('claude', 'apply', 'quieter sampling'))
        self.assertEqual(oct(self.path.stat().st_mode & 0o777), '0o600')
        self.denied('policy_changed_since_read', self.store.apply, {'runner.max_slots': 3}, actor='claude',
                    expected_version=0)

    def test_outside_envelope_needs_the_owner_and_nothing_changes(self):
        error = self.denied('change_refused', self.store.apply, {'runner.max_slots': 12, 'runner.cores_per_job': 1},
                            actor='claude', expected_version=0)
        self.assertEqual(error.detail['needs_owner_approval'][0]['key'], 'runner.max_slots')
        self.assertEqual(self.store.describe()['version'], 0)                        # all or nothing
        self.assertEqual(self.store.effective('runner.cores_per_job'), 2)
        preview = self.store.preview({'runner.max_slots': 12})
        self.assertFalse(preview['would_apply'])
        self.assertTrue(preview['changed_nothing'])

    def test_hard_bounds_are_invariants_even_for_the_owner(self):
        error = self.denied('change_refused', self.store.apply, {'connection.retry_total_seconds': 301},
                            actor='claude', expected_version=0)
        self.assertEqual(error.detail['refused'][0]['code'], 'outside_safety_invariant')
        self.denied('outside_safety_invariant', self.store.set_envelope,
                    {'connection.retry_total_seconds': [30, 600]}, approval='ab' * 8, expected_version=0)
        self.denied('owner_approval_required', self.store.set_envelope, {'runner.max_slots': [1, 12]},
                    approval='', expected_version=0)

    def test_owner_envelope_expansion_then_green_use_and_clamp_on_narrowing(self):
        self.store.set_envelope({'runner.max_slots': [1, 12]}, approval='cd' * 8, expected_version=0,
                                reason='32 GB upgrade')
        self.assertEqual(self.store.effective('runner.max_slots', RYZEN), 11)
        self.store.apply({'runner.max_slots': 12}, actor='claude', expected_version=1, facts=RYZEN)
        self.store.set_envelope({'runner.max_slots': [1, 6]}, approval='ef' * 8, expected_version=2)
        item = [s for s in self.store.describe(RYZEN)['settings'] if s['key'] == 'runner.max_slots'][0]
        self.assertEqual((item['configured'], item['effective']), (12, 6))
        self.assertIn('clamped_to_envelope', item['reason'])
        self.assertEqual(self.store.history()['history'][-1]['actor'], 'owner:' + 'ef' * 8)

    def test_types_unknown_keys_and_auto_are_validated(self):
        result = self.store.preview({'runner.max_slots': '4', 'nope.key': 1, 'runner.cores_per_job': AUTO,
                                     'board.lease_seconds': 1.5})
        codes = sorted(r['code'] for r in result['refused'])
        self.assertEqual(codes, ['auto_not_supported', 'bad_type', 'bad_type', 'unknown_setting'])

    def test_reset_and_rollback(self):
        self.store.apply({'runner.cores_per_job': 3}, actor='claude', expected_version=0)
        self.store.apply({'runner.cores_per_job': 4, 'board.lease_seconds': 900}, actor='chatgpt', expected_version=1)
        self.store.rollback(1, actor='claude', expected_version=2)
        self.assertEqual((self.store.effective('runner.cores_per_job'), self.store.effective('board.lease_seconds')),
                         (3, 600))
        self.store.reset(['runner.cores_per_job'], actor='claude', expected_version=3)
        self.assertEqual(self.store.effective('runner.cores_per_job'), 2)
        self.assertNotIn('runner.cores_per_job', json.loads(self.path.read_text())['values'])
        self.denied('version_not_in_history', self.store.rollback, 99, actor='claude', expected_version=4)

    def test_damaged_or_unsafe_file_falls_back_to_safe_defaults_and_refuses_changes(self):
        self.path.write_text('{not json')
        os.chmod(self.path, 0o600)
        self.assertEqual(self.store.describe()['status'], 'policy_unreadable')
        self.assertEqual(self.store.effective('runner.cores_per_job'), 2)
        self.denied('policy_unreadable', self.store.apply, {'runner.cores_per_job': 3}, actor='claude',
                    expected_version=0)
        self.path.write_text(json.dumps({'schema': 1, 'version': 5, 'values': {'runner.cores_per_job': 4},
                                         'envelope': {}, 'history': []}))
        os.chmod(self.path, 0o644)
        self.assertEqual(self.store.describe()['status'], 'policy_file_not_private')
        self.assertEqual(self.store.effective('runner.cores_per_job'), 2)

    def test_registry_bounds_nest(self):
        for tunable in rp.REGISTRY.values():
            if tunable.kind in ('int', 'float'):
                self.assertTrue(tunable.hard[0] <= tunable.envelope[0] <= tunable.envelope[1] <= tunable.hard[1],
                                tunable.key)
        self.assertEqual(rp.REGISTRY['connection.retry_total_seconds'].hard[1], 300)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chmod(tmp.name, 0o700)
        self.store = PolicyStore(Path(tmp.name) / 'policy.json')
        self.ledger = resource_plan.Ledger(self.store, measure=lambda: dict(RYZEN))

    def test_families_share_one_budget_and_cannot_overcommit_together(self):
        budget = self.ledger.budget()
        self.assertEqual((budget['cpus'], budget['memory_mb']), (22, 31800 - 2048))      # capacity, not current use
        self.ledger.reserve('lab', 'guest1', cpus=8, memory_mb=11264)
        self.ledger.reserve('local_ai', 'model', cpus=4, memory_mb=8192)
        with self.assertRaises(resource_plan.LedgerError) as caught:
            self.ledger.reserve('runner', 'job1', cpus=2, memory_mb=11000)
        self.assertEqual(caught.exception.code, 'host_memory_budget_full')
        self.ledger.reserve('runner', 'job1', cpus=2, memory_mb=2048)
        with self.assertRaises(resource_plan.LedgerError) as caught:
            self.ledger.reserve('container', 'c1', cpus=9, memory_mb=256)
        self.assertEqual(caught.exception.code, 'host_cpu_budget_full')
        self.assertTrue(self.ledger.release('lab', 'guest1'))
        self.ledger.reserve('container', 'c1', cpus=8, memory_mb=256)
        self.assertEqual(self.ledger.view()['by_family']['container'], 1)

    def test_unknown_facts_or_low_disk_fail_closed(self):
        blind = resource_plan.Ledger(self.store, measure=lambda: {'cpus': 24})
        with self.assertRaises(resource_plan.LedgerError) as caught:
            blind.reserve('runner', 'j', cpus=1, memory_mb=1)
        self.assertEqual(caught.exception.code, 'host_resources_unreadable')
        full = resource_plan.Ledger(self.store, measure=lambda: dict(RYZEN, root_free_mb=100))
        with self.assertRaises(resource_plan.LedgerError) as caught:
            full.reserve('runner', 'j', cpus=1, memory_mb=1)
        self.assertEqual(caught.exception.code, 'host_disk_low')

    def test_lab_guest_profile_scales_with_hardware(self):
        big = resource_plan.lab_guest_profile(self.store, RYZEN)
        small = resource_plan.lab_guest_profile(self.store, OLD_16GB)
        self.assertEqual((big['memory_mb'], big['vcpus']), (10496, 8))
        self.assertEqual((small['memory_mb'], small['vcpus']), (5120, 8))
        self.assertEqual(big['unit_memory_max_mb'], 10496 + 1024)
        self.assertEqual(big['cpu_quota_percent'], 800)
        self.assertEqual(big['host_min_available_mb'], 10496 + 1024 + 2048)
        tiny = resource_plan.lab_guest_profile(self.store, {'cpus': 4, 'memory_total_mb': 8000})
        self.assertEqual(tiny['vcpus'], 2)

    def test_real_facts_are_well_formed_here(self):
        found = resource_plan.facts()
        self.assertGreaterEqual(found.get('cpus', 1), 1)
        try:
            with open('/proc/meminfo') as handle:
                readable = 'MemTotal' in handle.read()
        except OSError:
            readable = False
        if readable:                                  # the job sandbox may hide it: then facts simply omit memory
            self.assertIn('memory_total_mb', found)
        else:
            self.assertNotIn('memory_total_mb', found)


if __name__ == '__main__':
    unittest.main()
