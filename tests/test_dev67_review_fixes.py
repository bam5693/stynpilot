'''Dev67 review 6506a3e: local AI booking follows the real service, launch ceilings bind every argv, CPU caps fluid.'''
import contextlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from stynpilot import local_ai_containment, managed_activity, resource_plan, runner, runner_capacity, runtime_policy
from stynpilot.broker import executor, ollama_runtime

RYZEN = {'cpus': 24, 'memory_total_mb': 31800, 'root_free_mb': 800000}
EXE = str(ollama_runtime.RUNTIME_ROOT / ('a' * 64) / 'bin' / 'ollama')


class LocalAIBookingTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        os.chmod(self.dir, 0o700)
        self.state = {'active': 'inactive', 'measured': 'MemoryMax=%d\nCPUQuotaPerSecUSec=4s\n' % (9 << 30)}
        self.started = []
        store = runtime_policy.PolicyStore(self.dir / 'runtime-policy.json')
        self.store = store

        @contextlib.contextmanager
        def tx():
            yield None
        self.stub = SimpleNamespace(dir=self.dir, owner_uid=1000, runs=SimpleNamespace(_tx=tx), _runtime_root=None,
                                    resource_facts=lambda: dict(RYZEN), policy_store=lambda: store,
                                    _runtime_identity=lambda: None,
                                    _local_ai_measured=executor.Executor._local_ai_measured,
                                    _local_ai_stopped=executor.Executor._local_ai_stopped)
        self.book = resource_plan.ledger_for(self.dir / 'runtime-policy.json')

        def systemctl(uid, argv, launch=False, **_):
            if self.state.get('broken'):
                raise managed_activity.ActivityError('local_ai_containment_unverified')
            if argv == ollama_runtime.SHOW:
                return 'LoadState=loaded\nActiveState=%s\n' % self.state['active']
            if '--property=MainPID' in argv:
                idle = self.state['active'] in ('inactive', 'failed') and not self.state.get('orphan')
                return 'MainPID=%s\n' % ('0' if idle else '4242')
            return self.state['measured']
        def start(policy, **kwargs):
            self.started.append(kwargs['limits'])
            if self.state.get('fail'):
                self.state['active'] = self.state.get('after', 'inactive')
                raise managed_activity.ActivityError('local_ai_runtime_start_failed')
            self.state['active'] = 'active'
            return {'started': True}
        for target, name, value in ((local_ai_containment, 'owner_systemctl', systemctl),
                                    (ollama_runtime, 'start', start),
                                    (ollama_runtime, 'read_policy', lambda d: {'tree_sha256': 'x'}),
                                    (executor.automation_policy, 'current', lambda db: {'paused': False}),
                                    (managed_activity, 'held', lambda d: False)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_start(self):
        return executor.Executor._runtime_start(self.stub)

    def held(self):
        return [(r['cpus'], r['memory_mb']) for r in self.book.view()['reservations'] if r['family'] == 'local_ai']

    def test_new_launch_books_policy_limits_all_or_nothing(self):
        self.run_start()
        self.assertEqual(self.held(), [(4, 9216)])
        self.assertEqual(len(self.started), 1)

    def test_running_service_keeps_its_admitted_booking_when_policy_shrinks(self):
        self.run_start()
        self.store.apply({'local_ai.memory_mb': 4096}, actor='claude', expected_version=0)
        self.run_start()                                                    # already running: reported, not rebooked
        self.assertEqual(self.held(), [(4, 9216)])

    def test_restart_survivor_is_adopted_with_measured_or_ceiling_limits(self):
        self.state['active'] = 'active'
        self.state['measured'] = 'MemoryMax=%d\nCPUQuotaPerSecUSec=6s\n' % (12 << 30)
        self.run_start()
        self.assertEqual(self.held(), [(6, 12288)])
        self.book.release('local_ai', 'ollama')
        self.state['measured'] = 'MemoryMax=infinity\nCPUQuotaPerSecUSec=infinity\n'
        self.run_start()
        self.assertEqual(self.held(), [(24, 31800)])                        # unknown/unbounded: the whole machine

    def test_budget_full_refuses_a_new_launch_and_launches_nothing(self):
        self.book.reserve('lab', 'big', cpus=2, memory_mb=25000, f=RYZEN)
        with self.assertRaises(managed_activity.ActivityError) as caught:
            self.run_start()
        self.assertEqual(caught.exception.args[0], 'local_ai_host_memory_budget_full')
        self.assertEqual((self.started, self.held()), ([], []))

    def test_failed_start_releases_only_when_proven_stopped(self):
        self.state.update(fail=True, after='inactive')
        with self.assertRaises(managed_activity.ActivityError):
            self.run_start()
        self.assertEqual(self.held(), [])
        self.state.update(fail=True, after='activating')                    # unknown outcome: keep the booking
        self.state['active'] = 'inactive'
        with self.assertRaises(managed_activity.ActivityError):
            self.run_start()
        self.assertEqual(self.held(), [(4, 9216)])


class StartupReconciliationTests(LocalAIBookingTests):
    """Review 18c5208: survivors are booked before ANY admission, independent of approval, pause or a start request."""
    def setUp(self):
        super().setUp()
        self.stub._reconcile_local_ai = lambda: executor.Executor._reconcile_local_ai(self.stub)
        self.stub._local_ai_stopped = executor.Executor._local_ai_stopped
        self.book.set_probe(self.stub._reconcile_local_ai)

    def test_survivor_booked_before_the_first_runner_or_lab_admission(self):
        self.state['active'] = 'active'                                     # revoked or paused: no start request
        with patch.object(ollama_runtime, 'read_policy', lambda d: None):
            self.book.reserve('runner', 'job1', cpus=2, memory_mb=2048, f=RYZEN)
        self.assertEqual(self.held(), [(4, 9216)])                          # measured from the unit
        with self.assertRaises(resource_plan.LedgerError):
            self.book.reserve('lab', 'big', cpus=2, memory_mb=21000, f=RYZEN)

    def test_unknown_state_or_size_keeps_admission_shut_until_known(self):
        self.state['broken'] = True
        for _ in range(2):
            with self.assertRaises(resource_plan.LedgerError) as caught:
                self.book.reserve('runner', 'job1', cpus=2, memory_mb=2048, f=RYZEN)
            self.assertEqual(caught.exception.code, 'local_ai_state_unverified')
        self.state.update(broken=False, active='inactive', orphan=True)    # inactive but a process remains
        with self.assertRaises(resource_plan.LedgerError):
            self.book.reserve('runner', 'job1', cpus=2, memory_mb=2048, f=RYZEN)
        self.state['orphan'] = False
        self.book.reserve('runner', 'job1', cpus=2, memory_mb=2048, f=RYZEN)   # proven stopped: admission opens
        self.assertEqual(self.held(), [])
        self.stub.resource_facts = lambda: {}
        self.assertIsNone(executor.Executor._local_ai_measured(lambda argv: 'MemoryMax=infinity\n', {}))

    def test_first_admission_and_local_ai_start_cannot_deadlock(self):
        """Review 52b7225: a runner admission holding the probe lock while a local AI start begins must not deadlock."""
        import threading
        import time
        real = self.stub._reconcile_local_ai
        entered = threading.Event()
        def slow_probe():
            entered.set()
            time.sleep(0.2)                                  # the start below takes its locks meanwhile
            return real()
        self.book.set_probe(slow_probe)
        done, errors = [], []
        def admit():
            try:
                self.book.reserve('runner', 'job1', cpus=2, memory_mb=2048, f=RYZEN)
                done.append('admit')
            except Exception as error:                                      # noqa: BLE001
                errors.append(error)
        def start():
            entered.wait(2)
            try:
                self.run_start()
                done.append('start')
            except Exception as error:                                      # noqa: BLE001
                errors.append(error)
        threads = [threading.Thread(target=admit, daemon=True), threading.Thread(target=start, daemon=True)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertFalse(any(thread.is_alive() for thread in threads), 'deadlock')
        self.assertEqual((sorted(done), errors), (['admit', 'start'], []))
        self.assertEqual(self.held(), [(4, 9216)])

    def test_concurrent_starts_book_once(self):
        import threading
        errors = []
        def go():
            try:
                self.run_start()
            except Exception as error:                                      # noqa: BLE001
                errors.append(error)
        threads = [threading.Thread(target=go) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual((errors, self.held(), len(self.started)), ([], [(4, 9216)], 4))


class LaunchCeilingTests(unittest.TestCase):
    def test_reviewed_fixed_argv_is_bound_by_ceilings_too(self):
        legacy = ollama_runtime.start_argv(EXE)
        self.assertTrue(ollama_runtime.launch_allowed(legacy, ceilings=resource_plan.local_ai_ceilings({})))
        small = {'memory': 6144 << 20, 'high': 6144 << 20, 'cpu': 4, 'tasks': 128}     # an 8 GB machine
        self.assertFalse(ollama_runtime.launch_allowed(legacy, ceilings=small))
        few = {'memory': 30000 << 20, 'high': 30000 << 20, 'cpu': 2, 'tasks': 128}     # a 2-core machine
        self.assertFalse(ollama_runtime.launch_allowed(legacy, ceilings=few))


class FluidCpuTests(unittest.TestCase):
    def test_one_job_core_cap_comes_from_policy(self):
        idle = {'cpus': 24, 'load1': 0.0}
        self.assertEqual(runner_capacity.cpu_quota(idle, [], 'pytest'), 400)                 # reviewed default
        self.assertEqual(runner_capacity.cpu_quota(idle, [], 'pytest', max_cores=10), 1000)
        self.assertEqual(runner_capacity.cpu_quota(idle, [], 'git-status', max_cores=10), 200)  # light jobs: 2
        self.assertEqual(runner_capacity.cpu_quota(idle, [], 'pytest', max_cores=99), 400)    # bad => default
        busy = {'cpus': 24, 'load1': 18.0}
        self.assertEqual(runner_capacity.cpu_quota(busy, [], 'pytest', max_cores=12), 400)    # only spare CPU
        self.assertEqual(runner_capacity.cpu_quota(idle, [1000, 1000], 'pytest', max_cores=8), 200)

    def test_unit_accepts_whole_cores_up_to_32(self):
        base = dict(seconds=60, memory_mb=1024, tasks=64)
        cmd = runner.unit_command('a' * 32, ['/usr/bin/true'], '/home/o/w', **base, cpu_quota=1200)
        self.assertTrue(any(part.endswith('CPUQuota=1200%') for part in cmd))
        for bad in (0, 150, 3300, '400'):
            with self.assertRaises(runner.RunnerError):
                runner.unit_command('a' * 32, ['/usr/bin/true'], '/home/o/w', **base, cpu_quota=bad)

    def test_concurrency_tunables(self):
        reg = runtime_policy.REGISTRY
        self.assertEqual((reg['runner.provisioned_slots'].default, reg['runner.provisioned_slots'].hard), (6, (2, 16)))
        self.assertEqual(reg['runner.max_slots'].envelope, (1, 12))
        self.assertEqual((reg['runner.max_job_cores'].default, reg['runner.max_job_cores'].hard), (4, (1, 32)))


if __name__ == '__main__':
    unittest.main()
