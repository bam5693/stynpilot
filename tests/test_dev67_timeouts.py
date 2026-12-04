'''Dev67: job time/memory limits and the lab guest time limit are live policy (next job / next start).'''
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import resource_plan, runner, runtime_policy
from stynpilot.broker import jobs
from stynpilot.broker.jobs import JobRunner, LocalBackend


class RecipeScaleTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        self.runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(self.runner._db.close)
        self.store = runtime_policy.PolicyStore(Path(self.runner.dir) / 'runtime-policy.json')
        self.seen = []
        for name, value in (('require_ready', lambda: None), ('_workspace_ok', lambda ws: ws),
                            ('_start', lambda *a, **k: self.seen.append((a[3], a[4])) or {'job_id': 'x'})):
            patcher = patch.object(self.runner, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(jobs.runner, 'build_argv', lambda *a: ['/usr/bin/true'])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_default_is_the_reviewed_recipe_limits(self):
        self.runner.run('/w', 'pytest', [])
        limits, seconds = self.seen[-1]
        recipe = runner.RECIPES['pytest']
        self.assertEqual((limits['seconds'], limits['memory_mb'], seconds), (recipe.seconds, recipe.memory_mb, recipe.seconds))

    def test_policy_scales_the_next_job(self):
        self.store.apply({'runner.time_scale_percent': 200, 'runner.memory_scale_percent': 150}, actor='claude',
                         expected_version=0)
        self.runner.run('/w', 'pytest', [])
        limits, seconds = self.seen[-1]
        recipe = runner.RECIPES['pytest']
        self.assertEqual((limits['seconds'], seconds), (recipe.seconds * 2, recipe.seconds * 2))
        self.assertEqual(limits['memory_mb'], recipe.memory_mb * 3 // 2)

    def test_outside_the_envelope_is_refused_not_applied(self):
        with self.assertRaises(runtime_policy.PolicyError):
            self.store.apply({'runner.time_scale_percent': 900}, actor='claude', expected_version=0)
        self.runner.run('/w', 'pytest', [])
        self.assertEqual(self.seen[-1][1], runner.RECIPES['pytest'].seconds)

    def test_registered_bounds(self):
        for key, hard in (('runner.time_scale_percent', (25, 1000)), ('runner.memory_scale_percent', (50, 800)),
                          ('lab.guest_seconds', (600, 14400))):
            self.assertEqual(runtime_policy.REGISTRY[key].hard, hard)


if __name__ == '__main__':
    unittest.main()
