'''Dev67 pooled workspaces (bathroom rule) and board takeover: one holder, knock-and-claim, safe handoff.'''
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import board as board_mod, repo_git
from stynpilot.broker.jobs import JobError, JobRunner, LocalBackend
from stynpilot.server.clients import KINDS

A, B, STRANGER = 'claude-connector', 'chatgpt-connector', 'nobody'


def insert(db, table, **values):
    cols = [r[1:6] for r in db.execute('PRAGMA table_info(%s)' % table)]
    row = {}
    for name, kind, notnull, default, _ in cols:
        if name in values:
            row[name] = values[name]
        elif notnull and default is None:
            row[name] = 0 if 'INT' in (kind or '').upper() or 'REAL' in (kind or '').upper() else ''
    db.execute('insert into %s(%s) values(%s)' % (table, ','.join(row), ','.join('?' * len(row))), list(row.values()))


class WorkspacePoolTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        self.now = [100000.0]
        self.runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(self.runner._db.close)
        self.runner.clock = lambda: self.now[0]
        self.runner.projects_dir = str(root / 'projects')
        self.a_name, self.b_name = repo_git.checkout_name(A), repo_git.checkout_name(B)
        self.path = {n: os.path.join(self.runner.projects_dir, n) for n in (self.a_name, self.b_name, 'stynpilot')}
        for path in self.path.values():
            insert(self.runner._db, 'workspaces', path=path)

    def job(self, name, state='running', when=None):
        insert(self.runner._db, 'jobs', id=os.urandom(16).hex(), workspace=self.path[name], state=state,
               created=int(when if when is not None else self.now[0]))

    def test_unpooled_workspaces_keep_the_reviewed_per_name_rule(self):
        self.assertTrue(self.runner.workspace_allowed(self.path[self.a_name], A))
        self.assertFalse(self.runner.workspace_allowed(self.path[self.a_name], B))
        self.assertIsNone(self.runner.pool_holder(self.path[self.a_name]))

    def test_knock_enter_fence_and_return(self):
        a = self.path[self.a_name]
        self.job(self.a_name, state='done', when=self.now[0] - 60)              # A worked there a minute ago
        with self.assertRaises(JobError) as caught:
            self.runner.pool_claim(B, self.a_name)
        self.assertEqual(caught.exception.args[0], 'workspace_occupied')
        self.now[0] += 1800                                                      # quiet for a whole lease
        got = self.runner.pool_claim(B, self.a_name)
        self.assertEqual((got['state'], got['previous_holder']), ('yours', 'named-owner'))
        self.assertTrue(self.runner.workspace_allowed(a, B))
        self.assertFalse(self.runner.workspace_allowed(a, A))                    # the previous writer is fenced
        with self.assertRaises(JobError) as caught:
            self.runner.pool_claim(A, self.a_name)                               # occupied: nobody else enters
        self.assertEqual(caught.exception.args[0], 'workspace_occupied')
        self.runner.pool_checkpoint(B, self.a_name, 'a' * 40, ['src/x.py', 'src/x.py'])
        self.job(self.a_name)                                                    # B's job is running
        with self.assertRaises(JobError) as caught:
            self.runner.pool_release(B, self.a_name)
        self.assertEqual(caught.exception.args[0], 'workspace_busy_with_job')
        self.runner._db.execute("update jobs set state='done', quiesced=1")
        self.assertEqual(self.runner.pool_release(B, self.a_name)['state'], 'vacant')
        self.assertFalse(self.runner.workspace_allowed(a, B))
        back = self.runner.pool_claim(A, self.a_name)                            # the return handoff
        self.assertEqual(back['checkpoint']['dirty'], ['src/x.py'])
        self.assertTrue(self.runner.workspace_allowed(a, A))

    def test_lapsed_lease_is_vacant_only_without_running_jobs(self):
        self.runner.pool_claim(A, self.a_name)
        self.now[0] += 3600
        self.job(self.a_name)
        with self.assertRaises(JobError) as caught:
            self.runner.pool_claim(B, self.a_name)
        self.assertEqual(caught.exception.args[0], 'workspace_busy_with_job')
        self.runner._db.execute("update jobs set state='done', quiesced=1")
        self.assertEqual(self.runner.pool_claim(B, self.a_name)['previous_holder'], A)
        status = {w['workspace']: w for w in self.runner.pool_status(A)['workspaces']}
        self.assertEqual(status[self.a_name]['state'], 'occupied')

    def test_renewal_and_non_members(self):
        first = self.runner.pool_claim(A, self.a_name)
        self.now[0] += 100
        again = self.runner.pool_claim(A, self.a_name)
        self.assertTrue(again['renewed'])
        self.assertEqual(again['lease_id'], first['lease_id'])
        for code_call in ((STRANGER, self.a_name), (A, 'deckplay-hq'), (A, '../x'), (A, 'missing')):
            with self.assertRaises(JobError):
                self.runner.pool_claim(*code_call)
        self.assertEqual(self.runner.pool_status(STRANGER)['workspaces'], [])

    def test_legacy_shared_checkout_import_has_one_writer(self):
        shared = self.path['stynpilot']
        self.runner.pool_claim(A, 'stynpilot')
        self.assertTrue(self.runner.workspace_allowed(shared, A))
        self.assertFalse(self.runner.workspace_allowed(shared, B))

    def test_damaged_pool_file_lets_nobody_write_pooled_work(self):
        self.runner.pool_claim(A, self.a_name)
        (self.runner.dir / 'workspace-pool.json').write_text('{broken')
        self.assertEqual(self.runner.pool_holder(self.path[self.a_name]), '')
        self.assertFalse(self.runner.workspace_allowed(self.path[self.a_name], A))


class BoardTakeoverTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        self.now = [1000.0]
        self.board = board_mod.Board(root / 'board.sqlite3', clock=lambda: self.now[0])
        cloud = next(k for k in KINDS if k != board_mod.LOCAL_KIND)
        self.board.enroll_assistant(A, 'claude', cloud, ['stynpilot'])
        self.board.enroll_assistant(B, 'chatgpt', cloud, ['stynpilot'])
        self.task = self.board.create(A, 'stynpilot', 'Dev67 lane', assignee=A,
                                      claims=['path:src/stynpilot/resource_plan.py'])['task_id']

    def test_quiet_task_moves_with_claims_and_old_holder_is_fenced(self):
        with self.assertRaises(board_mod.Denied) as caught:
            self.board.takeover(B, self.task)
        self.assertEqual(caught.exception.code, 'task_recently_active')
        self.now[0] += 1801
        view = self.board.takeover(B, self.task, 'out of usage handoff')
        self.assertEqual((view['assignee'], view['claims']), ('chatgpt', ['path:src/stynpilot/resource_plan.py']))
        self.assertIsNone(self.board.path_claimed_by_other('stynpilot', 'src/stynpilot/resource_plan.py', B))
        self.assertIsNotNone(self.board.path_claimed_by_other('stynpilot', 'src/stynpilot/resource_plan.py', A))
        with self.assertRaises(board_mod.Denied):
            self.board.takeover(B, self.task)                                    # already yours
        self.now[0] += 1801
        self.assertEqual(self.board.takeover(A, self.task)['assignee'], 'claude')   # the return handoff

    def test_live_lease_and_reviews_are_refused(self):
        self.now[0] += 1801
        claimed = self.board.claim(A)
        self.assertEqual(claimed['task_id'], self.task)
        with self.assertRaises(board_mod.Denied) as caught:
            self.board.takeover(B, self.task)
        self.assertEqual(caught.exception.code, 'task_in_progress_wait_for_lease')


if __name__ == '__main__':
    unittest.main()
