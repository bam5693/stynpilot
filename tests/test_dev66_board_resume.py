'''Dev66: ordinary pauses between conversations never block a task permanently.

A cloud assistant's lapsed lease returns its task to the queue (progress, note and claims kept) without counting an
attempt. Tasks already blocked by the old two-attempt rule are recovered with ``resume``: only by the assignee, the
creator or a coordinator, never after revocation, never for local workers, with duplicate/conflict checks re-run.
Simulated only: temporary SQLite files and a controlled clock.
'''
import sqlite3
import tempfile
import unittest
from pathlib import Path

from stynpilot import board as cc
from stynpilot.board import Board, Denied

PROJECT = 'stynpilot'


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


class ResumeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.clock, self.path = Clock(), Path(tmp.name) / 'board.sqlite'
        self.board = Board(self.path, clock=self.clock)
        self.board.enroll_assistant('chatgpt-client', 'chatgpt', 'chatgpt', ['stynpilot', 'deckplay'], can_assign=True)
        self.board.enroll_assistant('claude-client', 'claude', 'claude', ['stynpilot'])
        self.board.enroll_assistant('other-client', 'other', 'claude', ['stynpilot'])
        self.board.enroll_assistant('local-client', 'ollama', 'local', ['deckplay'])

    def denied(self, code, fn, *args, **kwargs):
        with self.assertRaises(Denied) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def tick(self, seconds=cc.LEASE_SECONDS + 1):
        self.clock.now += seconds

    def task(self, task_id, who='chatgpt-client', project=PROJECT):
        rows = self.board.list_tasks(who, project)
        return [r for r in rows if r['task_id'] == task_id][0]

    def legacy_block(self, title='Performance monitoring', claims=('path:src/perf',), last=('system', 'lease_expired',
                                                                                              'blocked')):
        '''A task blocked by the pre-Dev66 rule: claimed twice, progress 75, then the old sweep blocked it.'''
        made = self.board.create('chatgpt-client', 'stynpilot', title, claims=list(claims))
        lease = self.board.claim('chatgpt-client')
        self.board.progress('chatgpt-client', made['task_id'], lease['lease_id'], 75, 'lifecycle tests remain')
        db = sqlite3.connect(self.path)
        with db:
            db.execute('UPDATE tasks SET state=?,attempts=2,lease_id=NULL,lease_deadline=NULL,'
                       'blocked_reason=NULL WHERE task_id=?', ('blocked', made['task_id']))
            db.execute('INSERT INTO events(ts,actor,event,task_id,detail) VALUES(?,?,?,?,?)',
                       (self.clock(), *last[:2], made['task_id'], last[2]))
        db.close()
        self.tick(61)
        return made['task_id'], lease['lease_id']

    def test_assignee_recovers_a_legacy_block_keeping_progress_history_and_fencing(self):
        task_id, stale = self.legacy_block()
        self.assertEqual(self.task(task_id)['blocked_reason'], 'lease_expired')
        resumed = self.board.resume('chatgpt-client', task_id)
        self.assertEqual((resumed['state'], resumed['progress'], resumed['note'], resumed['attempts']),
                         ('queued', 75, 'lifecycle tests remain', 2))
        claimed = self.board.claim('chatgpt-client')
        self.assertEqual((claimed['task_id'], claimed['attempts']), (task_id, 2))   # not a new attempt
        self.denied('lease_lost', self.board.progress, 'chatgpt-client', task_id, stale, 80)
        events = [e['event'] for e in reversed(self.board.audit()) if e['task_id'] == task_id]
        self.assertEqual(events[:3], ['create', 'claim', 'progress'])                # history preserved
        self.assertIn('resume_authorized', events)
        self.assertEqual(events[-1], 'resume')
        self.denied('task_not_blocked', self.board.resume, 'chatgpt-client', task_id)

    def test_only_assignee_creator_or_coordinator_and_only_coordinators_reassign(self):
        made = self.board.create('chatgpt-client', 'stynpilot', 'Handed over', assignee='claude-client')
        claimed = self.board.claim('claude-client')
        db = sqlite3.connect(self.path)
        with db:
            db.execute('UPDATE tasks SET state=?,attempts=2,lease_id=NULL WHERE task_id=?', ('blocked', made['task_id']))
            db.execute('INSERT INTO events(ts,actor,event,task_id,detail) VALUES(?,?,?,?,?)',
                       (self.clock(), 'system', 'lease_expired', made['task_id'], 'blocked'))
        db.close()
        self.denied('not_allowed_to_resume', self.board.resume, 'other-client', made['task_id'])
        self.denied('not_allowed_to_assign', self.board.resume, 'claude-client', made['task_id'],
                    assignee='other-client')
        moved = self.board.resume('chatgpt-client', made['task_id'], 'takeover', assignee='other-client')
        self.assertEqual((moved['assignee'], moved['note']), ('other', 'takeover'))
        self.assertIsNone(self.board.claim('claude-client'))
        self.assertEqual(self.board.claim('other-client')['task_id'], made['task_id'])
        self.denied('unknown_task', self.board.progress, 'claude-client', made['task_id'], claimed['lease_id'], 5)

    def test_revocation_and_unknown_blocks_stay_with_the_owner(self):
        made = self.board.create('chatgpt-client', 'stynpilot', 'Revoked work', assignee='claude-client')
        self.board.claim('claude-client')
        self.tick()
        self.assertTrue(self.task(made['task_id'])['resumable'])                     # paused, not blocked
        self.board.revoke_assistant('claude-client')
        self.assertEqual(self.task(made['task_id'])['blocked_reason'], 'revoked')
        self.denied('unknown_or_revoked', self.board.resume, 'claude-client', made['task_id'])
        self.board.reinstate_assistant('claude-client')
        self.denied('not_resumable_ask_owner', self.board.resume, 'claude-client', made['task_id'])
        self.denied('not_resumable_ask_owner', self.board.resume, 'chatgpt-client', made['task_id'])
        unknown, _ = self.legacy_block(title='Odd', claims=(), last=('chatgpt-client', 'progress', '75'))
        self.assertEqual(self.task(unknown)['blocked_reason'], 'unknown')
        self.denied('not_resumable_ask_owner', self.board.resume, 'chatgpt-client', unknown)

    def test_resume_rechecks_duplicates_and_claim_conflicts(self):
        task_id, _ = self.legacy_block()
        twin = self.board.create('chatgpt-client', 'stynpilot', 'Performance monitoring', assignee='claude-client')
        self.denied('duplicate_work', self.board.resume, 'chatgpt-client', task_id)
        self.board.withdraw('chatgpt-client', twin['task_id'])
        self.board.create('chatgpt-client', 'stynpilot', 'Overlap', assignee='claude-client',
                          claims=['path:src/perf/gate.py'])
        self.denied('conflict', self.board.resume, 'chatgpt-client', task_id)

    def test_local_workers_keep_the_bounded_retry_and_cannot_be_resumed(self):
        made = self.board.create('chatgpt-client', 'deckplay', 'Local job', assignee='local-client')
        for _ in range(cc.MAX_ATTEMPTS):
            self.assertEqual(self.board.claim('local-client')['task_id'], made['task_id'])
            self.tick()
        listed = self.task(made['task_id'], project='deckplay')
        self.assertEqual((listed['state'], listed['blocked_reason']), ('blocked', 'local_retries_exhausted'))
        self.denied('not_resumable_ask_owner', self.board.resume, 'chatgpt-client', made['task_id'])

    def test_paused_claims_still_protect_the_work(self):
        self.board.create('chatgpt-client', 'stynpilot', 'Mine', assignee='claude-client', claims=['path:src/a'])
        self.board.claim('claude-client')
        self.tick(30 * 86400)                                                         # a long pause
        self.denied('conflict', self.board.create, 'chatgpt-client', 'stynpilot', 'Other',
                    assignee='other-client', claims=['path:src/a/b.py'])
        self.assertEqual(self.board.claim('claude-client')['attempts'], 1)


    def block_for(self, client, title):
        made = self.board.create('chatgpt-client', 'stynpilot', title, assignee=client)
        self.board.claim(client)
        db = sqlite3.connect(self.path)
        with db:
            db.execute('UPDATE tasks SET state=?,attempts=2,lease_id=NULL WHERE task_id=?', ('blocked', made['task_id']))
            db.execute('INSERT INTO events(ts,actor,event,task_id,detail) VALUES(?,?,?,?,?)',
                       (self.clock(), 'system', 'lease_expired', made['task_id'], 'blocked'))
        db.close()
        return made['task_id']

    def test_revocation_also_covers_tasks_already_blocked_by_a_pause(self):
        task_id = self.block_for('claude-client', 'Paused then revoked')
        self.assertEqual(self.task(task_id)['blocked_reason'], 'lease_expired')
        self.board.revoke_assistant('claude-client')
        self.assertEqual(self.task(task_id)['blocked_reason'], 'revoked')
        # Not even a coordinator may hand it to someone else, before or after reinstatement.
        self.denied('not_resumable_ask_owner', self.board.resume, 'chatgpt-client', task_id, assignee='other-client')
        self.board.reinstate_assistant('claude-client')
        self.denied('not_resumable_ask_owner', self.board.resume, 'chatgpt-client', task_id, assignee='other-client')
        self.denied('not_resumable_ask_owner', self.board.resume, 'claude-client', task_id)

    def test_a_revoked_original_assignee_blocks_reassignment_even_without_a_recorded_reason(self):
        task_id = self.block_for('claude-client', 'Original revoked')
        db = sqlite3.connect(self.path)
        with db:
            db.execute('UPDATE assistants SET enabled=0 WHERE client_id=?', ('claude-client',))
        db.close()
        self.denied('not_resumable_ask_owner', self.board.resume, 'chatgpt-client', task_id, assignee='other-client')


if __name__ == '__main__':
    unittest.main()
