"""Dev56: private namespaces never become ordinary public workspaces."""
import unittest

from stynpilot import project_workspaces as pw, repo_git


class ProjectIdentityTests(unittest.TestCase):
    def test_existing_stynpilot_name_unchanged(self):
        self.assertEqual(pw.private_name("stynpilot", "chatgpt-connector"), repo_git.checkout_name("chatgpt-connector"))

    def test_project_and_client_bindings_are_distinct(self):
        a = pw.private_name("stynpilot", "chatgpt-connector")
        b = pw.private_name("deckplay-hq", "chatgpt-connector")
        c = pw.private_name("deckplay-hq", "claude-connector")
        self.assertEqual(len({a, b, c}), 3)
        self.assertEqual(pw.project_for(b), "deckplay-hq")
        self.assertTrue(pw.owned_by(b, "chatgpt-connector"))
        self.assertFalse(pw.owned_by(b, "claude-connector"))
        self.assertFalse(pw.owned_by(b, None))

    def test_unknown_or_malformed_names_fail_closed(self):
        for name in ("deckplay-hq-dev-bad", "stynpilot-dev-bad", "future-dev-" + "a" * 32):
            with self.subTest(name=name):
                self.assertTrue(repo_git.reserved_checkout(name))
                self.assertIsNone(pw.project_for(name))
                self.assertFalse(pw.owned_by(name, "chatgpt-connector"))
                self.assertFalse(repo_git.checkout_allowed(name, "chatgpt-connector"))
        with self.assertRaisesRegex(ValueError, "private_project_not_registered"):
            pw.private_name("future", "chatgpt-connector")
        with self.assertRaisesRegex(ValueError, "checkout_client_invalid"):
            pw.private_name("deckplay-hq", "../client")

    def test_deckplay_identity_does_not_enable_legacy_stynpilot_routes(self):
        name = pw.private_name("deckplay-hq", "chatgpt-connector")
        self.assertTrue(repo_git.reserved_checkout(name))
        self.assertFalse(repo_git.checkout_allowed(name, "chatgpt-connector"))
        self.assertEqual(repo_git.local_origin(name), repo_git.DECKPLAY_ORIGIN)

    def test_ordinary_workspace_unchanged(self):
        for name in ("app", "deckplay-hq", "stynpilot", "dev-tools"):
            self.assertFalse(repo_git.reserved_checkout(name))
            self.assertIsNone(pw.project_for(name))

class PrivateGrantTests(unittest.TestCase):
    def test_private_copy_requires_completed_enrollment_and_current_project_grant(self):
        import json
        import sqlite3
        import tempfile
        import threading
        from pathlib import Path
        from unittest.mock import patch
        from stynpilot.broker.jobs import JobRunner

        with tempfile.TemporaryDirectory() as tmp:
            runner = JobRunner.__new__(JobRunner)
            runner.dir = Path(tmp)
            runner._lock = threading.RLock()
            runner._db = sqlite3.connect(":memory:")
            self.addCleanup(runner._db.close)
            runner._db.execute("create table workspaces(path text primary key)")
            owner, peer = "chatgpt-connector", "claude-connector"
            grants = [owner, peer]
            runner.workspace_authority = lambda: {"clients": grants}
            name = pw.private_name(pw.DECKPLAY, owner)
            path = str(Path(tmp) / name)
            marker = {"client": owner, "workspace": name, "snapshot_commit": "a" * 40}
            with patch("stynpilot.broker.jobs.vault._read_private", side_effect=FileNotFoundError):
                self.assertFalse(runner.workspace_allowed(path, owner))
            with patch("stynpilot.broker.jobs.vault._read_private", return_value=json.dumps(marker).encode()):
                self.assertFalse(runner.workspace_allowed(path, owner))
                runner._db.execute("insert into workspaces values (?)", (path,))
                self.assertTrue(runner.workspace_allowed(path, owner))
                self.assertFalse(runner.workspace_allowed(path, peer))
                grants.remove(owner)
                self.assertFalse(runner.workspace_allowed(path, owner))
                self.assertFalse(runner.deckplay_private_ready(path))
                grants.append(owner)
                runner._db.execute("delete from workspaces")
                self.assertFalse(runner.deckplay_private_ready(path))
