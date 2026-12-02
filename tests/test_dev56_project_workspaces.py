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
        for name in ("deckplay-hq-dev-bad", "stynpilot-dev-bad"):
            with self.subTest(name=name):
                self.assertTrue(repo_git.reserved_checkout(name))
                self.assertIsNone(pw.project_for(name))
                self.assertFalse(pw.owned_by(name, "chatgpt-connector"))
                self.assertFalse(repo_git.checkout_allowed(name, "chatgpt-connector"))
        name = pw.private_name("future", "chatgpt-connector")
        self.assertTrue(repo_git.reserved_checkout(name))
        self.assertEqual(pw.project_for(name), "future")
        self.assertTrue(pw.owned_by(name, "chatgpt-connector"))
        self.assertFalse(repo_git.checkout_allowed(name, "chatgpt-connector"))
        # Dev56 (Claude): a generic project gets a local-only Git marker, never a URL or a built-in origin.
        self.assertEqual(repo_git.local_origin(name), "stynpilot-local:future")
        self.assertNotIn(repo_git.local_origin(name), repo_git.LOCAL_ORIGINS.values())
        for invalid in ("../future", "a-dev-b", "", "a" * 12):
            with self.assertRaisesRegex(ValueError, "private_project_name_invalid"):
                pw.private_name(invalid, "chatgpt-connector")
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


class FutureGrantTests(unittest.TestCase):
    def test_unregistered_project_is_not_authorized_by_name(self):
        import tempfile
        from stynpilot.broker.project_grants import Book, ZERO
        with tempfile.TemporaryDirectory() as tmp:
            book = Book(tmp)
            name = pw.private_name("future", "chatgpt-connector")
            self.assertEqual(book.read("future")["revision"], ZERO)
            self.assertFalse(book.permits("future", "chatgpt-connector"))
            self.assertIsNone(book.owner(name))

    def test_grant_book_rejects_invalid_projects_and_duplicate_clients(self):
        from stynpilot.broker.project_grants import GrantError, validate
        for project in ("stynpilot", "deckplay-hq", "../other", "a-dev-b"):
            with self.assertRaisesRegex(GrantError, "project_name_invalid"):
                validate(project, ["chatgpt-connector"])
        with self.assertRaisesRegex(GrantError, "project_clients_invalid"):
            validate("future", ["chatgpt-connector", "chatgpt-connector"])
        validate("future", ["chatgpt-connector", "claude-connector"])


    def test_group_grant_persistence_revision_and_revocation(self):
        import tempfile
        from pathlib import Path
        from stynpilot.broker.project_grants import Book, GrantError, ZERO
        with tempfile.TemporaryDirectory() as tmp:
            book = Book(tmp)
            project = "future"
            alice, bob = "chatgpt-connector", "claude-connector"
            first = book.replace(project, [alice, bob], ZERO)
            self.assertNotEqual(first["revision"], ZERO)
            reopened = Book(tmp)
            self.assertEqual(reopened.read(project), first)
            self.assertEqual(reopened.owner(pw.private_name(project, alice)), alice)
            self.assertEqual(reopened.owner(pw.private_name(project, bob)), bob)
            self.assertFalse(reopened.permits("other", alice))
            self.assertIsNone(reopened.owner(pw.private_name("other", alice)))
            with self.assertRaisesRegex(GrantError, "project_grant_changed"):
                reopened.replace(project, [alice], ZERO)
            self.assertEqual(reopened.read(project), first)
            second = reopened.replace(project, [bob], first["revision"])
            self.assertNotEqual(second["revision"], first["revision"])
            self.assertFalse(reopened.permits(project, alice))
            self.assertIsNone(reopened.owner(pw.private_name(project, alice)))
            self.assertTrue(reopened.permits(project, bob))
            third = reopened.replace(project, [], second["revision"])
            self.assertEqual(third["clients"], [])
            self.assertFalse(Book(tmp).permits(project, bob))
            self.assertEqual(Book(tmp).read(project), third)
            path = Path(tmp) / "project-grant-future.json"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            path.chmod(0o644)
            self.assertFalse(Book(tmp).permits(project, bob))
            with self.assertRaisesRegex(GrantError, "project_grant_untrusted"):
                Book(tmp).read(project)

    def test_private_folder_grant_requires_matching_completion_marker(self):
        import json
        import sqlite3
        import tempfile
        import threading
        from pathlib import Path
        from stynpilot import vault
        from stynpilot.broker.jobs import JobRunner
        from stynpilot.broker.project_grants import ZERO
        with tempfile.TemporaryDirectory() as tmp:
            runner = JobRunner.__new__(JobRunner)
            runner.dir = Path(tmp)
            runner._lock = threading.RLock()
            runner._db = sqlite3.connect(":memory:")
            self.addCleanup(runner._db.close)
            runner._db.execute("create table workspaces(path text primary key)")
            project = "future"
            alice, bob = "chatgpt-connector", "claude-connector"
            name = pw.private_name(project, alice)
            path = str(runner.dir / name)
            runner._db.execute("insert into workspaces values (?)", (path,))
            self.assertFalse(runner.workspace_allowed(path, alice))
            grant = runner.project_grants().replace(project, [alice, bob], ZERO)
            self.assertFalse(runner.workspace_allowed(path, alice))
            marker = {"project": project, "client": bob, "workspace": name}
            vault._write_atomic(runner.dir, "generic-private-" + name + ".json", json.dumps(marker).encode())
            self.assertFalse(runner.workspace_allowed(path, alice))
            marker["client"] = alice
            vault._write_atomic(runner.dir, "generic-private-" + name + ".json", json.dumps(marker).encode())
            self.assertTrue(runner.workspace_allowed(path, alice))
            self.assertFalse(runner.workspace_allowed(path, bob))
            runner.project_grants().replace(project, [bob], grant["revision"])
            self.assertFalse(runner.workspace_allowed(path, alice))
            self.assertIsNone(runner.generic_private_owner(path))


    def test_unenrollment_removes_completion_record_not_project_files(self):
        import json
        import sqlite3
        import tempfile
        import threading
        from pathlib import Path
        from unittest.mock import Mock
        from stynpilot import vault
        from stynpilot.broker.jobs import JobRunner
        with tempfile.TemporaryDirectory() as tmp:
            runner = JobRunner.__new__(JobRunner)
            runner.dir = Path(tmp)
            runner._lock = threading.RLock()
            runner._ws_lock = threading.RLock()
            runner._db = sqlite3.connect(":memory:")
            self.addCleanup(runner._db.close)
            runner._db.execute("create table workspaces(path text primary key)")
            runner._db.execute("create table jobs(workspace text, state text)")
            runner._exclusion = Mock()
            runner._ask = Mock()
            client = "chatgpt-connector"
            name = pw.private_name("future", client)
            folder = runner.dir / name
            folder.mkdir()
            work = folder / "work.txt"
            work.write_text("preserve my work")
            marker = "generic-private-" + name + ".json"
            vault._write_atomic(runner.dir, marker, json.dumps(
                {"project": "future", "client": client, "workspace": name}).encode())
            runner._db.execute("insert into workspaces values (?)", (str(folder),))
            JobRunner.unenroll.__wrapped__(runner, str(folder))
            self.assertFalse((runner.dir / marker).exists())
            self.assertEqual(work.read_text(), "preserve my work")
            self.assertFalse(runner._db.execute("select 1 from workspaces").fetchone())
            runner._ask.assert_called_once_with("unenroll", name=name)
