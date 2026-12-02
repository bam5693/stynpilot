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
        self.assertIsNone(repo_git.local_origin(name))

    def test_ordinary_workspace_unchanged(self):
        for name in ("app", "deckplay-hq", "stynpilot", "dev-tools"):
            self.assertFalse(repo_git.reserved_checkout(name))
            self.assertIsNone(pw.project_for(name))
