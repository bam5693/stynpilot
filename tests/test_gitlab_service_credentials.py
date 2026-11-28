"""Passkey service-account slots remain scoped through replacement and revocation."""

from datetime import date
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from stynpilot.broker import gitlab_service as service, repository_auth as auth
from stynpilot.repo_git import WorkspaceError


INTAKE = "glpat-fixture-intake-token-0000"
ROTATED = "glpat-fixture-intake-token-0001"
PUBLISHER = "glpat-fixture-publisher-token-0000"
EXPIRY = date(2026, 1, 12)
NOW = 1768003200


class ServiceCredentialTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.now = NOW
        self.blocked = set()
        self.tokens = {INTAKE: ("intake", 1), ROTATED: ("intake", 2), PUBLISHER: ("publisher", 3)}
        self.metadata_override = {}
        self.extra_project = False
        self.probe = Mock(return_value={"readable": True})
        self.auth = self.reopen()

    def reopen(self):
        return auth.Store(self.root, {}, service_provider=service.GitLabService(self.http),
                          service_probe=self.probe, clock=lambda: self.now)

    def http(self, path, token, method):
        purpose, ident = self.tokens[token]
        _, principal, scope, role = service.ACCOUNTS[purpose]
        if method == "DELETE":
            self.assertEqual(path, service.SELF)
            self.blocked.add(token)
            return True
        if token in self.blocked:
            raise WorkspaceError("repository_service_verification_unavailable")
        if path == service.SELF:
            return {**{"id": ident, "user_id": principal, "scopes": [scope], "active": True,
                       "revoked": False, "expires_at": EXPIRY.isoformat()}, **self.metadata_override}
        self.assertEqual(path, service.ASSOCIATIONS)
        projects = [{"id": service.PROJECT, "web_url": service.ORIGIN.removesuffix(".git"),
                     "visibility": "private", "access_levels": {"project_access_level": role, "group_access_level": None}}]
        if self.extra_project:
            projects.append({"id": 123})
        return {"groups": [], "projects": projects}

    def install(self, purpose, token):
        return self.auth.change_service(purpose, self.auth.service_status(purpose)["generation"], token=token)

    def grant(self, request="a" * 64):
        return self.auth.apply("repository_authorize", "assistant", service.REPOSITORY, ["read", "fetch"], 1, request)

    def test_both_slots_use_exact_project_and_legacy_oauth_stays_separate(self):
        self.assertTrue(self.install("publisher", PUBLISHER)["configured"])
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_service_credential_unavailable"):
            self.grant()
        self.assertTrue(self.install("intake", INTAKE)["configured"])
        self.assertEqual(self.grant()["state"], "done")
        self.auth = self.reopen()
        self.assertTrue(self.auth.service_status("publisher")["configured"])
        self.assertEqual(self.auth.probe("assistant", service.REPOSITORY), {"readable": True})
        self.assertEqual(self.probe.call_args.args, (("gitlab", service.ORIGIN), ("oauth2", INTAKE)))
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.auth.begin_fetch("another", service.REPOSITORY, seconds=360)
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_operation_not_supported"):
            self.auth.use("assistant", service.REPOSITORY, "push", Mock())
        self.assertNotIn(INTAKE, repr(self.auth.status("assistant")))
        self.assertNotIn(PUBLISHER, repr(self.auth.service_status("publisher")))
        self.assertEqual((self.auth.root / "grants.json").stat().st_mode & 0o777, 0o600)

    def test_rotation_and_revocation_invalidate_local_grants_before_provider_call(self):
        self.install("intake", INTAKE)
        self.install("publisher", PUBLISHER)
        self.grant()
        lease = self.auth.begin_fetch("assistant", service.REPOSITORY, seconds=360)
        observed = []
        self.auth.before_save = lambda state: observed.append(self.auth.fetch_matches(state, lease))
        original = self.auth.service_status("intake")["generation"]
        self.assertEqual(self.install("intake", ROTATED)["previous_provider_revocation"], "confirmed")
        self.assertIn(INTAKE, self.blocked)
        self.assertEqual(observed, [False])
        self.assertTrue(self.auth.service_status("publisher")["configured"])
        self.assertFalse(self.auth.status("assistant")["grants"])
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_service_credential_changed"):
            self.auth.change_service("intake", original)
        self.assertTrue(self.auth.service_status("intake")["configured"])
        self.grant("b" * 64)
        self.auth.change_service("intake", self.auth.service_status("intake")["generation"])
        self.assertIn(ROTATED, self.blocked)
        data = (self.auth.root / "grants.json").read_text()
        self.assertNotIn(INTAKE, data)
        self.assertNotIn(ROTATED, data)
        self.assertIn(PUBLISHER, data)

    def test_wrong_scope_account_project_and_online_revocation_refused(self):
        for purpose, changes in (("intake", {"scopes": ["api"]}), ("publisher", {}),
                                 ("intake", {"user_id": 15}), ("intake", {"expires_at": None})):
            self.metadata_override = changes
            with self.subTest(changes=changes), self.assertRaises(auth.AuthorizationError):
                self.install(purpose, INTAKE)
        self.metadata_override = {}
        self.extra_project = True
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_service_membership_mismatch"):
            self.install("intake", INTAKE)
        self.extra_project = False
        self.install("intake", INTAKE)
        self.grant()
        self.blocked.add(INTAKE)
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_service_credential_unavailable"):
            self.auth.begin_fetch("assistant", service.REPOSITORY, seconds=360)

    def test_provider_expiry_erases_material_and_does_not_reset_the_generation(self):
        self.install("intake", INTAKE)
        self.grant()
        active = self.auth.service_status("intake")
        self.now = active["expires"]
        status = self.auth.service_status("intake")
        self.assertFalse(status["configured"])
        self.assertEqual(status["generation"], active["generation"])
        self.assertNotIn(INTAKE, (self.auth.root / "grants.json").read_text())


ROUTABLE = "glpat-" + "Ab1_-" * 6 + ".01." + "1kq3x9z7p"      # synthetic, GitLab's current routable shape


class TokenFormatTests(unittest.TestCase):
    """Dev35 live regression: GitLab now issues routable tokens with dot-separated trailers. The page and the installer
    share one pattern, so an accepted token is never refused in the browser before the fingerprint prompt."""

    def test_classic_and_routable_tokens_are_accepted_and_bound_to_their_exact_bytes(self):
        import hashlib
        for token in (INTAKE, ROUTABLE, "glpat-" + "a" * 16, "glpat-" + "a" * 20 + ".01"):
            with self.subTest(token=token[-12:]):
                self.assertEqual(service.digest(token), hashlib.sha256(token.encode()).hexdigest())
        self.assertNotEqual(service.digest(ROUTABLE), service.digest(ROUTABLE.rsplit(".", 1)[0]))

    def test_malformed_tokens_are_refused(self):
        for token in ("", "glpat-short", "github_pat_" + "a" * 30, " " + INTAKE, INTAKE + " ", INTAKE + "\n",
                      "glpat-" + "a" * 20 + ".", "glpat-" + "a" * 20 + "..01", "glpat-" + "a" * 20 + ".a.b.c",
                      "glpat-" + "a" * 20 + ".01.x/y", "glpat-" + "a" * 20 + ".01.é", "glpat-" + "a" * 330, None, b"glpat-x"):
            with self.subTest(token=repr(token)[-14:]), self.assertRaises(WorkspaceError):
                service.digest(token)

    def test_page_pattern_is_the_installer_pattern(self):
        import re
        from stynpilot.broker import repo_push
        self.assertTrue(service.TOKEN_PATTERN.startswith("^") and service.TOKEN_PATTERN.endswith("$"))
        self.assertTrue(re.fullmatch(repo_push.TOKEN_PATTERN, "github_pat_" + "A1_" * 10))
        self.assertLessEqual(len(ROUTABLE), service.MAX_TOKEN)

    def test_redaction_removes_the_whole_routable_token(self):
        from stynpilot.redact import redact
        for token in (INTAKE, ROUTABLE):
            text = redact("remote said: Authorization failed for %s at line 3" % token)
            text = text[0] if isinstance(text, tuple) else text
            self.assertNotIn(token.split("-", 1)[1][:10], text)
            self.assertNotIn("1kq3x9z7p", text)
