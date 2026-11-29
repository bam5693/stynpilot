import json
from pathlib import Path
import tempfile
import unittest

from stynpilot import backup
from stynpilot.broker import repository_auth as auth
from stynpilot.broker.executor import Runs
from stynpilot.ledger import InstallLedger


TARGET = {"provider": "gitlab", "origin": "https://gitlab.com/team/fixture.git", "application": "a" * 64, "principal": 938}
DEVICE = "synthetic-device-code-01234"
SECRET = "synthetic-access-value-01234"
REFRESH = "synthetic-refresh-value-01234"
REQUEST = "f" * 64


class FakeGitLab:
    def __init__(self):
        self.ready = False
        self.principal = TARGET["principal"]
        self.scope = ["read_repository"]
        self.refresh_count = 0
        self.fail_refresh = False

    def __call__(self, endpoint, data=None, bearer=None):
        if endpoint == "/oauth/authorize_device":
            assert data == {"client_id": TARGET["application"], "scope": "read_repository"}
            return 200, {"device_code": DEVICE, "verification_uri_complete": "https://gitlab.com/oauth/device?user_code=EXAMPLE-123",
                         "user_code": "EXAMPLE-123", "interval": 5, "expires_in": 300}
        if endpoint == "/oauth/token/info":
            assert bearer == SECRET + str(self.refresh_count)
            return 200, {"resource_owner_id": self.principal, "scope": self.scope, "application": {"uid": TARGET["application"]}}
        assert endpoint == "/oauth/token"
        if "refresh_token" in data:
            assert data["refresh_token"] == REFRESH + str(self.refresh_count)
            self.refresh_count += 1
            if self.fail_refresh:
                raise auth.AuthorizationError("repository_provider_unavailable")
        else:
            assert data["device_code"] == DEVICE
            if not self.ready:
                return 400, {"error": "authorization_pending"}
        return 200, {"access_token": SECRET + str(self.refresh_count), "refresh_token": REFRESH + str(self.refresh_count),
                     "expires_in": 100, "token_type": "bearer"}


class RepositoryAuthTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = 100
        self.provider = FakeGitLab()
        self.store = self.reopen()

    def reopen(self):
        return auth.Store(self.root, {"fixture": TARGET}, provider=auth.GitLab(self.provider), clock=lambda: self.now)

    def grant(self):
        return self.store.apply("repository_authorize", "chatgpt", "fixture", ["read"], 1, REQUEST)

    def connect(self):
        self.grant()
        start = self.store.connect(REQUEST, False)
        self.assertIn("EXAMPLE-123", start["url"])
        self.assertNotIn(DEVICE, repr(start))
        self.now += 5
        self.assertEqual(self.store.connect(REQUEST, True)["state"], "waiting")
        self.now += 5
        self.provider.ready = True
        self.assertEqual(self.store.connect(REQUEST, True), {"state": "connected"})

    def test_exact_authorization_restart_renewal_and_expiry(self):
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.store.connect(REQUEST, False)
        self.connect()
        self.store = self.reopen()
        checked = []

        def consume(source, credential):
            self.assertEqual(source, ("gitlab", TARGET["origin"]))
            checked.append(credential[1])
            return {"readable": True}

        self.assertEqual(self.store.use("chatgpt", "fixture", "read", consume), {"readable": True})
        self.now += 45
        self.assertEqual(self.store.use("chatgpt", "fixture", "read", consume), {"readable": True})
        self.assertEqual(checked, [SECRET + "0", SECRET + "1"])
        self.assertEqual(self.provider.refresh_count, 1)
        status = self.store.status("chatgpt")
        self.assertNotIn(SECRET, repr(status))
        self.assertNotIn(REFRESH, repr(status))
        self.assertEqual((self.store.root / "grants.json").stat().st_mode & 0o777, 0o600)
        self.now += 86400
        self.assertEqual(self.store.status("chatgpt")["grants"], [])
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.store.use("chatgpt", "fixture", "read", consume)

    def test_maintenance_removes_expired_tokens_and_device_codes_from_storage(self):
        self.store.purge_expired()
        self.assertFalse(self.store.root.exists())
        self.connect()
        second = "b" * 64
        self.store.apply("repository_authorize", "other", "fixture", ["fetch"], 2, second)
        self.store.connect(second, False)
        self.now += 301
        self.store.purge_expired()
        data = (self.store.root / "grants.json").read_text()
        self.assertNotIn(DEVICE, data)
        self.assertIn(REFRESH, data)  # renewal remains authorized for this grant
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_sign_in_expired"):
            self.store.connect(second, True)
        self.now += 86400
        self.store.purge_expired()
        data = (self.store.root / "grants.json").read_text()
        self.assertNotIn(SECRET, data)
        self.assertNotIn(REFRESH, data)
        self.assertEqual(self.reopen().status("chatgpt")["grants"], [])

    def test_root_backup_of_an_active_grant_cannot_restore_it_after_revocation(self):
        self.connect()
        Runs(self.root / "runs.sqlite3")
        InstallLedger(self.root / "installs.sqlite3")
        for name in backup.ROOT_TREES:
            (self.root / name).mkdir(mode=0o700)
        archive = self.root / "before-revocation.tar"
        backup.make_backup(self.root, archive, kind="root")
        self.store.apply("repository_revoke", "chatgpt", "fixture", [], 0, REQUEST)
        _, contents = backup.read_backup(archive, expected_kind="root")
        self.assertNotIn("repository-authorization/grants.json", contents)
        self.assertTrue(all(SECRET.encode() not in data and REFRESH.encode() not in data for data in contents.values()))
        destination = self.root / "restored"
        backup.restore_backup(archive, destination, kind="root")
        restored = auth.Store(destination, {"fixture": TARGET}, clock=lambda: self.now)
        self.assertEqual(restored.status("chatgpt")["grants"], [])

    def test_unspecified_repository_cross_client_push_suspend_and_revoke(self):
        self.connect()
        for client, repository, operation, code in (
            ("other", "fixture", "read", "repository_grant_unavailable"),
            ("chatgpt", "another", "read", "repository_provider_not_configured"),
            ("chatgpt", "fixture", "fetch", "repository_grant_unavailable"),
            ("chatgpt", "fixture", "push", "repository_operation_not_supported"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(auth.AuthorizationError, code):
                self.store.use(client, repository, operation, lambda *args: self.fail("credential used"))
        self.store.apply("repository_suspend", "chatgpt", "", [], 0, REQUEST)
        self.store = self.reopen()
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_access_suspended"):
            self.store.use("chatgpt", "fixture", "read", lambda *args: self.fail("credential used"))
        self.store.apply("repository_resume", "chatgpt", "", [], 0, REQUEST)
        self.store.apply("repository_revoke", "chatgpt", "fixture", [], 0, REQUEST)
        self.assertEqual(self.store.status("chatgpt")["grants"], [])
        self.assertNotIn(REFRESH, (self.store.root / "grants.json").read_text())

    def test_provider_identity_and_scope_refusal(self):
        for failures in ({"principal": 99}, {"scope": ["read_repository", "api"]}):
            with self.subTest(failures=failures):
                self.grant()
                self.store.connect(REQUEST, False)
                self.provider.principal, self.provider.scope = TARGET["principal"], ["read_repository"]
                vars(self.provider).update(failures)
                self.provider.ready = True
                self.now += 5
                with self.assertRaisesRegex(auth.AuthorizationError, "repository_provider_scope_mismatch"):
                    self.store.connect(REQUEST, True)
                row = self.store.status("chatgpt")["grants"][0]
                self.assertEqual(row["state"], "sign_in_failed")
                self.assertNotIn(SECRET, (self.store.root / "grants.json").read_text())

    def test_interrupted_sign_in_and_refresh_close_grant(self):
        self.grant()
        self.store.connect(REQUEST, False)
        self.store = self.reopen()
        self.now += 301
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_sign_in_expired"):
            self.store.connect(REQUEST, True)
        self.connect()
        self.now += 45
        self.provider.fail_refresh = True
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_provider_unavailable"):
            self.store.use("chatgpt", "fixture", "read", lambda *args: self.fail("credential used"))
        self.store = self.reopen()
        self.assertEqual(self.store.status("chatgpt")["grants"][0]["state"], "renewal_uncertain")
        self.assertNotIn(REFRESH, (self.store.root / "grants.json").read_text())

    def test_retained_private_archive_reads_require_a_live_read_grant_and_exact_origin(self):
        self.connect()
        source = {"provider": "gitlab", "url": TARGET["origin"]}
        profile = self.store.describe("fixture")["authorization_profile"]
        check = self.store.archive_read
        self.assertEqual(check("chatgpt", "fixture", profile, source), {"allowed": True})
        self.assertEqual(check("other", "fixture", profile, source), {"allowed": False})
        self.assertEqual(check("chatgpt", "fixture", "0" * 64, source), {"allowed": False})
        self.assertEqual(check("chatgpt", "fixture", profile, {**source, "url": "https://gitlab.com/team/other.git"}),
                         {"allowed": False})
        self.now += 86400
        self.assertEqual(check("chatgpt", "fixture", profile, source), {"allowed": False})

    def test_fetch_lease_never_keeps_the_grant_store_locked(self):
        self.store.apply("repository_authorize", "chatgpt", "fixture", ["fetch"], 1, REQUEST)
        self.store.connect(REQUEST, False)
        self.now += 5
        self.provider.ready = True
        self.store.connect(REQUEST, True)
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.store.begin_fetch("other", "fixture", seconds=15)
        lease = self.store.begin_fetch("chatgpt", "fixture", seconds=15)
        source = {"provider": "gitlab", "url": TARGET["origin"]}
        profile = self.store.describe("fixture")["authorization_profile"]
        self.assertEqual(self.store.archive_read("chatgpt", "fixture", profile, source), {"allowed": False})
        self.assertNotIn(SECRET, repr(lease))
        self.assertEqual(lease.source, ("gitlab", TARGET["origin"]))
        self.store.check_fetch(lease)
        self.store.apply("repository_suspend", "chatgpt", "", [], 0, REQUEST)
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_access_suspended"):
            self.store.check_fetch(lease)
        self.store.apply("repository_resume", "chatgpt", "", [], 0, REQUEST)
        self.store = self.reopen()
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_fetch_grant_changed"):
            self.store.check_fetch(lease)
        lease = self.store.begin_fetch("chatgpt", "fixture", seconds=15)
        self.now += 16
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_fetch_grant_changed"):
            self.store.check_fetch(lease)
        lease = self.store.begin_fetch("chatgpt", "fixture", seconds=15)
        self.store.apply("repository_revoke", "chatgpt", "fixture", [], 0, REQUEST)
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.store.check_fetch(lease)

    def test_failed_reconnection_keeps_the_previous_valid_grant(self):
        self.connect()
        rerun = "b" * 64
        self.store.apply("repository_authorize", "chatgpt", "fixture", ["fetch"], 1, rerun)
        self.store.connect(rerun, False)
        self.now += 5
        self.provider.principal = 99
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_provider_scope_mismatch"):
            self.store.connect(rerun, True)
        self.assertTrue(self.store.use("chatgpt", "fixture", "read", lambda *_: True))
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.store.use("chatgpt", "fixture", "fetch", lambda *_: self.fail("unapproved replacement used"))

    def test_configuration_refuses_shared_identity_and_wrong_origin(self):
        path = self.root / "repository-authorization.json"
        path.write_text(json.dumps({"fixture": TARGET, "second": TARGET}))
        path.chmod(0o600)
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_provider_config_invalid"):
            auth.load_targets(path)


MANIFEST = "ab" * 32
SHARE_REQUEST = "e" * 64


class ArchiveShareTests(unittest.TestCase):
    """Owner-approved read-only sharing of one archive: bounded by the sharer's own live grant."""
    setUp, reopen = RepositoryAuthTests.setUp, RepositoryAuthTests.reopen
    grant = RepositoryAuthTests.grant

    def connect(self, rid=REQUEST):
        self.provider.ready = False
        self.store.apply("repository_authorize", "chatgpt", "fixture", ["read"], 1, rid)
        self.store.connect(rid, False)
        self.now += 6
        self.provider.ready = True
        self.assertEqual(self.store.connect(rid, True), {"state": "connected"})

    def read(self, client, owner="chatgpt", archive=MANIFEST):
        source = {"provider": "gitlab", "url": TARGET["origin"]}
        return self.store.archive_read(client, "fixture", self.store.describe("fixture")["authorization_profile"],
                                       source, archive=archive, owner=owner)["allowed"]

    def test_share_requires_the_sharers_live_grant_and_ends_with_it(self):
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.store.share("chatgpt", "claude", "fixture", MANIFEST, 7, SHARE_REQUEST)
        self.connect()
        self.assertFalse(self.read("claude"))
        done = self.store.share("chatgpt", "claude", "fixture", MANIFEST, 7, SHARE_REQUEST)
        self.assertEqual((done["state"], done["recipient"]), ("done", "claude"))
        self.assertLessEqual(done["expires"], self.now + 86400)      # capped by the sharer's 1-day grant
        self.assertTrue(self.read("claude"))
        # exact manifest, exact sharer, exact recipient
        self.assertFalse(self.read("claude", archive="cd" * 32))
        self.assertFalse(self.read("claude", owner="other"))
        self.assertFalse(self.read("third"))
        self.assertFalse(self.read("claude", archive="not-a-digest"))
        # the share gives no grant of the recipient's own and no fetch
        self.assertEqual(self.store.status("claude")["grants"], [])
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_unavailable"):
            self.store._grant(json.loads((self.root / "repository-authorization/grants.json").read_text()),
                              "claude", "fixture", "read")
        self.store = self.reopen()
        self.assertTrue(self.read("claude"))                          # survives restart
        self.store.apply("repository_suspend", "chatgpt", "", [], 0, REQUEST)
        self.assertFalse(self.read("claude"))
        self.store.apply("repository_resume", "chatgpt", "", [], 0, REQUEST)
        self.assertTrue(self.read("claude"))
        self.store.apply("repository_revoke", "chatgpt", "fixture", [], 0, REQUEST)
        self.assertFalse(self.read("claude"))
        self.assertEqual(self.store.shares_of("claude"), {"shares": []})          # deleted, not just hidden

    def test_revoked_share_never_comes_back_with_a_fresh_grant(self):
        """Dev38 review B1: a share belongs to the sharer's exact originating grant."""
        self.connect()
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 7, SHARE_REQUEST)
        self.store.apply("repository_revoke", "chatgpt", "fixture", [], 0, REQUEST)
        self.connect("1" * 64)                                                    # owner grants the sharer again
        self.assertTrue(self.read("chatgpt", owner="chatgpt"))                    # its own access is back
        self.assertFalse(self.read("claude"))                                     # the old share is not
        self.assertEqual(self.store.shares_of("chatgpt"), {"shares": []})
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 7, SHARE_REQUEST)   # only a new approval restores it
        self.assertTrue(self.read("claude"))

    def test_share_dies_with_its_grant_even_without_a_revoke(self):
        # e.g. intake credential rotation or re-authorization replaces the grant row under a new request ID
        self.connect()
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 7, SHARE_REQUEST)
        path = self.root / "repository-authorization" / "grants.json"
        state = json.loads(path.read_text())
        state["grants"]["9" * 64] = state["grants"].pop(REQUEST)
        path.write_text(json.dumps(state))
        self.assertTrue(self.read("chatgpt", owner="chatgpt"))
        self.assertFalse(self.read("claude"))

    def test_suspend_is_temporary_but_client_revocation_ends_shares_for_good(self):
        self.connect()
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 7, SHARE_REQUEST)
        self.store.share("chatgpt", "local-worker", "fixture", MANIFEST, 7, SHARE_REQUEST)
        self.store.apply("repository_suspend", "chatgpt", "", [], 0, REQUEST)
        self.assertFalse(self.read("claude"))
        self.store.apply("repository_resume", "chatgpt", "", [], 0, REQUEST)
        self.assertTrue(self.read("claude"))                                      # suspend/resume only pauses
        self.assertTrue(self.store.end_client_shares("claude")["ended"])           # recipient revoked globally
        self.assertFalse(self.read("claude"))
        self.assertTrue(self.read("local-worker"))
        self.assertTrue(self.store.end_client_shares("chatgpt")["ended"])          # sharer revoked globally
        self.assertFalse(self.read("local-worker"))
        self.assertFalse(self.store.end_client_shares("chatgpt")["ended"])
        self.store = self.reopen()
        self.assertEqual(self.store.shares_of("chatgpt"), {"shares": []})         # survives restart
        with self.assertRaises(auth.AuthorizationError):
            self.store.end_client_shares("bad client!")

    def test_share_expires_and_either_peer_can_end_it(self):
        self.connect()
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 1, SHARE_REQUEST)
        listing = self.store.shares_of("claude")["shares"]
        self.assertEqual(listing, [{"manifest_sha256": MANIFEST, "sharer": "chatgpt", "recipient": "claude",
                                    "repository": "fixture", "expires": listing[0]["expires"]}])
        self.assertEqual(self.store.shares_of("third"), {"shares": []})
        with self.assertRaisesRegex(auth.AuthorizationError, "archive_share_not_found"):
            self.store.unshare("third", MANIFEST, "claude")
        self.assertTrue(self.store.unshare("claude", MANIFEST, "claude")["removed"])
        self.assertFalse(self.read("claude"))
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 1, SHARE_REQUEST)
        self.assertTrue(self.store.unshare("chatgpt", MANIFEST, "claude")["removed"])
        self.assertEqual(self.store.shares_of("chatgpt"), {"shares": []})
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 1, SHARE_REQUEST)
        self.now += 86400
        self.assertFalse(self.read("claude"))
        self.assertEqual(self.store.shares_of("claude"), {"shares": []})

    def test_share_validation_limits_and_untrusted_state(self):
        self.connect()
        for args in (("chatgpt", "chatgpt", "fixture", MANIFEST, 1), ("chatgpt", "claude", "fixture", MANIFEST, 0),
                     ("chatgpt", "claude", "fixture", MANIFEST, 31), ("chatgpt", "claude", "fixture", "AB" * 32, 1),
                     ("chatgpt", "bad client!", "fixture", MANIFEST, 1), ("chatgpt", "claude", "fixture", MANIFEST, True)):
            with self.subTest(args=args), self.assertRaises(auth.AuthorizationError):
                self.store.share(*args, SHARE_REQUEST)
        with self.assertRaises(auth.AuthorizationError):
            self.store.share("chatgpt", "claude", "unknown", MANIFEST, 1, SHARE_REQUEST)
        with self.assertRaises(auth.AuthorizationError):
            self.store.share("chatgpt", "claude", "fixture", MANIFEST, 1, "short")
        for n in range(auth.MAX_SHARES):
            self.store.share("chatgpt", "peer%d" % n, "fixture", MANIFEST, 1, SHARE_REQUEST)
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_grant_limit"):
            self.store.share("chatgpt", "one-more", "fixture", MANIFEST, 1, SHARE_REQUEST)
        self.store.share("chatgpt", "peer0", "fixture", MANIFEST, 1, SHARE_REQUEST)       # renewal of an existing one
        path = self.root / "repository-authorization" / auth.SHARE_FILE
        data = json.loads(path.read_text())
        data["shares"][MANIFEST]["peer0"]["sharer"] = "peer0"                              # a self-share is never valid
        path.write_text(json.dumps(data))
        self.assertFalse(self.read("peer1"))                                               # whole file distrusted
        with self.assertRaisesRegex(auth.AuthorizationError, "repository_state_untrusted"):
            self.store.shares_of("chatgpt")

    def test_a_share_row_without_its_grant_binding_is_distrusted(self):
        self.connect()
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 7, SHARE_REQUEST)
        path = self.root / "repository-authorization" / auth.SHARE_FILE
        data = json.loads(path.read_text())
        del data["shares"][MANIFEST]["claude"]["grant"]                          # e.g. a hand-edited or older row
        path.write_text(json.dumps(data))
        self.assertFalse(self.read("claude"))

    def test_shares_are_never_in_root_backups(self):
        self.connect()
        self.store.share("chatgpt", "claude", "fixture", MANIFEST, 1, SHARE_REQUEST)
        Runs(self.root / "runs.sqlite3")
        InstallLedger(self.root / "installs.sqlite3")
        for name in backup.ROOT_TREES:
            (self.root / name).mkdir(mode=0o700)
        archive = self.root / "with-share.tar"
        backup.make_backup(self.root, archive, kind="root")
        _, contents = backup.read_backup(archive, expected_kind="root")
        self.assertFalse(any(auth.SHARE_FILE in name for name in contents))

    def test_own_archive_reads_are_unchanged(self):
        self.connect()
        self.assertTrue(self.read("chatgpt", owner="chatgpt"))
        self.assertTrue(self.read("chatgpt", owner=None, archive=None))


class ClientRevocationEndsShares(unittest.TestCase):
    """Global AI-client revocation ends that client's archive shares; reinstatement never revives them."""

    def clients(self, end_shares):
        from stynpilot.server.clients import EnrolledClients
        return EnrolledClients([{"client_id": "chatgpt-connector", "name": "chatgpt", "kind": "chatgpt"},
                                {"client_id": "claude-connector", "name": "claude", "kind": "claude"}],
                               end_shares=end_shares)

    def test_revoke_and_reinstate_both_end_shares_and_reinstate_fails_closed(self):
        from stynpilot.server.clients import ClientDenied
        calls = []
        registry = self.clients(calls.append)
        registry.revoke("chatgpt-connector")
        self.assertEqual(calls, ["chatgpt-connector"])
        self.assertFalse(registry.active("chatgpt-connector"))
        registry.reinstate("chatgpt-connector")
        self.assertEqual(calls, ["chatgpt-connector"] * 2)
        self.assertTrue(registry.active("chatgpt-connector"))

        def broken(client):
            raise RuntimeError("installer unavailable")
        registry = self.clients(broken)
        registry.revoke("claude-connector")                       # the revocation itself always stands
        self.assertFalse(registry.active("claude-connector"))
        with self.assertRaises(ClientDenied) as caught:
            registry.reinstate("claude-connector")
        self.assertEqual(caught.exception.code, "client_shares_not_ended")
        self.assertFalse(registry.active("claude-connector"))       # stays revoked until shares are confirmed ended
        self.assertIsNone(registry.active_id("claude"))
        self.assertEqual(registry.active_id("claude", include_revoked=True), "claude-connector")
