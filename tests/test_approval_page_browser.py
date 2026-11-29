"""Dev36: the RENDERED credential approval page in a real Chrome, not synthetic endpoint calls.

Dev35's live intake enrollment failed because the green button "did nothing": GitLab's current routable tokens
(``glpat-<body>.01.<crc>``) failed the page's own format check, and the refusal was written below the buttons where a
phone keyboard hid it. Here the real page (build_app), the real ApprovalFlow and request store run behind a local server,
Chrome drives it with a CDP virtual passkey (Pixel 7 emulation, taps), and the installer side checks the WebAuthn
signature against the credential-bound nonce with the production ``webauthn`` and ``proof`` code.

Skipped unless Playwright and a Chrome/Chromium binary are present (set STYNPILOT_TEST_BROWSER to choose one).
Every token here is synthetic.
"""
import base64
import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(__file__))

try:
    import uvicorn
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from playwright.sync_api import sync_playwright
    from stynpilot.approval import ApprovalFlow
    from stynpilot.approval_web import build_app
    from stynpilot.broker import gitlab_service
    from stynpilot.broker.proof import decision_nonce, repository_credential_nonce, summary_hash
    from stynpilot.requests import RequestStore, request_id
    from stynpilot import webauthn
except ImportError:          # pragma: no cover
    sync_playwright = None


def _browser():
    if sync_playwright is None:
        return None
    for candidate in (os.environ.get("STYNPILOT_TEST_BROWSER"), shutil.which("google-chrome"), shutil.which("chromium"),
                      shutil.which("chromium-browser")):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


BROWSER = _browser()
OWNER = "acct_" + "a" * 40
DEVICE = "dtdev_TESTONLYbrowserPage"
ROUTABLE = "glpat-" + "Zx9_-" * 6 + ".01." + "1kq3x9z7p"
CLASSIC = "glpat-" + "Q" * 20
OTHER = "glpat-" + "W" * 20 + ".01." + "0aaaaaaa1"
CRED_ID = bytes(range(7, 39))


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Installer:
    """The installer's decision gate for this one request kind, with the production nonce and WebAuthn verification."""

    def __init__(self, public_xy):
        self.xy, self.origin = public_xy, None
        self.issued, self.installed, self.denied, self.outcome = {}, [], [], {"ok": True}

    def challenge(self, payload, decision):
        rid, _ = request_id(payload)
        challenge = self.issued.setdefault((rid, decision), os.urandom(32).hex())
        summary = ["Store the DeckPlay GitLab intake token (read_repository only).", "Fingerprint " + rid[:12]]
        return {"request_id": rid, "decision": decision, "challenge": challenge,
                "nonce": decision_nonce(decision, rid, rid, challenge), "summary": summary,
                "summary_sha256": summary_hash(summary), "expires_in": 600}

    def passkey_list(self):
        return {"configured": True, "rp_id": "localhost", "passkeys": [{"credential_id": b64u(CRED_ID), "synced": False}]}

    def _verify(self, payload, assertion, challenge, decision, credential_sha256):
        rid, _ = request_id(payload)
        nonce = decision_nonce(decision, rid, rid, challenge)
        if decision == "approve":
            nonce = repository_credential_nonce(nonce, credential_sha256)
        proof = json.loads(assertion)
        if webauthn.b64u_decode(proof["credential_id"]) != CRED_ID:
            raise _Refused("passkey_unknown_or_revoked")
        try:
            webauthn.verify_assertion(proof, rp_id="localhost", origin=self.origin, challenge=bytes.fromhex(nonce),
                                      public_key_xy=self.xy)
        except webauthn.WebAuthnError as error:
            raise _Refused("passkey_" + error.code) from None       # as Executor._verify_passkey does

    def passkey_precheck(self, payload, assertion, challenge, decision, *, credential_sha256=None):
        self._verify(payload, assertion, challenge, decision, credential_sha256)
        return {"ok": True}

    def repository_credential_install(self, payload, proof, challenge, credential):
        self._verify(payload, proof, challenge, "approve", gitlab_service.digest(credential))
        self.installed.append(credential)
        return dict(self.outcome, action=gitlab_service.INSTALL)

    def deny(self, payload, proof, challenge):
        self._verify(payload, proof, challenge, "deny", None)
        self.denied.append(request_id(payload)[0])
        return {"ok": True}


class _Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class BrowserPage(unittest.TestCase):
    """Real build_app + ApprovalFlow + RequestStore behind a local server, driven by headless Chrome."""
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        numbers = cls.key.public_key().public_numbers()
        cls.xy = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
        cls.pkcs8 = base64.b64encode(cls.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption())).decode()
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(executable_path=BROWSER, args=["--no-sandbox"])

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = RequestStore(Path(tmp.name) / "requests.sqlite3")
        self.installer = Installer(self.xy)
        self.flow = ApprovalFlow(store=self.store, broker=self.installer, exchange=lambda code, verifier: None,
                                 authorize={"endpoint": "https://issuer.example.test/authorize", "client_id": "app",
                                            "redirect_uri": "https://computer.example.test/approve/callback"})
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.port = probe.getsockname()[1]
        probe.close()
        self.base = "http://localhost:%d" % self.port
        self.installer.origin = self.base
        app = build_app(flow=self.flow, public_host="localhost:%d" % self.port, secure_cookie=False)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.02)
        self.addCleanup(thread.join, 5)
        self.addCleanup(setattr, server, "should_exit", True)
        payload = {"kind": "runner", "action": gitlab_service.INSTALL, "name": gitlab_service.REPOSITORY,
                   "client": "claude-connector", "purpose": "intake", "generation": 0, "owner": OWNER, "device": DEVICE,
                   "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 1200))}
        receipt, _ = self.store.submit(kind="runner", software="deckplay-credential-intake", device=DEVICE, owner=OWNER,
                                       proposer=SimpleNamespace(client="claude-connector", name="claude"), payload=payload,
                                       summary=["ask"], expires=time.time() + 1200)
        self.rid = receipt["request_id"]
        self.context = self.browser.new_context(**self.playwright.devices["Pixel 7"])
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.errors, self.posts = [], []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("request", lambda r: self.posts.append(r.post_data or "") if r.url.endswith("/approve/passkey") else None)
        cdp = self.context.new_cdp_session(self.page)
        cdp.send("WebAuthn.enable")
        self.authenticator = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True, "automaticPresenceSimulation": True}})["authenticatorId"]
        cdp.send("WebAuthn.addCredential", {"authenticatorId": self.authenticator, "credential": {
            "credentialId": base64.b64encode(CRED_ID).decode(), "isResidentCredential": False, "rpId": "localhost",
            "privateKey": self.pkcs8, "signCount": 0}})
        self.cdp = cdp

    # -- helpers --------------------------------------------------------------------------------------------
    def open(self):
        self.page.goto("%s/approve/%s" % (self.base, self.rid))
        self.assertEqual(self.page.text_content("#msg"), "", "the page script must run and clear the not-loaded note")
        return self.page

    def approve(self, token):
        if token is not None:
            self.page.fill("#repository-credential", token)
        self.page.tap("button[data-d=approve]")

    def message(self):
        return (self.page.text_content("#msg") or "").strip()

    def wait_message(self, contains, timeout=8000):
        self.page.wait_for_function("t => (document.getElementById('msg')||{}).textContent.includes(t)", arg=contains,
                                    timeout=timeout)
        return self.message()

    def state(self):
        return self.store.status(self.rid, owner=OWNER, device=DEVICE)["state"]

    def assert_message_visible(self):
        box = self.page.locator("#msg").bounding_box()
        viewport = self.page.viewport_size
        self.assertIsNotNone(box)
        self.assertLess(box["y"], viewport["height"])
        self.assertGreaterEqual(box["y"] + box["height"], 0)
        approve = self.page.locator("button[data-d=approve]").bounding_box()
        self.assertLess(box["y"], approve["y"], "status must be above the buttons, not under the keyboard")

    def assert_retry_possible(self):
        self.assertTrue(self.page.locator("button[data-d=approve]").is_enabled())
        self.assertEqual(self.state(), "pending")
        self.assertEqual(self.installer.installed, [])



@unittest.skipIf(BROWSER is None, "needs Playwright and a Chrome or Chromium binary")
class RenderedCredentialApproval(BrowserPage):
    def test_routable_gitlab_token_reaches_the_passkey_and_is_installed_exactly_once(self):
        self.open()
        self.approve(ROUTABLE)
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual(self.installer.installed, [ROUTABLE])
        self.assertEqual(self.state(), "done")
        self.assertEqual(len(self.posts), 1)
        body = json.loads(self.posts[0])
        self.assertEqual(body["credential"], ROUTABLE)                 # only in the one same-origin POST body
        self.assertNotIn(ROUTABLE, self.page.content())
        self.assertNotIn("glpat-", json.dumps(self.store.status(self.rid, owner=OWNER, device=DEVICE)))
        self.assertEqual(self.errors, [])

    def test_classic_token_still_works(self):
        self.open()
        self.approve(CLASSIC)
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual(self.installer.installed, [CLASSIC])

    def test_empty_and_malformed_tokens_say_why_visibly_and_send_nothing(self):
        self.open()
        self.approve(None)
        self.assertIn("Paste the GitLab token", self.wait_message("Nothing was sent"))
        self.assert_message_visible()
        self.assert_retry_possible()
        for bad in ("ghp_" + "x" * 36, "glpat-abc", "glpat-" + "a" * 20 + "..01", "my token glpat-" + "a" * 20):
            with self.subTest(bad=bad[:12]):
                self.page.evaluate("document.getElementById('msg').textContent=''")
                self.approve(bad)
                self.assertIn("does not look like a GitLab access token", self.wait_message("Nothing was sent"))
                self.assert_message_visible()
                self.assertEqual(self.page.input_value("#repository-credential"), bad)   # kept, so the owner can fix it
                self.assert_retry_possible()
        self.assertEqual(self.posts, [])
        # whitespace from copying is tolerated, and the owner can then simply succeed on the same page
        self.approve("  " + ROUTABLE + "\n")
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual(self.installer.installed, [ROUTABLE])

    def test_cancelled_prompt_changes_nothing_and_the_same_page_can_retry(self):
        self.open()
        self.page.evaluate("""() => { window.__realGet = navigator.credentials.get.bind(navigator.credentials);
            navigator.credentials.get = () => Promise.reject(new DOMException('cancelled', 'NotAllowedError')); }""")
        self.approve(ROUTABLE)
        text = self.wait_message("Nothing was changed")
        self.assertIn("cancelled or timed out", text)
        self.assertIn("Paste the token again", text)
        self.assertEqual(self.page.input_value("#repository-credential"), "")      # never left in the page
        self.assert_message_visible()
        self.assert_retry_possible()
        self.assertEqual(self.posts, [])
        self.page.evaluate("() => { navigator.credentials.get = window.__realGet; }")
        self.approve(ROUTABLE)
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual(self.installer.installed, [ROUTABLE])

    def test_passkey_stays_bound_to_the_exact_token_digest(self):
        self.open()

        def swap(route):                  # a relay substitutes another well-formed token after the fingerprint
            body = json.loads(route.request.post_data)
            body["credential"] = OTHER
            route.continue_(post_data=json.dumps(body))
        self.page.route("**/approve/passkey", swap)
        self.approve(ROUTABLE)
        self.assertIn("different request", self.wait_message("Open the request again", timeout=10000))
        self.assert_message_visible()
        self.assertEqual(json.loads(self.posts[0])["credential"], ROUTABLE)     # the page sent what it bound
        self.assertEqual(self.installer.installed, [])
        self.assertEqual(self.state(), "pending")

    def test_phone_that_does_not_verify_the_owner_is_refused_with_a_reason(self):
        # the phone signs but reports it did not check the fingerprint (UV bit cleared in the signed data)
        self.cdp.send("WebAuthn.setResponseOverrideBits", {"authenticatorId": self.authenticator, "isBadUV": True})
        self.open()
        self.approve(ROUTABLE)
        self.assertIn("did not confirm it was you", self.wait_message("Try again", timeout=10000))
        self.assert_message_visible()
        self.assertEqual(self.installer.installed, [])
        self.assertEqual(self.state(), "pending")

    def test_provider_failure_ends_on_a_redacted_status_page(self):
        self.installer.outcome = {"ok": False, "stopped": "repository_service_verification_unavailable"}
        self.open()
        self.approve(ROUTABLE)
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual(self.state(), "failed")
        self.assertNotIn("glpat-", self.page.content())
        self.assertNotIn("glpat-", json.dumps(self.store.status(self.rid, owner=OWNER, device=DEVICE)))

    def test_deny_needs_no_token(self):
        self.open()
        self.page.tap("button[data-d=deny]")
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual(self.state(), "denied")
        self.assertNotIn("credential", json.loads(self.posts[0]))

    def test_a_page_whose_script_did_not_run_says_so_instead_of_a_silent_button(self):
        def break_nonce(route):
            response = route.fetch()
            route.fulfill(response=response, body=response.text().replace("<script nonce='", "<script nonce='x"))
        self.page.route("**/approve/" + self.rid, break_nonce)
        self.page.goto("%s/approve/%s" % (self.base, self.rid))
        self.assertIn("did not load", self.message())


class BatchInstaller(Installer):
    """Installer double for one batch request: real summary text, real nonce and signature checks."""

    def __init__(self, public_xy):
        super().__init__(public_xy)
        self.executed = []

    def challenge(self, payload, decision):
        from stynpilot.broker.proof import render_summary
        out = super().challenge(payload, decision)
        summary = render_summary(payload)
        return dict(out, summary=summary, summary_sha256=summary_hash(summary))

    def _verify(self, payload, assertion, challenge, decision, credential_sha256):
        # an ordinary (non-credential) approval: the passkey signs the decision nonce itself
        rid, _ = request_id(payload)
        proof = json.loads(assertion)
        if webauthn.b64u_decode(proof["credential_id"]) != CRED_ID:
            raise _Refused("passkey_unknown_or_revoked")
        try:
            webauthn.verify_assertion(proof, rp_id="localhost", origin=self.origin,
                                      challenge=bytes.fromhex(decision_nonce(decision, rid, rid, challenge)),
                                      public_key_xy=self.xy)
        except webauthn.WebAuthnError as error:
            raise _Refused("passkey_" + error.code) from None

    def runner_admin(self, payload, proof, challenge):
        self._verify(payload, proof, challenge, "approve", None)
        self.executed.append([step["branch"] for step in payload["operations"]])
        return {"ok": True, "action": "batch", "completed": len(payload["operations"]),
                "total": len(payload["operations"])}


@unittest.skipIf(BROWSER is None, "needs Playwright and a Chrome or Chromium binary")
class RenderedBatchApproval(BrowserPage):
    """Dev39 review S2: the consolidated batch page, in a real phone-sized Chrome with a virtual passkey."""

    def setUp(self):
        super().setUp()
        self.installer = BatchInstaller(self.xy)
        self.installer.origin = self.base
        self.flow.broker = self.installer
        self.singles = [self.file_push(n) for n in range(1, 5)]
        steps = [{k: v for k, v in self.store.payload(rid).items() if k != "expires_at"} for rid in self.singles]
        self.rid = self.file_batch(steps, self.singles)

    def push_payload(self, n):
        return {"kind": "runner", "action": "repo_push", "name": "stynpilot", "owner": OWNER, "device": DEVICE,
                "client": "claude-connector", "repository": "stynpilot", "branch": "work/claude-batch-%d" % n,
                "commit": ("%x" % (n % 16)) * 40, "expected_remote": "0" * 40,
                "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 1200))}

    def file_push(self, n):
        receipt, _ = self.store.submit(kind="runner", software="stynpilot-repository-push", device=DEVICE, owner=OWNER,
                                       proposer=SimpleNamespace(client="claude-connector", name="claude"),
                                       payload=self.push_payload(n), summary=["push"], expires=time.time() + 1200)
        return receipt["request_id"]

    def file_batch(self, steps, supersedes):
        from stynpilot.broker.proof import render_summary
        payload = {"kind": "runner", "action": "batch", "name": "batch", "owner": OWNER, "device": DEVICE,
                   "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 1200)),
                   "operations": steps, "supersedes": supersedes}
        receipt, _ = self.store.submit_batch(device=DEVICE, owner=OWNER,
                                             proposer=SimpleNamespace(client="claude-connector", name="claude"),
                                             payload=payload, summary=render_summary(payload), expires=time.time() + 1200)
        return receipt["request_id"]

    def page_lines(self):
        return [li.strip() for li in self.page.locator("li").all_inner_texts()]

    def test_every_numbered_step_and_exact_destination_is_on_the_phone_page(self):
        self.open()
        lines = self.page_lines()
        self.assertIn("exactly these 4 steps", lines[0])
        numbered = [line for line in lines if line[:2] in ("1.", "2.", "3.", "4.")]
        self.assertEqual([line[:2] for line in numbered], ["1.", "2.", "3.", "4."])
        text = " ".join(lines)
        for n in range(1, 5):
            self.assertIn("work/claude-batch-%d" % n, text)
            self.assertIn(("%x" % n) * 12, text)
        self.assertIn("Replaces 4 separate pending request", text)
        self.assertEqual(self.page.locator("#repository-credential").count(), 0)   # no token box on a batch
        self.assertEqual(self.errors, [])

    def test_one_tap_approves_the_whole_batch_once(self):
        self.open()
        self.page.tap("button[data-d=approve]")
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual(self.installer.executed, [["work/claude-batch-%d" % n for n in range(1, 5)]])
        self.assertEqual(self.state(), "done")
        self.page.goto("%s/approve/%s" % (self.base, self.rid))               # a decided batch offers nothing to approve
        self.assertEqual(self.page.locator("button[data-d=approve]").count(), 0)
        self.assertEqual(len(self.installer.executed), 1)

    def test_deny_and_cancel_change_nothing(self):
        self.open()
        self.page.evaluate("""() => { window.__realGet = navigator.credentials.get.bind(navigator.credentials);
            navigator.credentials.get = () => Promise.reject(new DOMException('cancelled', 'NotAllowedError')); }""")
        self.page.tap("button[data-d=approve]")
        self.wait_message("Nothing was changed")
        self.assertEqual((self.state(), self.installer.executed), ("pending", []))
        self.page.evaluate("() => { navigator.credentials.get = window.__realGet; }")
        self.page.tap("button[data-d=deny]")
        self.page.wait_for_url("**/approve/status/" + self.rid, timeout=10000)
        self.assertEqual((self.state(), self.installer.executed), ("denied", []))

    def test_superseded_single_requests_cannot_be_approved(self):
        for rid in self.singles:
            self.page.goto("%s/approve/%s" % (self.base, rid))
            self.assertEqual(self.page.locator("button[data-d=approve]").count(), 0, rid)
        self.assertEqual(self.installer.executed, [])

    def test_a_phone_that_skips_user_verification_is_refused(self):
        self.cdp.send("WebAuthn.setResponseOverrideBits", {"authenticatorId": self.authenticator, "isBadUV": True})
        self.open()
        self.page.tap("button[data-d=approve]")
        self.assertIn("did not confirm it was you", self.wait_message("Try again", timeout=10000))
        self.assertEqual((self.state(), self.installer.executed), ("pending", []))

    def test_the_largest_batch_is_shown_in_full(self):
        steps = [{k: v for k, v in self.push_payload(n).items() if k != "expires_at"} for n in range(11, 19)]
        self.rid = self.file_batch(steps, [])
        self.open()
        text = " ".join(self.page_lines())
        self.assertIn("exactly these 8 steps", text)
        for n in range(11, 19):
            self.assertIn("work/claude-batch-%d" % n, text)
        last = self.page.locator("li").last.bounding_box()
        self.assertIsNotNone(last)                                             # rendered, not cut off
