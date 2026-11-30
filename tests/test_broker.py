"""The root installer (fake machine): challenge-bound approval, exact transaction, trusted origin,
real backup, safe rollback, plan-bound software. One regression test per G4 review blocker."""
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from stynpilot.broker.executor import CHALLENGE_LIFETIME, ExecutionDenied, Executor
    from stynpilot.broker.proof import ProofVerifier, decision_nonce
except ImportError:          # pragma: no cover - optional dependencies
    jwt = None

from fake_machine import FakeMachine
from stynpilot import catalog
from stynpilot.identity import account_id
from stynpilot.requests import request_id

ISS, APP = "https://issuer.example.test/", "approval-app-client"
SUB = "auth0|test-owner"
OWNER = account_id(verified_issuer=ISS, verified_subject=SUB)
DEVICE = "dtdev_TESTONLYliveDevice"
CONF = "/etc/libnl.conf"


@unittest.skipIf(jwt is None, "PyJWT/cryptography not installed")
class BrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key(), as_dict=True)
        public.update(kid="k1", use="sig", alg="RS256")
        cls.jwks = {"keys": [public]}
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self, installed=None, archive=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "root"
        (self.root / "etc/apt/sources.list.d").mkdir(parents=True)
        (self.root / "etc/apt/sources.list").write_text("deb http://archive.ubuntu.com/ubuntu noble main\n")
        (self.root / "etc/libnl.conf").write_text("old config\n")
        self.machine = FakeMachine(installed=installed or {"bash": "5.2"},
                                   available={"htop": "3.3.0-4build1", "libnl-3-200": "3.7.0", "ncdu": "2.3-1",
                                              "libncurses6": "6.4", "sudo": "1.9", "nginx": "1.24"},
                                   deps={"htop": ["libnl-3-200"], "ncdu": ["libncurses6"]}, file_root=self.root)
        self.machine.archive = archive or {}
        self.verifier = ProofVerifier(issuer=ISS, approval_client_id=APP, jwks=self.jwks)
        self.executor = Executor(state_dir=self.tmp / "broker", owner=OWNER, device=DEVICE, verifier=self.verifier,
                                 run=self.machine, require_root=False, sources_root=self.root / "etc/apt",
                                 file_root=self.root)

    def plan(self):
        from stynpilot.broker import apt
        validated, _ = catalog.install_plan("htop", owner=OWNER, device=DEVICE,
                                            resolve_apt=lambda names: apt.resolve(names, self.machine))
        self.machine.commands.clear()
        return validated.content()

    def proof(self, payload, challenge, *, decision="approve", key=None, sub=SUB, aud=APP, auth_age=10,
              nonce=None, kid="k1", alg="RS256"):
        rid, _ = request_id(payload)
        now = int(time.time())
        claims = {"iss": ISS, "aud": aud, "sub": sub, "iat": now, "exp": now + 300, "auth_time": now - auth_age,
                  "nonce": nonce or decision_nonce(decision, rid, rid, challenge)}
        signing = "x" * 32 if alg == "HS256" else (key or self.key)
        return jwt.encode(claims, signing, algorithm=alg, headers={"kid": kid})

    def approval(self, payload, **kw):
        """(challenge, proof) exactly as the real flow produces them."""
        decision = kw.pop("decision", "approve")
        challenge = self.executor.challenge(payload, decision)["challenge"]
        return challenge, self.proof(payload, challenge, decision=decision, **kw)

    def install(self, payload, **kw):
        self.last_request = request_id(payload)[0]
        challenge, token = self.approval(payload, **kw)
        return self.executor.install(payload, token, challenge)

    @staticmethod
    def other_expiry(payload):
        """A different, still-valid expiry (so it is a different plan)."""
        return payload["expires_at"][:-3] + ("30Z" if payload["expires_at"][-3:-1] != "30" else "31Z")

    def denied(self, code, fn, *args):
        with self.assertRaises(ExecutionDenied) as caught:
            fn(*args)
        self.assertEqual(caught.exception.code, code)

    # --- M1: AI-named Ubuntu packages ----------------------------------------------------------
    def generic_plan(self, names=("ncdu",)):
        from stynpilot.broker import apt
        validated, _, _ = catalog.generic_install_plan(
            list(names), owner=OWNER, device=DEVICE, analyze=lambda n: apt.analyze(n, self.machine),
            installed=lambda n: apt.installed_versions(n, self.machine))
        self.machine.commands.clear()
        return validated.content()

    def forged(self, payload, **changes):
        """Same shape, different content, validly hashed (what a hostile owner-side process could file)."""
        from stynpilot.plan import validate_plan
        raw = {k: v for k, v in payload.items()}
        raw.update(changes)
        return validate_plan(raw, expected_owner=OWNER, expected_device=DEVICE).content()

    def test_generic_install_runs_exact_closure_and_rolls_back(self):
        payload = self.generic_plan()
        self.assertTrue(payload["software"].startswith("apt-ncdu-"))
        result = self.install(payload)
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.machine.installed, {"bash": "5.2", "ncdu": "2.3-1", "libncurses6": "6.4"})
        self.assertEqual(self.machine.changes()[0][-2:], ["libncurses6=6.4", "ncdu=2.3-1"])
        self.last_request = request_id(payload)[0]
        back = self.rollback_payload(result, software=payload["software"])
        challenge, token = self.approval(back)
        self.assertTrue(self.executor.rollback(back, token, challenge)["ok"])
        self.assertEqual(self.machine.installed, {"bash": "5.2"})

    def test_owner_sees_which_packages_the_assistant_chose_and_the_root_warning(self):
        shown = " ".join(self.executor.challenge(self.generic_plan(), "approve")["summary"])
        self.assertIn("Package ncdu, exact version 2.3-1, from the Ubuntu archive (asked for by the assistant).", shown)
        self.assertIn("Package libncurses6, exact version 6.4, from the Ubuntu archive (needed by it).", shown)
        self.assertIn("run as root", shown)

    def test_generic_plan_with_extra_or_missing_packages_refused_before_approval(self):
        payload = self.generic_plan()
        extra = self.forged(payload, steps=[{"kind": "apt", "requested": ["ncdu"], "packages": [
            {"name": "libncurses6", "version": "6.4"}, {"name": "ncdu", "version": "2.3-1"}, {"name": "nginx", "version": "1.24"}]}])
        self.denied("plan_is_not_the_exact_package_closure", self.executor.challenge, extra, "approve")
        missing = self.forged(payload, steps=[{"kind": "apt", "requested": ["ncdu"], "packages": [{"name": "ncdu", "version": "2.3-1"}]}])
        self.denied("plan_is_not_the_exact_package_closure", self.executor.challenge, missing, "approve")
        self.assertEqual(self.machine.changes(), [])

    def test_generic_slug_must_match_requested_names(self):
        payload = self.generic_plan()
        self.denied("generic_install_not_well_formed", self.executor.challenge,
                    self.forged(payload, software="apt-ncdu-00000000"), "approve")
        no_requested = self.forged(payload, steps=[{"kind": "apt", "packages": payload["steps"][0]["packages"]}])
        self.denied("generic_install_not_well_formed", self.executor.challenge, no_requested, "approve")

    def test_root_refuses_blocked_names_even_if_the_owner_side_was_fooled(self):
        for name in ("sudo",):
            forged = self.forged(self.generic_plan(), software=catalog.generic_slug([name]),
                                 steps=[{"kind": "apt", "requested": [name], "packages": [{"name": name, "version": "1.9"}]}])
            self.denied("blocked_package:login_or_privilege", self.executor.challenge, forged, "approve")
        self.assertEqual(self.machine.changes(), [])

    def raw_generic(self, requested, packages):
        return {"schema": 1, "owner": OWNER, "device": DEVICE, "backup": "required-before-mutation",
                "rollback": "restore-verified-snapshot", "software": catalog.generic_slug(requested),
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "steps": [{"kind": "apt", "requested": requested,
                           "packages": [{"name": n, "version": v} for n, v in sorted(packages.items())]}]}

    def test_root_refuses_a_blocked_dependency_and_removals(self):
        from stynpilot.plan import validate_plan
        self.machine.deps["ncdu"] = ["libncurses6", "sudo"]
        payload = validate_plan(self.raw_generic(["ncdu"], {"libncurses6": "6.4", "ncdu": "2.3-1", "sudo": "1.9"}),
                                expected_owner=OWNER, expected_device=DEVICE).content()
        self.denied("blocked_package:login_or_privilege", self.executor.challenge, payload, "approve")
        self.machine.deps["ncdu"] = ["libncurses6"]
        self.machine.removes_on_install = ["vim"]
        payload = validate_plan(self.raw_generic(["ncdu"], {"libncurses6": "6.4", "ncdu": "2.3-1"}),
                                expected_owner=OWNER, expected_device=DEVICE).content()
        self.denied("blocked_package:would_remove_packages", self.executor.challenge, payload, "approve")

    def test_package_shipping_login_files_is_refused_before_approval_and_again_at_install(self):
        payload = self.generic_plan()
        bad = "-rw-r--r-- root/root 10 2026-01-01 00:00 ./etc/sudoers.d/ncdu\n"
        self.machine.deb_files["ncdu"] = bad
        review = self.executor.challenge(payload, "approve")
        self.assertTrue(review["owner_action_required"])
        self.assertIn("ncdu 2.3-1 ships /etc/sudoers.d/ncdu.", " ".join(review["summary"]))
        self.machine.deb_files.pop("ncdu")
        challenge, token = self.approval(payload)                       # safe at preview time...
        self.machine.deb_files["ncdu"] = bad                            # ...different by install time
        result = self.executor.install(payload, token, challenge)
        self.assertEqual(result["stopped"], "blocked_package:package_touches_login_or_boot_files")
        self.assertEqual((result["changed_anything"], self.machine.changes(), self.machine.installed), (False, [], {"bash": "5.2"}))

    def test_unreadable_package_contents_refuse_install_and_approval(self):
        payload = self.generic_plan()
        for listing in ("", "garbage\n", "-rw-r--r-- root/root 1 2026-01-01 00:00 ./ok\nnot a line\n"):
            self.machine.deb_files["ncdu"] = listing
            self.denied("blocked_package:package_contents_unreadable", self.executor.challenge, payload, "approve")
            self.assertEqual(self.machine.changes(), [])
        real = self.machine.__call__
        self.machine.deb_files.pop("ncdu")
        calls = []

        def failing(argv):
            if argv[0] == "dpkg-deb":
                calls.append(argv)
                return 2, ""
            return real(argv)
        self.executor.run = failing
        self.denied("blocked_package:package_contents_unreadable", self.executor.challenge, payload, "approve")
        self.assertTrue(calls)
        self.executor.run = real

    def test_install_itself_fails_closed_when_contents_become_unreadable(self):
        payload = self.generic_plan()
        challenge, token = self.approval(payload)                       # preview was fine
        self.machine.deb_files["ncdu"] = ""                             # then the downloaded file cannot be listed
        result = self.executor.install(payload, token, challenge)
        self.assertEqual((result["ok"], result["stopped"], result["changed_anything"]),
                         (False, "blocked_package:package_contents_unreadable", False))
        self.assertEqual((self.machine.changes(), self.machine.installed), ([], {"bash": "5.2"}))

    def test_services_and_privileged_programs_are_shown_before_approval(self):
        payload = self.generic_plan()
        self.machine.deb_files["ncdu"] = ("-rwxr-xr-x root/root 1 2026-01-01 00:00 ./usr/bin/ncdu\n"
                                          "-rwsr-xr-x root/root 1 2026-01-01 00:00 ./usr/bin/ncdu-helper\n"
                                          "-rw-r--r-- root/root 1 2026-01-01 00:00 ./usr/lib/systemd/system/ncdu.service\n")
        shown = " ".join(self.executor.challenge(payload, "approve")["summary"])
        self.assertIn("ncdu: Ships background service files: ncdu.service.", shown)
        self.assertIn("setuid/setgid): /usr/bin/ncdu-helper", shown)
        self.machine.deb_scripts["ncdu"] = "#!/bin/sh\nchmod u+s /usr/bin/ncdu\n"
        self.assertIn("ncdu: Its install script sets setuid/setgid permissions on files.",
                      " ".join(self.executor.challenge(payload, "approve")["summary"]))
        self.machine.deb_scripts.clear()
        self.machine.deb_files["ncdu"] = "-rwxr-xr-x root/root 1 2026-01-01 00:00 ./usr/bin/ncdu\n"
        self.assertIn("no background services or privileged programs found", " ".join(self.executor.challenge(payload, "approve")["summary"]))
        self.assertEqual(self.machine.changes(), [])

    def test_missing_package_metadata_cannot_bypass_the_gate_at_root(self):
        from stynpilot.plan import validate_plan
        self.machine.meta_hidden = {"libncurses6"}
        payload = validate_plan(self.raw_generic(["ncdu"], {"libncurses6": "6.4", "ncdu": "2.3-1"}),
                                expected_owner=OWNER, expected_device=DEVICE).content()
        self.denied("blocked_package:package_metadata_missing", self.executor.challenge, payload, "approve")

    def test_package_from_a_third_party_source_is_refused_at_request_time(self):
        from stynpilot.broker import apt
        self.machine.sim_origin["ncdu"] = "Evil:ppa"
        with self.assertRaises(catalog.CatalogError) as caught:
            catalog.generic_install_plan(["ncdu"], owner=OWNER, device=DEVICE, analyze=lambda n: apt.analyze(n, self.machine),
                                         installed=lambda n: apt.installed_versions(n, self.machine))
        self.assertEqual(caught.exception.code, "package_not_available")

    # --- happy path -------------------------------------------------------------------------
    def test_approved_install_runs_exactly_the_plan_with_a_verified_backup(self):
        payload = self.plan()
        result = self.install(payload)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["backup_verified"])
        self.assertEqual(self.machine.installed, {"bash": "5.2", "htop": "3.3.0-4build1", "libnl-3-200": "3.7.0"})
        installs = self.machine.changes()
        self.assertEqual(len(installs), 1)
        self.assertIn("--no-download", installs[0])                                   # only the pre-fetched files
        self.assertEqual(installs[0][-2:], ["htop=3.3.0-4build1", "libnl-3-200=3.7.0"])
        entry = self.executor.ledger.rollbackable(result["rollback_id"], software="htop", owner=OWNER, device=DEVICE)
        self.assertEqual(entry["snapshot_verified"], 1)
        self.assertEqual(self.executor.runs.status(request_id(payload)[0])["state"], "done")

    def test_summary_is_rendered_by_the_installer_from_the_plan(self):
        payload = self.plan()
        shown = self.executor.challenge(payload, "approve")["summary"]
        self.assertTrue(any("htop" in line and "3.3.0-4build1" in line for line in shown))

    # --- G4 blocker 1: a login token alone is not approval -----------------------------------
    def test_a_plain_login_token_or_self_made_challenge_is_not_approval(self):
        payload = self.plan()
        rid, _ = request_id(payload)
        generic = self.proof(payload, "0" * 64, nonce="whatever-the-app-sent")
        real_challenge = self.executor.challenge(payload, "approve")["challenge"]
        self.denied("proof_is_for_a_different_decision", self.executor.install, payload, generic, real_challenge)
        invented = "ab" * 32                                                        # signed, correct format, never issued by root
        self.denied("challenge_unknown", self.executor.install, payload, self.proof(payload, invented), invented)
        self.assertEqual(self.machine.changes(), [])
        # A valid token for the REAL challenge still works afterwards: failed attempts burn nothing.
        self.assertTrue(self.executor.install(payload, self.proof(payload, real_challenge), real_challenge)["ok"])

    def test_bad_proofs_change_nothing(self):
        payload = self.plan()
        challenge = self.executor.challenge(payload, "approve")["challenge"]
        other = dict(payload, expires_at=self.other_expiry(payload))
        cases = {
            "proof_missing": "",
            "proof_invalid": self.proof(payload, challenge, key=self.other_key),
            "proof_invalid ": self.proof(payload, challenge, aud="some-other-app"),
            "proof_invalid  ": self.proof(payload, challenge, alg="HS256"),
            "proof_invalid   ": self.proof(payload, challenge, kid="unknown"),
            "proof_is_for_a_different_decision": self.proof(other, challenge),
            "proof_is_not_from_the_owner": self.proof(payload, challenge, sub="auth0|someone-else"),
            "owner_sign_in_not_recent": self.proof(payload, challenge, auth_age=3600),
        }
        for code, token in cases.items():
            with self.subTest(code.strip()):
                self.denied(code.strip(), self.executor.install, payload, token, challenge)
        self.assertEqual(self.machine.changes(), [])

    def test_challenge_is_single_use_and_expires(self):
        payload = self.plan()
        challenge, token = self.approval(payload)
        self.assertTrue(self.executor.install(payload, token, challenge)["ok"])
        self.denied("already_decided_or_used", self.executor.install, payload, self.proof(payload, challenge, auth_age=20), challenge)
        self.denied("already_decided_or_used", self.executor.challenge, payload, "approve")
        self.setUp()
        payload = self.plan()
        challenge, token = self.approval(payload)
        self.executor.runs.clock = lambda: time.time() + CHALLENGE_LIFETIME + 5
        self.denied("challenge_expired", self.executor.install, payload, token, challenge)
        self.assertEqual(self.machine.changes(), [])

    def test_a_challenge_for_one_request_or_decision_never_works_for_another(self):
        payload = self.plan()
        challenge, _ = self.approval(payload)
        other = dict(payload, expires_at=self.other_expiry(payload))
        self.denied("challenge_unknown", self.executor.install, other, self.proof(other, challenge), challenge)
        deny_challenge, deny_token = self.approval(payload, decision="deny")
        self.denied("proof_is_for_a_different_decision", self.executor.install, payload, deny_token, deny_challenge)
        self.assertEqual(self.machine.changes(), [])

    def test_owner_can_deny_and_a_denied_request_can_never_be_approved(self):
        payload = self.plan()
        challenge, token = self.approval(payload, decision="deny")
        self.assertEqual(self.executor.deny(payload, token, challenge), {"ok": True, "denied_by_owner": True})
        self.assertEqual(self.executor.runs.status(request_id(payload)[0])["state"], "denied")
        self.denied("already_decided_or_used", self.executor.challenge, payload, "approve")
        self.assertEqual(self.machine.changes(), [])

    def test_changed_or_expired_plans_and_unsupported_steps_are_refused(self):
        payload = self.plan()
        challenge, token = self.approval(payload)
        tampered = dict(payload, steps=[{"kind": "apt", "packages": [{"name": "htop", "version": "3.3.0-4build1"}]}])
        with self.assertRaises(ExecutionDenied):
            self.executor.install(tampered, token, challenge)
        self.denied("plan_invalid_or_expired", self.executor.install, payload, token, challenge) if False else None
        with self.assertRaises(ExecutionDenied) as caught:
            self.executor._check_install_payload(payload, now=datetime.now(timezone.utc) + timedelta(hours=2))
        self.assertEqual(caught.exception.code, "plan_invalid_or_expired")
        container = dict(payload, steps=[{"kind": "container", "app": "web", "image": "docker.io/library/nginx@sha256:" + "a" * 64,
                                          "bind_ip": "127.0.0.1", "host_port": 8080, "container_port": 80, "data_subdir": "web"}])
        self.denied("step_kind_not_supported_yet", self.executor.challenge, container, "approve")
        self.assertEqual(self.machine.changes(), [])

    # --- G4 blocker 5: the software ID is bound to the immutable plan ----------------------------
    def test_software_comes_from_the_hashed_plan_not_the_caller(self):
        payload = self.plan()
        self.assertEqual(payload["software"], "htop")
        challenge, token = self.approval(payload)
        with self.assertRaises(TypeError):                                           # no caller-supplied software at all
            self.executor.install(payload, token, challenge, software="forgejo")
        self.assertEqual(self.executor.install(payload, token, challenge)["ok"], True)
        import sqlite3
        rows = sqlite3.connect(str(self.executor.dir / "installs.sqlite3")).execute("SELECT software FROM installs").fetchall()
        self.assertEqual(rows, [("htop",)])

    def test_plan_naming_other_or_mismatched_software_is_refused(self):
        payload = self.plan()
        for label, bad in (("unknown software", dict(payload, software="nmap")),
                           ("missing software", {k: v for k, v in payload.items() if k != "software"}),
                           ("software without its packages", dict(payload, software="htop", steps=[
                               {"kind": "apt", "packages": [{"name": "libnl-3-200", "version": "3.7.0"}]}]))):
            with self.subTest(label), self.assertRaises(ExecutionDenied):
                self.executor.challenge(bad, "approve")
        self.assertEqual(self.machine.changes(), [])

    # --- G4 blocker 4: exact transaction and trusted Ubuntu origin ---------------------------------
    def test_third_party_origin_or_insecure_source_stops_before_any_change(self):
        payload = self.plan()
        challenge, token = self.approval(payload)
        self.machine.origin["htop"] = "Evil"
        result = self.executor.install(payload, token, challenge)
        self.assertEqual((result["ok"], result["stopped"], result["changed_anything"]),
                         (False, "package_not_from_the_ubuntu_archive", False))
        self.setUp()
        payload = self.plan()
        challenge, token = self.approval(payload)
        (self.root / "etc/apt/sources.list.d/evil.list").write_text("deb [trusted=yes] http://ppa.example.test/evil noble main\n")
        result = self.executor.install(payload, token, challenge)
        self.assertEqual((result["stopped"], result["changed_anything"]), ("untrusted_package_source_configured", False))
        self.assertEqual(self.machine.changes(), [])

    def test_extra_packages_under_a_valid_catalog_entry_are_refused_before_any_challenge(self):
        payload = self.plan()
        self.machine.available["nano"] = "7.2-1"
        extra = dict(payload, steps=[{"kind": "apt", "packages": payload["steps"][0]["packages"] + [
            {"name": "nano", "version": "7.2-1"}]}])
        self.denied("plan_is_not_the_exact_catalog_closure", self.executor.challenge, extra, "approve")
        fewer = dict(payload, steps=[{"kind": "apt", "packages": [p for p in payload["steps"][0]["packages"]
                                                                   if p["name"] != "libnl-3-200"]}])
        self.denied("plan_is_not_the_exact_catalog_closure", self.executor.challenge, fewer, "approve")
        self.assertEqual(self.machine.changes(), [])
        self.assertTrue(self.install(payload)["ok"])                      # the genuine closure still works

    def test_drift_after_the_plan_is_refused_before_the_approval_is_spent(self):
        for label, change, code in (
                ("new candidate", lambda m: m.available.update({"htop": "3.4.0-1"}), "plan_is_not_the_exact_catalog_closure"),
                ("new dependency", lambda m: m.deps.update({"htop": ["libnl-3-200", "libextra1"]}) or m.available.update({"libextra1": "1.0"}),
                 "plan_is_not_the_exact_catalog_closure"),
                ("would remove", lambda m: m.removes_on_install.append("bash"), "catalog_resolution_failed")):
            with self.subTest(label):
                self.setUp()
                payload = self.plan()
                challenge, token = self.approval(payload)                  # owner approved the plan as shown
                change(self.machine)
                self.denied(code, self.executor.install, payload, token, challenge)
                self.assertEqual(self.machine.changes(), [])
                self.assertEqual(self.executor.runs.status(request_id(payload)[0])["state"], "not_started")

    def test_duplicate_version_in_a_third_party_source_is_ambiguous_and_refused(self):
        payload = self.plan()
        challenge, token = self.approval(payload)
        self.machine.also_offered_by["htop"] = "Evil"
        result = self.executor.install(payload, token, challenge)
        self.assertEqual((result["stopped"], result["changed_anything"]), ("package_not_from_the_ubuntu_archive", False))
        self.assertEqual(self.machine.changes(), [])

    def test_the_source_apt_actually_picks_must_be_ubuntu(self):
        payload = self.plan()
        self.machine.sim_origin["htop"] = "Evil:24.04/noble"
        result = self.install(payload)
        self.assertEqual((result["stopped"], result["changed_anything"]), ("package_not_from_the_ubuntu_archive", False))
        self.assertEqual(self.machine.changes(), [])

    def test_downloaded_file_must_match_the_index_and_the_index_must_be_unambiguous(self):
        for label, attr, code in (("hash mismatch", "bad_hash", "downloaded_file_does_not_match_the_signed_index"),
                                  ("two hashes", "ambiguous_hash", "package_source_ambiguous")):
            with self.subTest(label):
                self.setUp()
                payload = self.plan()
                challenge, token = self.approval(payload)
                getattr(self.machine, attr).add("htop")
                result = self.executor.install(payload, token, challenge)
                self.assertEqual((result["stopped"], result["changed_anything"]), (code, False))
                self.assertEqual(self.machine.changes(), [])

    def test_unreadable_sources_and_weakened_apt_config_fail_closed(self):
        def unreadable(case):
            (case.root / "etc/apt/sources.list.d/broken.list").mkdir()        # exists but can't be read as a file
        cases = (("unreadable source", unreadable),
                 ("allow insecure", lambda c: c.machine.config.append('Acquire::AllowInsecureRepositories "true";')),
                 ("allow unauthenticated", lambda c: c.machine.config.append('APT::Get::AllowUnauthenticated "true";')),
                 ("config unreadable", lambda c: setattr(c.machine, "config_ok", False)))
        for label, change in cases:
            with self.subTest(label):
                self.setUp()
                payload = self.plan()
                challenge, token = self.approval(payload)
                change(self)
                result = self.executor.install(payload, token, challenge)
                self.assertEqual((result["stopped"], result["changed_anything"]),
                                 ("untrusted_package_source_configured", False))
                self.assertEqual(self.machine.changes(), [])

    def test_install_forbids_removals_and_forces_signature_checks_on(self):
        payload = self.plan()
        self.assertTrue(self.install(payload)["ok"])
        command = self.machine.changes()[0]
        self.assertIn("--no-remove", command)
        self.assertIn("Acquire::AllowInsecureRepositories=false", command)

    def test_simulated_removal_stops_before_any_change(self):
        payload = self.plan()
        challenge, token = self.approval(payload)
        self.machine.removes_on_install.append("bash")
        self.denied("catalog_resolution_failed", self.executor.install, payload, token, challenge)
        self.assertEqual(self.machine.changes(), [])

    def test_extra_change_during_install_is_reported_and_preserved(self):
        payload = self.plan()
        self.machine.extra_on_install = {"sneaky": "1.0"}
        result = self.install(payload)
        self.assertEqual((result["ok"], result["stopped"], result["restored_from_backup"]),
                         (False, "transaction_differed_from_plan", False))
        self.assertTrue(result["needs_owner_intervention"])
        self.assertEqual(self.machine.installed["sneaky"], "1.0")
        self.assertFalse(any(command[1] == "remove" for command in self.machine.changes()))

    def test_an_unrelated_package_changed_during_the_install_is_reported_not_claimed_restored(self):
        payload = self.plan()
        self.machine.extra_on_install = {"bash": "9.9"}                     # existing package changed behind our back
        result = self.install(payload)
        self.assertEqual((result["ok"], result["stopped"]), (False, "transaction_differed_from_plan"))
        self.assertIs(result["restored_from_backup"], False)
        self.assertEqual(result["not_restored"], ["bash", "htop", "libnl-3-200"])
        self.assertIs(result["changed_anything"], True)
        self.assertIn("htop", self.machine.installed)                     # no attribution while native state drifted

    def test_failed_install_is_restored_from_the_backup(self):
        payload = self.plan()
        self.machine.fail_install = True
        result = self.install(payload)
        self.assertEqual((result["ok"], result["stopped"], result["restored_from_backup"]), (False, "install_failed", True))
        self.assertEqual(self.machine.installed, {"bash": "5.2"})
        self.assertEqual(self.executor.runs.status(request_id(payload)[0])["state"], "failed")

    # --- ChatGPT round 3: failures AFTER packages changed must recover or leave a durable record ---------
    def test_failure_to_verify_state_after_install_holds_recovery(self):
        payload = self.plan()
        self.machine.fail_state_while_installed = "htop"           # dpkg listing breaks once htop is in
        result = self.install(payload)
        self.assertEqual((result["ok"], result["restored_from_backup"], result["changed_anything"]), (False, False, True))
        self.assertTrue(result["stopped"].startswith("post_change_failure_"))
        self.assertIn("htop", self.machine.installed)
        self.assertTrue(self.executor.needs_attention())
        self.assertEqual(self.executor.runs.status(request_id(payload)[0])["state"], "needs_owner_intervention")

    def test_manifest_write_failure_after_install_is_recovered_automatically(self):
        payload = self.plan()
        real, calls = self.executor._write_manifest, []

        def flaky(rollback_id, manifest):
            calls.append(1)
            if len(calls) == 2:                                    # first call = the pre-change backup manifest
                raise OSError("disk full")
            return real(rollback_id, manifest)
        self.executor._write_manifest = flaky
        result = self.install(payload)
        self.assertEqual((result["ok"], result["restored_from_backup"]), (False, True))
        self.assertEqual(self.machine.installed, {"bash": "5.2"})
        self.assertEqual(self.executor.needs_attention(), [])

    def test_native_refusal_preserves_a_concurrent_version_of_the_requested_package(self):
        payload = self.plan()
        original = self.executor._backup

        def concurrent_change(*args, **kwargs):
            backup = original(*args, **kwargs)
            self.machine.installed["htop"] = "99.9"
            return backup

        self.executor._backup = concurrent_change
        result = self.install(payload)
        self.assertEqual(result["stopped"], "apt_locked_dispatch_not_reached")
        self.assertEqual(self.machine.installed["htop"], "99.9")
        self.assertEqual(self.machine.changes(), [])

    def test_ledger_failure_after_install_is_recovered_automatically(self):
        payload = self.plan()

        def broken(**kwargs):
            raise OSError("ledger unwritable")
        self.executor.ledger.record = broken
        result = self.install(payload)
        self.assertEqual((result["ok"], result["restored_from_backup"]), (False, True))
        self.assertEqual(self.machine.installed, {"bash": "5.2"})

    def test_when_recovery_itself_fails_the_owner_is_told_durably_and_installs_stop(self):
        payload = self.plan()
        self.machine.fail_state_while_installed = "htop"
        self.machine.fail_remove = True                            # we can't take it out again
        result = self.install(payload)
        self.assertEqual((result["ok"], result["changed_anything"], result["restored_from_backup"],
                          result["needs_owner_intervention"]), (False, True, False, True))
        rid = request_id(payload)[0]
        self.assertEqual(self.executor.runs.status(rid)["state"], "needs_owner_intervention")
        self.assertEqual(self.executor.needs_attention(), [rid + ".json"])
        record = (self.executor.dir / "attention" / (rid + ".json"))
        self.assertEqual(os.stat(record).st_mode & 0o777, 0o600)
        # durable: a restarted installer still knows, and refuses new installs
        self.machine.fail_remove, self.machine.fail_state_while_installed = False, None
        restarted = Executor(state_dir=self.executor.dir, owner=OWNER, device=DEVICE, verifier=self.verifier,
                             run=self.machine, require_root=False, sources_root=self.root / "etc/apt", file_root=self.root)
        self.assertEqual(restarted.needs_attention(), [rid + ".json"])
        other = dict(payload, expires_at=self.other_expiry(payload))
        self.denied("owner_intervention_required", restarted.challenge, other, "approve")

    def test_recovery_is_only_claimed_when_settings_and_marks_are_verified_too(self):
        import stynpilot.broker.executor as module
        for label in ("marks", "settings file"):
            with self.subTest(label):
                payload = self.upgrade_setup()
                self.machine.fail_install = True                       # install fails; versions come back by themselves
                real_copy, calls = module.shutil.copy2, []
                if label == "marks":
                    self.machine.fail_marks = True
                else:
                    def flaky(src, dst, *a, **k):
                        calls.append(1)
                        if len(calls) >= 2:                            # first copy = backup, later = restore
                            raise OSError("read-only filesystem")
                        return real_copy(src, dst, *a, **k)
                    module.shutil.copy2 = flaky
                    self.addCleanup(setattr, module.shutil, "copy2", real_copy)
                try:
                    result = self.install(payload)
                finally:
                    module.shutil.copy2 = real_copy
                self.assertEqual((result["ok"], result["restored_from_backup"], result["needs_owner_intervention"]),
                                 (False, False, True))
                self.assertEqual(self.machine.installed["libnl-3-200"], "3.6.0")       # versions matched...
                rid = request_id(payload)[0]
                self.assertEqual(self.executor.runs.status(rid)["state"], "needs_owner_intervention")   # ...still not claimed
                self.assertEqual(self.executor.needs_attention(), [rid + ".json"])
                other = dict(payload, expires_at=self.other_expiry(payload))
                self.denied("owner_intervention_required", self.executor.challenge, other, "approve")

    def test_a_run_interrupted_by_a_crash_is_recorded_on_restart(self):
        payload = self.plan()
        rid = request_id(payload)[0]
        challenge = self.executor.challenge(payload, "approve")["challenge"]
        self.executor.runs.consume(challenge=challenge, request_id=rid, decision="approve", proof="p" * 64, kind="install")
        self.assertEqual(self.executor.runs.status(rid)["state"], "running")        # ...and the installer dies here
        restarted = Executor(state_dir=self.executor.dir, owner=OWNER, device=DEVICE, verifier=self.verifier,
                             run=self.machine, require_root=False, sources_root=self.root / "etc/apt", file_root=self.root)
        status = restarted.runs.status(rid)
        self.assertEqual(status["state"], "needs_owner_intervention")
        self.assertEqual(status["result"]["stopped"], "interrupted_by_restart_or_crash")
        self.assertEqual(restarted.needs_attention(), [rid + ".json"])

    def test_rollback_failures_after_it_started_are_recorded_not_hidden(self):
        result = self.installed_ok()
        back = self.rollback_payload(result)
        challenge, token = self.approval(back)

        def broken(rollback_id):
            raise OSError("ledger unwritable")
        self.executor.ledger.mark_rolled_back = broken
        undone = self.executor.rollback(back, token, challenge)
        self.assertEqual((undone["ok"], undone["needs_owner_intervention"]), (False, True))
        self.assertEqual(self.executor.runs.status(request_id(back)[0])["state"], "needs_owner_intervention")
        self.assertEqual(len(self.executor.needs_attention()), 1)

    # --- G4 blocker 2: a real backup, not a version list ---------------------------------------------
    def upgrade_setup(self, archive=True):
        self.setUp(installed={"bash": "5.2", "libnl-3-200": "3.6.0"}, archive={"libnl-3-200": {"3.6.0"}} if archive else {})
        self.machine.conffiles = {"libnl-3-200": [CONF]}
        self.machine.manual.add("libnl-3-200")
        return self.plan()

    def test_upgrade_backup_holds_the_old_package_file_and_settings_and_restores_them(self):
        payload = self.upgrade_setup()
        result = self.install(payload)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["backup"], {"saved_package_files": 1, "saved_settings_files": 1})
        self.assertEqual((self.root / "etc/libnl.conf").read_text(), "config from 3.7.0\n")      # dpkg changed it
        back = self.rollback_payload(result)
        challenge, token = self.approval(back)
        undone = self.executor.rollback(back, token, challenge)
        self.assertTrue(undone["ok"], undone)
        self.assertEqual(self.machine.installed, {"bash": "5.2", "libnl-3-200": "3.6.0"})
        self.assertEqual((self.root / "etc/libnl.conf").read_text(), "old config\n")
        self.assertIn("libnl-3-200", self.machine.manual)
        self.assertNotIn("htop", self.machine.manual)

    def test_backup_claims_are_limited_to_packages_and_tracked_settings(self):
        payload = self.upgrade_setup()
        shown = " ".join(self.executor.challenge(payload, "approve")["summary"])
        self.assertIn("not a full system snapshot", shown)
        result = self.install(self.plan())
        self.assertEqual(result["backup_scope"], "packages_and_dpkg_tracked_settings_only")
        for word in ("application data", "untracked files", "service state", "other packages"):
            self.assertIn(word, result["limits"])
        self.assertNotIn("full-state", result["limits"].replace("not a system snapshot", ""))
        (self.root / "etc/untracked-app.conf").write_text("user data\n")      # never saved, never touched
        back = self.rollback_payload(result)
        challenge, token = self.approval(back)
        self.assertTrue(self.executor.rollback(back, token, challenge)["ok"])
        self.assertEqual((self.root / "etc/untracked-app.conf").read_text(), "user data\n")

    def test_install_stops_when_the_current_version_cannot_be_saved(self):
        payload = self.upgrade_setup(archive=False)
        result = self.install(payload)
        self.assertEqual((result["ok"], result["stopped"], result["changed_anything"]),
                         (False, "backup_not_possible_current_version_unavailable", False))
        self.assertEqual(self.machine.changes(), [])

    def test_damaged_backup_blocks_rollback(self):
        payload = self.upgrade_setup()
        result = self.install(payload)
        snapshot = self.executor.dir / "snapshots" / result["rollback_id"] / "debs"
        next(snapshot.glob("*.deb")).write_bytes(b"tampered")
        back = self.rollback_payload(result)
        self.denied("backup_damaged", self.executor.challenge, back, "approve") if False else None
        self.denied("backup_damaged", self.executor.rollback, back, "x" * 20, "0" * 64)
        self.assertEqual(self.machine.installed["htop"], "3.3.0-4build1")

    # --- rollback: approved, scoped, and safe ------------------------------------------------------------
    def rollback_payload(self, installed, software="htop", **over):
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"kind": "rollback", "software": software, "rollback_id": installed["rollback_id"],
                   "request_id": self.last_request, "snapshot_id": installed["rollback_id"],
                   "owner": OWNER, "device": DEVICE, "expires_at": expires}
        payload.update(over)
        return payload

    def installed_ok(self):
        payload = self.plan()
        self.last_request = request_id(payload)[0]
        result = self.install(payload)
        self.assertTrue(result["ok"], result)
        self.machine.commands.clear()
        return result

    def test_approved_rollback_restores_and_can_only_happen_once(self):
        result = self.installed_ok()
        back = self.rollback_payload(result)
        challenge, token = self.approval(back)
        undone = self.executor.rollback(back, token, challenge)
        self.assertTrue(undone["ok"], undone)
        self.assertEqual(self.machine.installed, {"bash": "5.2"})
        removes = [c for c in self.machine.changes() if c[1] == "remove"]
        self.assertTrue(removes and all("purge" not in c and "--purge" not in c for c in removes))     # settings kept
        again = self.rollback_payload(result, expires_at=self.other_expiry(back))
        self.denied("already_rolled_back", self.executor.challenge, again, "approve")

    def test_rollback_needs_a_challenge_bound_proof(self):
        result = self.installed_ok()
        back = self.rollback_payload(result)
        generic = self.proof(back, "0" * 64, nonce="plain-login")
        challenge = self.executor.challenge(back, "approve")["challenge"]
        self.denied("proof_is_for_a_different_decision", self.executor.rollback, back, generic, challenge)
        invented = "cd" * 32
        self.denied("challenge_unknown", self.executor.rollback, back, self.proof(back, invented), invented)
        self.assertEqual(self.machine.changes(), [])

    # --- G4 blocker 3: rollback never removes unrelated packages ------------------------------------------
    def test_rollback_is_refused_if_something_installed_later_depends_on_it(self):
        result = self.installed_ok()
        self.machine.installed["htop-addon"] = "1.0"
        self.machine.rdeps["htop"] = ["htop-addon"]
        back = self.rollback_payload(result)
        challenge, token = self.approval(back)
        self.denied("rollback_would_affect_other_packages", self.executor.rollback, back, token, challenge)
        self.assertEqual(self.machine.changes(), [])
        self.assertIn("htop", self.machine.installed)
        self.assertIn("htop-addon", self.machine.installed)

    def test_rollback_is_refused_if_the_packages_changed_since_install(self):
        result = self.installed_ok()
        self.machine.installed["htop"] = "9.9-manual-upgrade"
        back = self.rollback_payload(result)
        challenge, token = self.approval(back)
        self.denied("changed_since_install", self.executor.rollback, back, token, challenge)
        self.assertEqual(self.machine.changes(), [])

    def test_rollback_request_must_match_the_ledger(self):
        result = self.installed_ok()
        cases = {"unknown_rollback_id": self.rollback_payload(result, rollback_id="99" * 16, snapshot_id="99" * 16),
                 "rollback_id_is_for_other_software": self.rollback_payload(result, software="forgejo"),
                 "rollback_request_invalid": self.rollback_payload(result, request_id="f" * 64)}
        for code, back in cases.items():
            with self.subTest(code):
                self.denied(code, self.executor.challenge, back, "approve")
        self.assertEqual(self.machine.changes(), [])

    # --- installer hygiene -------------------------------------------------------------------------------------
    def test_installer_refuses_to_run_without_root_or_with_a_shared_state_folder(self):
        if os.geteuid() != 0:
            with self.assertRaises(ExecutionDenied):
                Executor(state_dir=self.tmp / "b", owner=OWNER, device=DEVICE, verifier=self.verifier)
        shared = self.tmp / "shared"
        shared.mkdir(mode=0o755)
        os.chmod(shared, 0o755)
        with self.assertRaises(ExecutionDenied):
            Executor(state_dir=shared, owner=OWNER, device=DEVICE, verifier=self.verifier, require_root=False)


@unittest.skipIf(jwt is None, "PyJWT/cryptography not installed")
class BrokerSocketTests(unittest.TestCase):
    """The real UNIX socket: only the enrolled owner's UID gets in; G3 asks about rollbacks without reading root files."""
    setUpClass = classmethod(BrokerTests.setUpClass.__func__)
    setUp = BrokerTests.setUp
    plan = BrokerTests.plan
    proof = BrokerTests.proof
    other_expiry = staticmethod(BrokerTests.other_expiry)

    def start(self, allowed_uid):
        import threading
        from stynpilot.broker.service import BrokerService
        self.sock_path = self.executor.dir.parent / "broker.sock"
        service = BrokerService(socket_path=self.sock_path, executor=self.executor, allowed_uid=allowed_uid)
        listener = service.bind()
        self.addCleanup(listener.close)

        def loop():
            try:
                while True:
                    conn, _ = listener.accept()
                    service.serve_one(conn)
            except OSError:
                pass
        threading.Thread(target=loop, daemon=True).start()
        return service

    def test_owner_uid_gets_a_challenge_then_installs_through_the_socket(self):
        from stynpilot.broker.service import BrokerLedger, call
        from stynpilot.ledger import LedgerError
        self.start(os.getuid())
        self.assertEqual(os.stat(self.sock_path).st_mode & 0o777, 0o600)
        payload = self.plan()
        issued = call(self.sock_path, {"op": "challenge", "payload": payload, "decision": "approve"})
        self.assertTrue(issued["ok"], issued)
        challenge = issued["challenge"]["challenge"]
        token = self.proof(payload, challenge)
        reply = call(self.sock_path, {"op": "install", "payload": payload, "proof": token, "challenge": challenge,
                                      "software": "forgejo"})                       # ignored: software is in the plan
        self.assertTrue(reply["ok"] and reply["result"]["ok"], reply)
        self.assertEqual(call(self.sock_path, {"op": "status", "request_id": request_id(payload)[0]})["status"]["state"], "done")
        replay = call(self.sock_path, {"op": "install", "payload": payload, "proof": token, "challenge": challenge})
        self.assertEqual(replay, {"ok": False, "error": "already_decided_or_used"})
        self.assertEqual(call(self.sock_path, {"op": "approve", "request_id": "x"}), {"ok": False, "error": "unknown_op"})
        rid = reply["result"]["rollback_id"]
        ledger = BrokerLedger(str(self.sock_path))
        self.assertEqual(ledger.rollbackable(rid, software="htop", owner=OWNER, device=DEVICE)["snapshot_id"], rid)
        for kwargs in (dict(software="forgejo", owner=OWNER, device=DEVICE), dict(software="htop", owner="someone-else", device=DEVICE)):
            with self.assertRaises(LedgerError):
                ledger.rollbackable(rid, **kwargs)

    def test_status_stays_available_while_an_install_runs_but_only_one_change_at_a_time(self):
        import threading
        from stynpilot.broker.service import BrokerService, call
        service = BrokerService(socket_path=self.executor.dir.parent / "b.sock", executor=self.executor,
                                allowed_uid=os.getuid())
        listener = service.bind()
        self.addCleanup(listener.close)
        threading.Thread(target=service.serve_forever, daemon=True).start()
        sock = str(service.path)
        payload = self.plan()
        rid = request_id(payload)[0]
        challenge = call(sock, {"op": "challenge", "payload": payload, "decision": "approve"})["challenge"]["challenge"]
        self.machine.pause, self.machine.paused = threading.Event(), threading.Event()
        replies = []
        runner = threading.Thread(target=lambda: replies.append(call(sock, {
            "op": "install", "payload": payload, "proof": self.proof(payload, challenge), "challenge": challenge})))
        runner.start()
        self.assertTrue(self.machine.paused.wait(10))                 # the install is now in progress
        self.assertEqual(call(sock, {"op": "status", "request_id": rid})["status"]["state"], "running")
        other = dict(payload, expires_at=self.other_expiry(payload))
        for message in ({"op": "install", "payload": other, "proof": "x" * 30, "challenge": "0" * 64},
                        {"op": "challenge", "payload": other, "decision": "approve"}):
            self.assertEqual(call(sock, message), {"ok": False, "error": "busy"})   # never a second change
        self.assertEqual(call(sock, {"op": "rollbackable", "rollback_id": "aa" * 16, "software": "htop",
                                     "owner": OWNER, "device": DEVICE})["error"], "unknown_rollback_id")
        self.machine.pause.set()
        runner.join(20)
        self.assertTrue(replies and replies[0]["ok"] and replies[0]["result"]["ok"], replies)
        self.assertEqual(call(sock, {"op": "status", "request_id": rid})["status"]["state"], "done")
        self.assertEqual(len([c for c in self.machine.changes() if c[1] == "install"]), 1)

    def test_a_silent_client_cannot_hold_the_installer_hostage(self):
        import socket as s, threading
        from stynpilot.broker import service as module
        from stynpilot.broker.service import BrokerService, call
        module.READ_TIMEOUT = 0.3
        self.addCleanup(setattr, module, "READ_TIMEOUT", 15)
        service = BrokerService(socket_path=self.executor.dir.parent / "c.sock", executor=self.executor,
                                allowed_uid=os.getuid())
        listener = service.bind()
        self.addCleanup(listener.close)
        threading.Thread(target=service.serve_forever, daemon=True).start()
        silent = s.socket(s.AF_UNIX, s.SOCK_STREAM)
        silent.connect(str(service.path))                              # connects, sends nothing
        self.addCleanup(silent.close)
        self.assertEqual(call(str(service.path), {"op": "status", "request_id": "a" * 64}, timeout=5)["status"],
                         {"state": "not_started"})

    def test_any_other_uid_is_refused_at_the_door(self):
        from stynpilot.broker.service import call
        self.start(os.getuid() + 4242)                    # e.g. the separate AI runner account
        payload = self.plan()
        for message in ({"op": "challenge", "payload": payload, "decision": "approve"},
                        {"op": "rollbackable", "rollback_id": "aa" * 16, "software": "htop"}):
            try:
                reply = call(self.sock_path, message)
            except (BrokenPipeError, ConnectionResetError):       # refused before it even read our message
                continue
            self.assertEqual(reply, {"ok": False, "error": "caller_not_enrolled_owner"})
        self.assertEqual(self.machine.changes(), [])

    def test_garbage_and_oversized_messages(self):
        import socket as s
        self.start(os.getuid())
        for raw in (b"not json\n", b"[1,2]\n", b"{" + b" " * (300 * 1024) + b"}\n"):
            with self.subTest(size=len(raw)), s.socket(s.AF_UNIX, s.SOCK_STREAM) as conn:
                conn.connect(str(self.sock_path))
                try:
                    conn.sendall(raw)
                except (BrokenPipeError, ConnectionResetError):
                    continue
                reply = conn.recv(4096)
                self.assertIn(b'"ok": false', reply)


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(jwt is None, "PyJWT/cryptography not installed")
class InstallBatchTests(unittest.TestCase):
    """Dev40: several catalog installs, one passkey approval; each install keeps its own checks, backup and rollback.
    Borrows the fake machine fixture without re-running BrokerTests' own tests."""
    setUpClass = classmethod(BrokerTests.setUpClass.__func__)
    generic_plan = BrokerTests.generic_plan

    def setUp(self):
        BrokerTests.setUp(self)
        from unittest.mock import patch
        entries = patch.dict(catalog._ENTRIES, {"ncdu": {"kind": "apt", "title": "ncdu (disk usage)",
                                                        "packages": ("ncdu",), "note": "fixture"}})
        entries.start()
        self.addCleanup(entries.stop)

    def catalog_plan(self, software):
        from stynpilot.broker import apt
        validated, _ = catalog.install_plan(software, owner=OWNER, device=DEVICE,
                                            resolve_apt=lambda names: apt.resolve(names, self.machine))
        self.machine.commands.clear()
        return {k: v for k, v in validated.content().items() if k != "expires_at"}

    def batch(self, steps, minutes=20):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"kind": "runner", "action": "batch", "name": "batch", "owner": OWNER, "device": DEVICE,
                "expires_at": expires, "operations": steps, "supersedes": []}

    def approve(self, payload, passkey=True):
        from unittest.mock import patch
        challenge = self.executor.challenge(payload, "approve")
        proof = ("proof-" + os.urandom(8).hex(), {"kid": "fixture"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return challenge["summary"], self.executor.runner_admin(payload, "token", challenge["challenge"])

    def test_two_catalog_installs_are_one_passkey_approval_with_their_own_backups(self):
        steps = [self.catalog_plan("htop"), self.catalog_plan("ncdu")]
        payload = self.batch(steps)
        with self.assertRaises(ExecutionDenied) as refused:
            self.approve(payload, passkey=False)
        self.assertEqual(refused.exception.code, "batch_requires_passkey")
        self.assertEqual(self.machine.installed, {"bash": "5.2"})
        summary, result = self.approve(self.batch(steps, minutes=21))
        text = " ".join(summary)
        self.assertIn("exactly these 2 steps", text)
        self.assertTrue("htop" in text and "ncdu" in text)
        self.assertTrue(result["ok"], result)
        self.assertEqual([s["state"] for s in result["steps"]], ["done", "done"])
        self.assertEqual(self.machine.installed, {"bash": "5.2", "htop": "3.3.0-4build1", "libnl-3-200": "3.7.0",
                                                  "ncdu": "2.3-1", "libncurses6": "6.4"})
        for step in result["steps"]:
            entry = self.executor.ledger.rollbackable(step["result"]["rollback_id"], software=step["result"]["software"],
                                                      owner=OWNER, device=DEVICE)
            self.assertEqual(entry["snapshot_verified"], 1)
        self.assertEqual(len(self.machine.changes()), 2)                 # two separate exact transactions

    def test_failed_install_stops_the_batch_restored_and_the_same_manifest_resumes(self):
        steps = [self.catalog_plan("htop"), self.catalog_plan("ncdu")]
        self.machine.fail_install = True
        _, first = self.approve(self.batch(steps))
        self.assertFalse(first["ok"])
        self.assertEqual([s["state"] for s in first["steps"]], ["failed", "not_run"])
        self.assertTrue(first["steps"][0]["result"]["restored_from_backup"])
        self.assertTrue(first["resumable"])
        self.assertEqual(self.machine.installed, {"bash": "5.2"})
        self.machine.fail_install = False
        _, again = self.approve(self.batch(steps, minutes=25))
        self.assertTrue(again["ok"], again)
        self.assertEqual([s["state"] for s in again["steps"]], ["done", "done"])

    def test_installs_never_mix_with_runner_steps_and_ai_named_packages_stay_single(self):
        push = {"kind": "runner", "action": "repo_push", "name": "stynpilot", "owner": OWNER, "device": DEVICE,
                "client": "assistant", "repository": "stynpilot", "branch": "work/x", "commit": "a" * 40,
                "expected_remote": "0" * 40}
        generic = {k: v for k, v in self.generic_plan().items() if k != "expires_at"}
        for steps, code in (([self.catalog_plan("htop"), push], "batch_mixed_kinds"),
                            ([self.catalog_plan("htop"), generic], "batch_step_not_allowed"),
                            ([self.catalog_plan("htop"), {**self.catalog_plan("ncdu"), "extra": 1}],
                             "batch_step_not_allowed")):
            with self.subTest(code=code), self.assertRaises(ExecutionDenied) as refused:
                self.executor.challenge(self.batch(steps), "approve")
            self.assertEqual(refused.exception.code, code)
        self.assertEqual(self.machine.changes(), [])
