"""The AI-facing runner tools through the real MCP server: request setup/authorization, edit files, run and watch jobs.
Two assistants, one owner, nothing approved by an AI, nothing outside an authorized folder."""
import asyncio
import json
import os
import tempfile
import time
import unittest
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from stynpilot.identity import TokenDenied
from stynpilot.requests import RequestStore
from stynpilot.server.clients import EnrolledClients, RevocationFile
from stynpilot.broker.proof import render_summary
from stynpilot.server.router import LocalOwnership, ReadRouter

try:
    from mcp.server.auth.middleware.auth_context import AuthenticatedUser, auth_context_var
    from mcp.server.auth.provider import AccessToken
    from stynpilot.server.app import create_server
    from stynpilot.server.diag_tools import RateLimit
except ImportError:          # pragma: no cover
    create_server = None

OWNER = "acct_" + "a" * 40
DEVICE = "dtdev_TESTONLYliveDevice"
AUDIENCE = "https://ryzen.example.test/mcp"
BOTH = frozenset({"health.read", "workspace.propose"})
NEW_TOOLS = {"commander_request_runner_setup", "commander_request_workspace_authorization", "commander_request_workspace_removal",
             "runner_status", "workspace_list", "workspace_files", "workspace_read", "jobs_list", "job_status", "job_output",
             "workspace_write", "workspace_edit", "workspace_edit_batch", "workspace_move", "workspace_delete", "job_run", "job_cancel", "runner_selftest"}


@dataclass(frozen=True)
class Who:
    account: str
    scopes: frozenset
    client: str | None = None


class Tokens:
    issuer, audience = "https://issuer.example.test/", AUDIENCE
    valid = {"chatgpt": Who(OWNER, BOTH, "chatgpt-connector"), "claude": Who(OWNER, BOTH, "claude-connector"),
             "readonly": Who(OWNER, frozenset({"health.read"}), "claude-connector"),
             "stranger": Who("acct_" + "b" * 40, BOTH, "chatgpt-connector")}

    def authorize(self, header, required_scope):
        who = self.valid.get(header.removeprefix("Bearer "))
        if who is None or required_scope not in who.scopes:
            raise TokenDenied("denied")
        return who


class Grants:
    def get(self, *, owner_id, device_id):
        if (owner_id, device_id) != (OWNER, DEVICE):
            return None
        return SimpleNamespace(owner_id=OWNER, device_id=DEVICE, revoked=False, scopes=BOTH, expires_at=time.time() + 3600)


class Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class FakeBroker:
    """What the installer's GREEN socket would answer; records every call so tests can see exactly what crossed."""
    def __init__(self):
        self.calls, self.enabled, self.gate, self.workspaces, self.fail = [], False, False, [], None

    def challenge(self, payload, decision):
        # the installer validates the batch and writes the owner's summary; tests can make it refuse
        self.calls.append(("challenge", {"action": payload.get("action"), "decision": decision}))
        if getattr(self, "refuse_challenge", None):
            raise Refused(self.refuse_challenge)
        return {"summary": render_summary(payload), "challenge": "c" * 64}

    def runner(self, call, args=None):
        self.calls.append((call, dict(args or {})))
        if self.fail:
            raise Refused(self.fail)
        if call == "status":
            return {"enabled": self.enabled, "gate_open": self.gate, "workspaces": list(self.workspaces), "recipes": {"git-status": "git status"},
                    "selftest": {"ran": self.gate, "ok": self.gate}}
        if call == "workspaces":
            return {"workspaces": [{"name": w, "enrolled_at": 1} for w in self.workspaces]}
        if call == "lab_enrollment":
            return {"enrolled": False, "ready": True, "repository": args["repository"]}
        if call == "workspace_access_revision":
            return {"workspace_revision": "b" * 64}
        if call == "inference_claim_status":
            return {"claim": getattr(self, "inference_claim", None)}
        if call == "inference_claim":
            self.inference_claim = {"kind": "inference", "job_id": args["job_id"]}
            return {"ok": True}
        if call == "inference_validate":
            if (not self.gate or "local-ai-pilot" not in self.workspaces or
                    getattr(self, "inference_claim", None) != {"kind": "inference", "job_id": args["job_id"]}):
                raise Refused("activity_claim_changed")
            return {"ok": True}
        if call == "local_ai_runtime_capture":
            if args["source"] != "/opt/ollama":
                raise Refused("local_ai_runtime_path_invalid")
            return {"tree_sha256": "e" * 64, "executable_sha256": "f" * 64, "files": 49, "bytes": 123456}
        if call == "local_ai_runtime_start":
            self.runtime_starts = getattr(self, "runtime_starts", 0) + 1
            return {"started": True, "already_running": False}
        if call == "inference_idle_probe":
            if getattr(self, "inference_claim", None) != {"kind": "inference", "job_id": args["job_id"]}:
                raise Refused("activity_claim_changed")
            if getattr(self, "idle_refusal", None):
                raise Refused(self.idle_refusal)
            return {"ok": True, "evidence": {"reason": None, "outcome": "idle"}}
        if call == "inference_finish":
            self.inference_claim = None
            return {"ok": True}
        if call == "run":
            return {"job_id": "a" * 32, "argv": ["/usr/bin/git"], "limits": {}}
        if call == "repository_target":
            return {"origin": "https://gitlab.com/fixture/private.git", "authorization_profile": "d" * 64}
        if call == "repository_archive_shares":
            if set(args) != {"client"}:
                raise Refused("repository_grant_invalid")
            return {"shares": [dict(row) for row in getattr(self, "shares", []) if args["client"] in (row["sharer"], row["recipient"])]}
        if call == "repository_archive_unshare":
            if set(args) != {"client", "archive", "recipient"}:
                raise Refused("repository_grant_invalid")
            return {"ok": True, "removed": True, "recipient": args["recipient"]}
        if call == "gitlab_service_status":            # same exact-keys rule as the installer's _repository_call
            if set(args) != {"purpose"}:
                raise Refused("repository_grant_invalid")
            return {"purpose": args["purpose"], "configured": False, "generation": 4}
        return {"call": call, "args": args}


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class RunnerToolTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        router = ReadRouter(tokens=Tokens(), ownership=LocalOwnership(grants=Grants(), owner_id=OWNER, device_id=DEVICE),
                            read_health=lambda: {"cpu_usage_percent": 1.0})
        state = self.tmp / "state"
        revocations = RevocationFile(state / "revoked-clients.json")
        revocations.provision()
        clients = EnrolledClients([{"client_id": "chatgpt-connector", "name": "chatgpt", "kind": "chatgpt"},
                                   {"client_id": "claude-connector", "name": "claude", "kind": "claude"}], revocations=revocations)
        self.now = [datetime(2026, 11, 22, 17, 0, 5, tzinfo=timezone.utc)]
        self.store = RequestStore(state / "requests.sqlite3", clock=lambda: self.now[0].timestamp())
        self.projects = self.tmp / "StyNpilot-Projects"
        (self.projects / "app").mkdir(parents=True)
        (self.projects / "other").mkdir()
        self.broker = FakeBroker()
        from unittest.mock import Mock
        self.lab_probe = Mock(return_value={"launch_enabled": False, "preflight_checks_passed": True})
        self.readiness = Mock(return_value={"resource_checks_passed": True, "model_pin_verified": True})
        self.limiter = RateLimit(per_minute=1000)
        self.router, self.clients = router, clients
        self.server = RunnerToolTests.make_server(self)

    def make_server(self, **runner_options):
        from contextlib import nullcontext
        return create_server(router=self.router, resource_url=AUDIENCE, allowed_hosts=["ryzen.example.test"],
                             propose=dict(clients=self.clients, store=self.store, approval_url="https://ryzen.example.test/app",
                                          clock=lambda: self.now[0]),
                             runner=dict(broker=self.broker, projects_dir=str(self.projects), clock=lambda: self.now[0],
                                         limiter=self.limiter, lab_probe=self.lab_probe, inference_readiness_probe=self.readiness,
                                         inference_worker_lease=nullcontext, **runner_options))

    def call(self, name, arguments, token="chatgpt"):
        who = Tokens.valid[token]
        marker = auth_context_var.set(AuthenticatedUser(AccessToken(token=token, client_id=who.client or "unidentified-client", scopes=sorted(who.scopes))))
        try:
            result = asyncio.run(self.server.call_tool(name, arguments))
        finally:
            auth_context_var.reset(marker)
        if isinstance(result, tuple) and isinstance(result[1], dict) and "ok" in result[1]:
            return result[1]
        content = result[0] if isinstance(result, tuple) else result
        return json.loads(content[0].text)

    def d(self, **kw):
        return dict(device_id=DEVICE, **kw)

    def authorize(self, *names):
        self.broker.enabled, self.broker.gate = True, True
        self.broker.workspaces = list(names)

    # -- the tool list ---------------------------------------------------------------------------------
    def test_the_new_tools_are_listed_and_none_can_approve_or_run_a_free_command(self):
        names = {t.name for t in asyncio.run(self.server.list_tools())}
        self.assertTrue(NEW_TOOLS <= names)
        self.assertFalse(any(w in n for n in NEW_TOOLS for w in ("approve", "review", "execute", "shell", "sudo", "exec")))
        from stynpilot.server.propose_tools import PROPOSE_ONLY_TOOLS, RUNNER_WRITE_TOOLS
        self.assertLessEqual(RUNNER_WRITE_TOOLS, PROPOSE_ONLY_TOOLS)
        for reader in ("runner_status", "workspace_list", "workspace_files", "workspace_read", "jobs_list", "job_status", "job_output"):
            self.assertNotIn(reader, RUNNER_WRITE_TOOLS)

    def test_capabilities_keep_legacy_permissions_and_validate_exact_input(self):
        def invoke(operation, arguments, token="chatgpt", version=1):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=version), token)

        manifest = self.call("stynpilot_capabilities", self.d(), "readonly")["result"]
        self.assertEqual(manifest["api_version"], 1)
        operations = {op["name"]: op for op in manifest["operations"]}
        self.assertEqual(operations["dev-lab.request-enrollment"]["permission"], "YELLOW")
        self.assertEqual(operations["workspace.request-deckplay-access"]["permission"], "YELLOW")
        self.assertFalse(operations["dev-lab.evidence"]["input_schema"]["additionalProperties"])
        self.assertEqual(invoke("workspace.list", {}, "readonly"), self.call("workspace_list", self.d(), "readonly"))
        self.broker.calls.clear()
        for operation, arguments, code in (
                ("dev-lab.evidence", {"job_id": "a" * 32, "limit": "10"}, "capability_arguments_invalid"),
                ("dev-lab.evidence", {"job_id": "a" * 32, "client": "claude-connector"}, "capability_arguments_invalid"),
                ("dev-lab.evidence", {"job_id": "a" * 32, "offset": False}, "capability_arguments_invalid"),
                ("job_run", {}, "capability_arguments_invalid"),          # Dev53: legacy tools are operations too
                ("no_such_tool", {}, "capability_unknown_or_version_unsupported")):
            self.assertEqual(invoke(operation, arguments)["error"], code)
        self.assertFalse(invoke("workspace.list", {}, version=2)["ok"])
        self.assertFalse(invoke("dev-lab.evidence", {"job_id": "a" * 32}, "readonly")["ok"])
        self.assertFalse(invoke("dev-lab.request-enrollment", {"repository": "bam5693/stynpilot"}, "readonly")["ok"])
        access = {"name": "deckplay-hq", "client_ids": ["claude-connector"]}
        self.assertFalse(invoke("workspace.request-deckplay-access", access, "readonly")["ok"])
        self.assertFalse(invoke("workspace.request-deckplay-access", {**access, "name": "stynpilot"})["ok"])
        self.assertEqual(self.broker.calls, [])
        self.assertTrue(invoke("dev-lab.evidence", {"job_id": "a" * 32}, "claude")["ok"])
        self.assertEqual(self.broker.calls[-1], ("lab_job_output", {"client": "claude-connector", "job": "a" * 32,
                                                                   "offset": 0, "limit": 8192}))
        pending = invoke("dev-lab.request-enrollment", {"repository": "bam5693/stynpilot"})["result"]
        self.assertEqual(pending["state"], "pending")
        self.assertFalse(pending["approved_by_ai"])
        share = invoke("workspace.request-deckplay-access", access)["result"]
        self.assertEqual(share["state"], "pending")
        self.assertFalse(share["approved_by_ai"])
        self.assertEqual(self.store.payload(share["request_id"])["workspace_revision"], "b" * 64)

    def test_deckplay_credential_status_sends_only_the_purpose_the_installer_accepts(self):
        # Dev35 live regression: the stable operation added "client" and the installer answered repository_grant_invalid.
        from unittest.mock import Mock
        from stynpilot.broker.executor import ExecutionDenied, Executor

        def invoke(arguments, token="claude"):
            return self.call("stynpilot_invoke", self.d(operation="repository.deckplay-credential-status", arguments=arguments,
                                                        version=1), token)
        repositories = Mock()
        repositories.service_status.side_effect = lambda purpose: {"purpose": purpose, "configured": True, "generation": 7}
        installer = SimpleNamespace(repositories=repositories, passkeys=object(), _private_floor_ready=lambda: True)
        for purpose in ("intake", "publisher"):
            with self.subTest(purpose=purpose):
                self.broker.calls.clear()
                reply = invoke({"purpose": purpose})
                self.assertTrue(reply["ok"], reply)
                self.assertEqual(reply["result"]["purpose"], purpose)
                self.assertEqual(self.broker.calls, [("gitlab_service_status", {"purpose": purpose})])
                # what crossed the socket is exactly what the REAL installer handler accepts
                answer = Executor._repository_call(installer, *self.broker.calls[-1])
                self.assertEqual(answer["purpose"], purpose)
                self.assertNotIn("glpat-", repr(answer))
        with self.assertRaises(ExecutionDenied):
            Executor._repository_call(installer, "gitlab_service_status", {"purpose": "intake", "client": "claude-connector"})
        self.broker.calls.clear()
        for arguments in ({}, {"purpose": "admin"}, {"purpose": "intake", "client": "chatgpt-connector"}, {"purpose": 1}):
            with self.subTest(arguments=arguments):
                self.assertEqual(invoke(arguments)["error"], "capability_arguments_invalid")
        self.assertFalse(invoke({"purpose": "intake"}, "readonly")["ok"])
        self.assertEqual(self.broker.calls, [])
        # enrollment and revocation requests are unchanged: pending, owner-approved, bound to the current generation
        for action in ("enroll", "revoke"):
            pending = self.call("stynpilot_invoke", self.d(operation="repository.request-deckplay-credential",
                                                           arguments={"purpose": "intake", "action": action}, version=1),
                                "claude")["result"]
            self.assertEqual(pending["state"], "pending")
            self.assertFalse(pending["approved_by_ai"])
            payload = self.store.payload(pending["request_id"])
            self.assertEqual((payload["purpose"], payload["generation"], payload["client"]), ("intake", 4, "claude-connector"))

    def share_server(self):
        from contextlib import nullcontext
        from unittest.mock import Mock
        manifest = "ab" * 32
        archives = Mock()
        archives.inspect.side_effect = lambda method, client, *args: method(client, *args)

        def binding(client, archive_id):
            if client != "chatgpt-connector" or archive_id != manifest[:32]:
                raise RuntimeError("archive_not_found")
            return {"manifest_sha256": manifest, "repository": "deckplay-gitlab"}
        archives.share_binding.side_effect = binding
        server = create_server(router=self.router, resource_url=AUDIENCE, allowed_hosts=["ryzen.example.test"],
                               propose=dict(clients=self.clients, store=self.store, approval_url="https://ryzen.example.test/app",
                                            clock=lambda: self.now[0]),
                               runner=dict(broker=self.broker, projects_dir=str(self.projects), clock=lambda: self.now[0],
                                           limiter=self.limiter, lab_probe=self.lab_probe, inference_readiness_probe=self.readiness,
                                           inference_worker_lease=nullcontext, archive_store=archives))
        return server, manifest

    def test_archive_share_is_a_yellow_request_naming_the_exact_archive_and_recipient(self):
        self.server, manifest = self.share_server()

        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        ops = {op["name"]: op for op in self.call("stynpilot_capabilities", self.d(), "readonly")["result"]["operations"]}
        self.assertEqual((ops["repository.request-archive-share"]["permission"], ops["repository.archive-shares"]["permission"],
                          ops["repository.archive-unshare"]["permission"]), ("YELLOW", "GREEN", "GREEN"))
        pending = invoke("repository.request-archive-share", {"archive_id": manifest[:32], "recipient": "claude", "days": 7})
        self.assertTrue(pending["ok"], pending)
        result = pending["result"]
        self.assertEqual(result["state"], "pending")
        self.assertFalse(result["approved_by_ai"])
        self.assertIn("/approve/", result["owner_approval_url"])
        payload = self.store.payload(result["request_id"])
        self.assertEqual({k: payload[k] for k in ("action", "name", "client", "recipient", "repository", "archive_id",
                                                   "manifest_sha256", "days", "origin", "authorization_profile")},
                         {"action": "repository_archive_share", "name": "archive-share", "client": "chatgpt-connector",
                          "recipient": "claude-connector", "repository": "deckplay-gitlab", "archive_id": manifest[:32],
                          "manifest_sha256": manifest, "days": 7, "origin": "https://gitlab.com/fixture/private.git",
                          "authorization_profile": "d" * 64})
        summary = " ".join(self.store.status(result["request_id"], owner=OWNER, device=DEVICE).get("summary", []))
        self.assertIn("claude-connector", summary + json.dumps(render_summary(payload)))
        for arguments, code in (({"archive_id": manifest[:32], "recipient": "chatgpt", "days": 7}, "archive_share_recipient_invalid"),
                                ({"archive_id": manifest[:32], "recipient": "nobody", "days": 7}, "archive_share_recipient_invalid"),
                                ({"archive_id": manifest[:32], "recipient": "claude", "days": 31}, "capability_arguments_invalid"),
                                ({"archive_id": manifest[:32], "recipient": "claude", "days": 7, "client": "x"},
                                 "capability_arguments_invalid")):
            with self.subTest(arguments=arguments):
                self.assertEqual(invoke("repository.request-archive-share", arguments)["error"], code)
        self.assertFalse(invoke("repository.request-archive-share",
                                {"archive_id": manifest[:32], "recipient": "chatgpt", "days": 7}, "claude")["ok"])
        self.assertFalse(invoke("repository.request-archive-share",
                                {"archive_id": manifest[:32], "recipient": "claude", "days": 7}, "readonly")["ok"])

    def test_archive_shares_list_and_unshare_resolve_the_exact_manifest(self):
        self.server, manifest = self.share_server()

        def invoke(operation, arguments, token="claude"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        self.broker.shares = [{"manifest_sha256": manifest, "sharer": "chatgpt-connector", "recipient": "claude-connector",
                               "repository": "deckplay-gitlab", "expires": 1}]
        self.broker.calls.clear()
        self.assertEqual(invoke("repository.archive-shares", {})["result"]["shares"][0]["sharer"], "chatgpt-connector")
        self.assertEqual(self.broker.calls[-1], ("repository_archive_shares", {"client": "claude-connector"}))
        done = invoke("repository.archive-unshare", {"archive_id": manifest[:32], "recipient": "claude"})
        self.assertTrue(done["ok"], done)
        self.assertEqual(self.broker.calls[-1], ("repository_archive_unshare", {"client": "claude-connector",
                                                                               "archive": manifest, "recipient": "claude-connector"}))
        self.assertEqual(invoke("repository.archive-unshare", {"archive_id": "c" * 32, "recipient": "claude"})["error"],
                         "archive_share_not_found")
        self.assertFalse(invoke("repository.archive-unshare", {"archive_id": manifest[:32], "recipient": "claude"},
                                "readonly")["ok"])

    def test_batch_groups_own_pending_requests_into_one_owner_approval(self):
        self.server, manifest = self.share_server()

        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        rids = [invoke("repository.request-archive-share", {"archive_id": manifest[:32], "recipient": r, "days": d})
                ["result"]["request_id"] for r, d in (("claude", 7), ("claude", 3))]
        self.assertEqual(len(set(rids)), 2)
        ops = {op["name"]: op for op in self.call("stynpilot_capabilities", self.d(), "readonly")["result"]["operations"]}
        self.assertEqual(ops["approvals.request-batch"]["permission"], "YELLOW")
        filed = invoke("approvals.request-batch", {"request_ids": rids})
        self.assertTrue(filed["ok"], filed)
        batch = filed["result"]
        self.assertEqual((batch["state"], batch["approved_by_ai"]), ("pending", False))
        self.assertIn("/approve/" + batch["request_id"], batch["owner_approval_url"])
        self.assertIn("exactly these 2 steps", batch["summary"][0])
        payload = self.store.payload(batch["request_id"])
        self.assertEqual(payload["supersedes"], rids)
        singles = [{k: v for k, v in self.store.payload(rid).items() if k != "expires_at"} for rid in rids]
        self.assertEqual(payload["operations"], singles)                         # exactly the reviewed steps
        for rid in rids:                                                         # can no longer be approved alone
            status = self.store.status(rid, owner=OWNER, device=DEVICE)
            self.assertEqual((status["state"], status["result"]["superseded_by"]), ("superseded", batch["request_id"]))
            self.assertFalse(self.store.transition(rid, "pending", "approved"))
        again = invoke("approvals.request-batch", {"request_ids": rids})
        self.assertEqual(again["error"], "batch_request_not_replaceable")       # already folded into a batch
        # someone else's requests, unknown requests, one request, and an installer refusal file nothing
        other = invoke("repository.request-archive-share", {"archive_id": manifest[:32], "recipient": "claude", "days": 5})
        mine = other["result"]["request_id"]
        self.assertFalse(invoke("approvals.request-batch", {"request_ids": [mine, "f" * 64]})["ok"])
        self.assertFalse(invoke("approvals.request-batch", {"request_ids": [mine, rids[0]]}, "claude")["ok"])
        self.assertEqual(invoke("approvals.request-batch", {"request_ids": [mine]})["error"], "capability_arguments_invalid")
        self.assertEqual(invoke("approvals.request-batch", {})["error"], "batch_invalid")
        self.assertEqual(invoke("approvals.request-batch", {"request_ids": [mine, mine]})["error"], "batch_invalid")
        self.broker.refuse_challenge = "repository_grant_invalid"
        fourth = invoke("repository.request-archive-share", {"archive_id": manifest[:32], "recipient": "claude", "days": 4})
        self.assertEqual(invoke("approvals.request-batch", {"request_ids": [mine, fourth["result"]["request_id"]]})["error"],
                         "repository_grant_invalid")
        self.assertEqual(self.store.status(mine, owner=OWNER, device=DEVICE)["state"], "pending")   # untouched
        self.broker.refuse_challenge = None
        self.assertFalse(invoke("approvals.request-batch", {"request_ids": [mine, fourth["result"]["request_id"]]},
                                "readonly")["ok"])

    def test_deckplay_publication_is_a_yellow_request_bound_to_the_approved_checkout(self):
        from stynpilot import deckplay_snapshot, repo_git
        from stynpilot.server.clients import Proposer
        plan = {"archive_id": "a" * 32, "source": {"provider": "github", "url": repo_git.DECKPLAY_ORIGIN},
                "source_bundle_sha256": "b" * 64, "ref": "refs/heads/test/staging-reporting",
                "source_commit": "0" * 39 + "e", "workspace": "deckplay-hq", "policy": deckplay_snapshot.POLICY,
                "source_tree": "c" * 40, "entry_count": 1, "scanned_bytes": 8,
                "blocked": dict.fromkeys(("protected", "nonregular", "oversize", "binary", "sensitive"), 0),
                "eligible": True}
        digest = deckplay_snapshot.plan_digest(plan)
        checkout = {"kind": "runner", "action": "deckplay_checkout", "name": "deckplay-hq", "owner": OWNER,
                    "device": DEVICE, "client": "chatgpt-connector", "workspace_clients": ["chatgpt-connector"],
                    "workspace_revision": "b" * 64, "plan": plan, "plan_sha256": digest,
                    "expires_at": "2026-11-22T17:20:00Z"}
        receipt, _ = self.store.submit(kind="runner", software="deckplay-checkout-x", device=DEVICE, owner=OWNER,
                                       proposer=Proposer("chatgpt-connector", "chatgpt", "chatgpt", OWNER), payload=checkout,
                                       summary=["fixture"], expires=self.now[0].timestamp() + 600)

        def invoke(arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation="deckplay.request-publish", arguments=arguments,
                                                        version=1), token)
        args = {"checkout_request_id": receipt["request_id"], "branch": "test/stynpilot-staging-fix",
                "work_commit": "1" * 40, "work_tree": "d" * 40, "expected_remote": "0" * 40,
                "anchor_ref": "refs/heads/test/staging-reporting"}
        ops = {op["name"]: op for op in self.call("stynpilot_capabilities", self.d(), "readonly")["result"]["operations"]}
        self.assertEqual(ops["deckplay.request-publish"]["permission"], "YELLOW")
        filed = invoke(args)
        self.assertTrue(filed["ok"], filed)
        self.assertFalse(filed["result"]["approved_by_ai"])
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual({k: payload[k] for k in ("action", "client", "plan_sha256", "branch", "destination", "anchor_ref")},
                         {"action": "deckplay_publish", "client": "chatgpt-connector", "plan_sha256": digest,
                          "branch": "test/stynpilot-staging-fix", "destination": "github",
                          "anchor_ref": "refs/heads/test/staging-reporting"})
        self.assertEqual(payload["plan"], plan)                       # from the stored request, not the caller
        self.assertIn(("challenge", {"action": "deckplay_publish", "decision": "approve"}), self.broker.calls)
        for changed in ({**args, "branch": "main"}, {**args, "branch": "work/other"}, {**args, "plan": plan},
                        {**args, "work_tree": "D" * 40}, {**args, "anchor_ref": "main"}):
            self.assertEqual(invoke(changed)["error"], "capability_arguments_invalid", changed)
        self.assertEqual(invoke({**args, "checkout_request_id": "f" * 64})["error"],
                         "deckplay_publication_provenance_unavailable")
        self.assertFalse(invoke(args, "readonly")["ok"])

    def test_only_the_assistant_that_filed_a_release_can_cancel_it(self):
        from unittest.mock import Mock
        from stynpilot.server.clients import Proposer
        proposer = Proposer("chatgpt-connector", "chatgpt", "chatgpt", OWNER)
        receipt, _ = self.store.submit(kind="release", software="stynpilot-release-0-1-0-dev62", device=DEVICE,
                                       owner=OWNER, proposer=proposer,
                                       payload={"kind": "release", "owner": OWNER, "device": DEVICE, "intent": {},
                                                "expires_at": "2026-11-22T18:00:00Z"},
                                       summary=["fixture"], expires=self.now[0].timestamp() + 600)
        rid = receipt["request_id"]
        self.broker.release_abandon = Mock(return_value={"ok": True, "request_id": rid})
        refused = self.call("commander_abandon_stynpilot_release", self.d(request_id=rid), "claude")
        self.assertEqual(refused["error"], "release_not_yours_to_cancel")
        self.assertEqual(self.call("commander_abandon_stynpilot_release", self.d(request_id="e" * 64))["error"],
                         "unknown_request")
        self.broker.release_abandon.assert_not_called()
        self.assertTrue(self.call("commander_abandon_stynpilot_release", self.d(request_id=rid))["ok"])
        self.broker.release_abandon.assert_called_once_with(rid)

    def test_catalog_install_requests_can_be_grouped_into_one_owner_approval(self):
        from stynpilot.server.clients import Proposer
        proposer = Proposer("chatgpt-connector", "chatgpt", "chatgpt", OWNER)
        rids = []
        for software, package in (("htop", "htop"), ("sqlite3", "sqlite3")):
            plan = {"schema": 1, "owner": OWNER, "device": DEVICE, "software": software,
                    "steps": [{"kind": "apt", "packages": [{"name": package, "version": "1.0"}]}],
                    "backup": "required-before-mutation", "rollback": "restore-verified-snapshot",
                    "expires_at": "2026-11-22T18:00:00Z"}
            receipt, _ = self.store.submit(kind="install", software=software, device=DEVICE, owner=OWNER,
                                           proposer=proposer, payload=plan, summary=["fixture"],
                                           expires=self.now[0].timestamp() + 600)
            rids.append(receipt["request_id"])

        def invoke(arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation="approvals.request-batch", arguments=arguments,
                                                        version=1), token)
        self.assertFalse(invoke({"request_ids": rids}, "claude")["ok"])             # only the filer's own requests
        filed = invoke({"request_ids": rids})
        self.assertTrue(filed["ok"], filed)
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual([step["software"] for step in payload["operations"]], ["htop", "sqlite3"])
        self.assertTrue(all("expires_at" not in step for step in payload["operations"]))
        for rid in rids:
            self.assertEqual(self.store.status(rid, owner=OWNER, device=DEVICE)["state"], "superseded")

    def test_lab_and_local_ai_cycle_is_reachable_through_the_stable_tools(self):
        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        ops = {op["name"]: op for op in self.call("stynpilot_capabilities", self.d(), "readonly")["result"]["operations"]}
        for name in ("dev-lab.status", "dev-lab.prepare", "dev-lab.start", "dev-lab.jobs", "dev-lab.job-status",
                     "dev-lab.cancel", "local-ai.readiness", "local-ai.submit", "local-ai.status", "local-ai.cancel"):
            self.assertEqual(ops[name]["permission"], "GREEN", name)
        self.assertTrue(invoke("dev-lab.status", {}, "readonly")["ok"])
        start = {"repository": "bam5693/stynpilot", "commit": "a" * 40, "artifact_sha256": "b" * 64}
        self.assertTrue(invoke("dev-lab.start", start)["ok"])
        self.assertIn(("lab_start", {"client": "chatgpt-connector", **start, "scenario": "offline_normal"}),
                      self.broker.calls)
        self.assertTrue(invoke("dev-lab.cancel", {"job_id": "c" * 32})["ok"])
        self.assertIn(("lab_cancel", {"client": "chatgpt-connector", "job": "c" * 32}), self.broker.calls)
        for operation, arguments in (("dev-lab.start", {**start, "commit": "main"}),
                                     ("dev-lab.cancel", {"job_id": "../x"}),
                                     ("dev-lab.prepare", {"repository": "other/repo", "commit": "a" * 40, "version": "1"}),
                                     ("local-ai.submit", {"prompt": "x" * 9000}),
                                     ("local-ai.status", {"job_id": "short"})):
            self.assertEqual(invoke(operation, arguments)["error"], "capability_arguments_invalid", operation)
        self.assertFalse(invoke("dev-lab.start", start, "readonly")["ok"])
        self.assertFalse(invoke("local-ai.submit", {"prompt": "hi"}, "readonly")["ok"])

    def test_local_ai_containment_is_one_fixed_yellow_request(self):
        def invoke(arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation="local-ai.request-containment", arguments=arguments,
                                                        version=1), token)
        filed = invoke({})
        self.assertTrue(filed["ok"], filed)
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual({k: payload[k] for k in ("action", "name", "client")},
                         {"action": "local_ai_contain", "name": "stynpilot-local-ollama", "client": "chatgpt-connector"})
        undo = invoke({"rollback_request_id": filed["result"]["request_id"]})
        self.assertEqual(self.store.payload(undo["result"]["request_id"])["contain_request"], filed["result"]["request_id"])
        for bad in ({"limits": "none"}, {"rollback_request_id": "x"}):
            self.assertEqual(invoke(bad)["error"], "capability_arguments_invalid")
        self.assertFalse(invoke({}, "readonly")["ok"])

    def test_mirror_sync_request_is_built_only_from_the_installers_plan(self):
        plan = {"source": {"refs/heads/main": "a" * 40, "refs/heads/test/x": "b" * 40, "refs/heads/old": "c" * 40},
                "destinations": {"gitlab": {"updates": {"refs/heads/main": "d" * 40, "refs/heads/test/x": "0" * 40},
                                            "diverged": ["refs/heads/old"]},
                                 "pi": {"updates": {"refs/heads/test/x": "0" * 40}, "diverged": []}},
                "generation": "9" * 64, "pi_url": "https://pi.example.ts.net/o/deckplay-hq.git", "pi_generation": "7" * 64}
        self.broker.runner = (lambda original: lambda call, args=None: (
            dict(plan) if call == "mirror_plan" else original(call, args)))(self.broker.runner)

        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        ops = {op["name"]: op for op in self.call("stynpilot_capabilities", self.d(), "readonly")["result"]["operations"]}
        self.assertEqual((ops["repository.mirror-plan"]["permission"], ops["repository.request-mirror-sync"]["permission"],
                          ops["repository.request-mirror-destination"]["permission"]), ("GREEN", "YELLOW", "YELLOW"))
        self.assertTrue(invoke("repository.mirror-plan", {})["ok"])
        filed = invoke("repository.request-mirror-sync", {"destinations": ["gitlab", "pi"]})
        self.assertTrue(filed["ok"], filed)
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual(payload["refs"], {"refs/heads/main": "a" * 40, "refs/heads/test/x": "b" * 40})
        self.assertEqual(payload["expected"], {"gitlab": plan["destinations"]["gitlab"]["updates"],
                                               "pi": {"refs/heads/test/x": "0" * 40}})
        self.assertEqual((payload["generation"], payload["pi_url"], payload["pi_generation"]),
                         ("9" * 64, plan["pi_url"], "7" * 64))
        only_pi = self.store.payload(invoke("repository.request-mirror-sync", {"destinations": ["pi"]})["result"]["request_id"])
        self.assertEqual((only_pi["generation"], list(only_pi["expected"])), (None, ["pi"]))
        self.assertEqual(invoke("repository.request-mirror-sync", {"destinations": ["gitlab"], "refs": ["refs/heads/old"]})
                         ["error"], "mirror_already_in_sync")
        for bad in ({"destinations": ["github"]}, {"destinations": []}, {"destinations": ["pi"], "refs": ["main"]}):
            self.assertEqual(invoke("repository.request-mirror-sync", bad)["error"], "capability_arguments_invalid")
        self.assertEqual(invoke("repository.request-mirror-destination", {"url": "http://pi/x/y.git"})["error"],
                         "capability_arguments_invalid")
        self.assertFalse(invoke("repository.request-mirror-sync", {"destinations": ["pi"]}, "readonly")["ok"])

    def test_dependency_fetch_is_green_and_passes_only_names(self):
        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        ops = {op["name"]: op for op in self.call("stynpilot_capabilities", self.d(), "readonly")["result"]["operations"]}
        for name in ("deps.fetch-npm", "deps.fetch-status", "deps.fetch-cancel"):
            self.assertEqual(ops[name]["permission"], "GREEN")
        self.assertTrue(invoke("deps.fetch-npm", {"workspace": "app"})["ok"])
        self.assertIn(("deps_fetch_npm", {"workspace": "app", "client": "chatgpt-connector"}), self.broker.calls)
        for bad in ({"workspace": "../x"}, {"workspace": "app", "registry": "https://evil.example/"}):
            self.assertEqual(invoke("deps.fetch-npm", bad)["error"], "capability_arguments_invalid")
        self.assertFalse(invoke("deps.fetch-npm", {"workspace": "app"}, "readonly")["ok"])

    def test_opencode_job_runs_only_under_the_claim_with_its_own_relay_and_releases_both(self):
        from stynpilot import local_ai
        relay_dir = self.tmp / "relay"
        self.server = self.make_server(relay_dir=str(relay_dir), coding_poll=0.05)
        self.broker.workspaces, self.broker.enabled, self.broker.gate = [local_ai.WORKSPACE, "app"], True, True
        state = {"job": "running", "socket_seen": None}
        original = self.broker.runner

        def runner(call, args=None):
            if call in ("inference_claim", "inference_validate", "inference_idle_probe", "inference_finish"):
                self.broker.calls.append((call, dict(args)))
                return {"ok": True}
            if call == "coding_run":
                self.broker.calls.append((call, dict(args)))
                sock = relay_dir / (args["relay_id"] + ".sock")
                state["socket_seen"] = sock.exists()
                state["job_id"] = args["job_id"]                  # chosen by the owner side before asking
                return {"job_id": args["job_id"], "argv": [], "limits": {}}
            if call == "coding_job_state":                        # the watcher needs no client privilege
                self.assertEqual(set(args), {"job_id"})
                return {"state": state["job"], "stopped": state.get("stopped", False)}
            return original(call, args)
        self.broker.runner = runner
        ops = {op["name"]: op for op in self.call("stynpilot_capabilities", self.d(), "readonly")["result"]["operations"]}
        self.assertEqual((ops["local-ai.code"]["permission"], ops["local-ai.request-opencode-install"]["permission"]),
                         ("GREEN", "YELLOW"))

        def invoke(arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation="local-ai.code", arguments=arguments, version=1), token)
        started = invoke({"workspace": "app", "task_file": "tasks/TASK.md"})
        self.assertTrue(started["ok"], started)
        self.assertEqual(started["result"]["job_id"], state["job_id"])
        self.assertRegex(state["job_id"], "^[0-9a-f]{32}$")
        calls = [c for c, _ in self.broker.calls]
        self.assertLess(calls.index("inference_claim"), calls.index("coding_run"))
        run_args = dict(self.broker.calls)["coding_run"]
        claim_args = next(a for c, a in self.broker.calls if c == "inference_claim")
        self.assertEqual(claim_args["coding_job_id"], run_args["job_id"])        # review B1: bound before launch
        self.assertEqual((run_args["recipe"], run_args["args"], run_args["workspace"]), ("opencode-run", ["tasks/TASK.md"], "app"))
        self.assertTrue(state["socket_seen"])
        self.assertEqual(invoke({"workspace": "app", "task_file": "x.md"})["error"], "local_ai_busy")   # one at a time
        state["job"] = "cancelled"                       # written before the kill: NOT yet proven stopped
        import time as _time
        _time.sleep(0.3)
        self.assertNotIn("inference_finish", [c for c, _ in self.broker.calls])
        self.assertTrue((relay_dir / (run_args["relay_id"] + ".sock")).exists())
        state["job"], state["stopped"] = "done", True
        for _ in range(100):
            if "inference_finish" in [c for c, _ in self.broker.calls]:
                break
            import time as _time
            _time.sleep(0.02)
        self.assertIn(("inference_finish", {"job_id": run_args["relay_id"]}), self.broker.calls)
        self.assertFalse((relay_dir / (run_args["relay_id"] + ".sock")).exists())
        self.readiness.return_value = {"resource_checks_passed": False, "model_pin_verified": True}
        _time.sleep(0.1)
        self.assertEqual(invoke({"workspace": "app", "task_file": "x.md"})["error"], "local_ai_containment_required")
        for bad in ({"workspace": "../x", "task_file": "a"}, {"workspace": "app", "task_file": "/etc/passwd"}):
            self.assertEqual(invoke(bad)["error"], "capability_arguments_invalid")
        self.assertFalse(invoke({"workspace": "app", "task_file": "t.md"}, "readonly")["ok"])

    def test_opencode_install_is_one_yellow_request(self):
        filed = self.call("stynpilot_invoke", self.d(operation="local-ai.request-opencode-install", arguments={},
                                                     version=1), "chatgpt")
        self.assertTrue(filed["ok"], filed)
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual((payload["action"], payload["name"]), ("tool_install", "opencode"))
        self.assertFalse(filed["result"]["approved_by_ai"])

    def test_four_distinct_push_requests_become_one_owner_approval(self):
        """Dev39 review B1, through the public push tool exactly as an assistant uses it."""
        def push(n, token="claude"):
            return self.call("commander_request_stynpilot_push", self.d(repository="stynpilot",
                             branch="work/claude-batch-%d" % n, commit=("%x" % n) * 40, expected_remote="0" * 40), token)
        receipts = [push(n) for n in range(1, 5)]
        self.assertTrue(all(r["ok"] for r in receipts), receipts)
        rids = [r["result"]["request_id"] for r in receipts]
        self.assertEqual(len(set(rids)), 4)                                     # four different pushes, four requests
        self.assertEqual(push(1)["result"]["request_id"], rids[0])               # the same push again is the same request
        self.assertNotIn(rids[0], [push(1, "chatgpt")["result"]["request_id"]])   # never another client's receipt
        filed = self.call("stynpilot_invoke", self.d(operation="approvals.request-batch",
                                                     arguments={"request_ids": rids}, version=1), "claude")
        self.assertTrue(filed["ok"], filed)
        batch = self.store.payload(filed["result"]["request_id"])
        self.assertEqual([step["branch"] for step in batch["operations"]], ["work/claude-batch-%d" % n for n in range(1, 5)])
        self.assertEqual([step["commit"] for step in batch["operations"]], [("%x" % n) * 40 for n in range(1, 5)])
        self.assertTrue(all("expires_at" not in step and step["client"] == "claude-connector" for step in batch["operations"]))
        self.assertEqual(batch["supersedes"], rids)
        for rid in rids:
            self.assertEqual(self.store.status(rid, owner=OWNER, device=DEVICE)["state"], "superseded")
        summary = filed["result"]["summary"]
        self.assertIn("exactly these 4 steps", summary[0])
        for n in range(1, 5):
            self.assertTrue(any("work/claude-batch-%d" % n in line for line in summary))
        # the other client cannot see, group or resume these
        self.assertFalse(self.call("stynpilot_invoke", self.d(operation="approvals.request-batch",
                                   arguments={"resume_request_id": filed["result"]["request_id"]}, version=1), "chatgpt")["ok"])

    def test_a_stopped_batch_can_be_resumed_as_one_new_approval(self):
        self.server, manifest = self.share_server()

        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        rids = [invoke("repository.request-archive-share", {"archive_id": manifest[:32], "recipient": "claude", "days": d})
                ["result"]["request_id"] for d in (7, 3)]
        first = invoke("approvals.request-batch", {"request_ids": rids})["result"]["request_id"]
        self.assertEqual(invoke("approvals.request-batch", {"resume_request_id": first})["error"], "batch_not_resumable")
        self.assertTrue(self.store.transition(first, "pending", "approved"))
        self.assertTrue(self.store.transition(first, "approved", "running"))
        self.assertTrue(self.store.transition(first, "running", "failed", result={"ok": False, "stopped": "x"}))
        resumed = invoke("approvals.request-batch", {"resume_request_id": first})
        self.assertTrue(resumed["ok"], resumed)
        new = self.store.payload(resumed["result"]["request_id"])
        self.assertEqual(new["operations"], self.store.payload(first)["operations"])   # same manifest, fresh expiry
        self.assertEqual(new["supersedes"], [])
        self.assertNotEqual(resumed["result"]["request_id"], first)
        self.assertFalse(invoke("approvals.request-batch", {"resume_request_id": first}, "claude")["ok"])

    def test_existing_http_client_discovers_an_added_operation_with_same_tool_catalog(self):
        from contextlib import AsyncExitStack
        from unittest.mock import patch
        import httpx
        from stynpilot.server import capabilities

        register = capabilities.register
        def earlier(server, *, operations, **kwargs):
            register(server, operations=tuple(op for op in operations if not op.name.startswith("job.")), **kwargs)

        with patch.object(capabilities, "register", side_effect=earlier):
            old = self.make_server().streamable_http_app()
        new = self.server.streamable_http_app()

        async def exercise():
            current = old
            async def app(scope, receive, send):
                await current(scope, receive, send)
            headers = {"Authorization": "Bearer chatgpt", "Accept": "application/json, text/event-stream",
                       "MCP-Protocol-Version": "2025-03-26"}
            async with AsyncExitStack() as contexts:
                for entry in (old, new):
                    await contexts.enter_async_context(entry.router.lifespan_context(entry))
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                             base_url="https://ryzen.example.test", headers=headers) as client:
                    async def rpc(method, params):
                        reply = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                        reply.raise_for_status()
                        return reply.json()["result"]
                    async def tool(name, **args):
                        result = await rpc("tools/call", {"name": name, "arguments": self.d(**args)})
                        return result.get("structuredContent") or json.loads(result["content"][0]["text"])
                    names = await rpc("tools/list", {})
                    job_id = "a" * 32
                    status = dict(operation="job.status", version=1, arguments={"job_id": job_id})
                    self.assertFalse((await tool("stynpilot_invoke", **status))["ok"])
                    current = new
                    discovered = await tool("stynpilot_capabilities")
                    available = {entry["name"]: entry for entry in discovered["result"]["operations"]}
                    self.assertTrue({"services.discover", "automation.status", "software.profile-status",
                                     "local-ai.code", "job.run", "job.status", "job.output", "job.cancel"} <= available.keys())
                    self.assertEqual(available["job.cancel"]["required_scope"], "workspace.propose")
                    self.assertEqual((await tool("stynpilot_invoke", **status))["result"]["call"], "job_status")
                    for operation, legacy in (("job.output", "job_output"), ("job.cancel", "job_cancel")):
                        reply = await tool("stynpilot_invoke", operation=operation, version=1, arguments={"job_id": job_id})
                        self.assertEqual(reply["result"]["call"], legacy)
                    reply = await tool("stynpilot_invoke", operation="services.discover", version=1, arguments={})
                    self.assertEqual(reply["result"]["call"], "user_service_list")
                    client.headers["Authorization"] = "Bearer readonly"
                    self.assertFalse((await tool("stynpilot_invoke", operation="job.cancel", version=1,
                                                 arguments={"job_id": job_id}))["ok"])
                    self.assertFalse((await tool("stynpilot_invoke", operation="services.discover", version=1,
                                                 arguments={}))["ok"])
                    client.headers["Authorization"] = "Bearer chatgpt"
                    self.assertEqual(await rpc("tools/list", {}), names)
        asyncio.run(exercise())

    def test_packaged_board_uses_existing_grants_and_returns_redacted_results(self):
        from stynpilot.board import Board, TOOLS

        self.assertTrue(set(TOOLS).isdisjoint(t.name for t in asyncio.run(self.server.list_tools())))
        board = Board(self.tmp / "state" / "task-board.sqlite3")
        board.enroll_assistant("chatgpt-connector", "chatgpt", "chatgpt", ["stynpilot"], can_assign=True)
        board.enroll_assistant("claude-connector", "claude", "claude", ["stynpilot"])
        self.server = self.make_server(task_board=board)
        self.assertTrue(set(TOOLS) <= {tool.name for tool in asyncio.run(self.server.list_tools())})
        request = {"project": "stynpilot", "title": "Verify fixture", "assignee_client_id": "claude-connector"}
        for token in ("readonly", "stranger"):
            self.assertFalse(self.call("commander_task_create", request, token)["ok"])
        self.assertFalse(self.call("commander_task_create", {**request, "project": "deckplay-hq"})["ok"])
        created = self.call("commander_task_create", request)["result"]
        self.assertIsNone(self.call("commander_task_claim", {})["result"])
        claimed = self.call("commander_task_claim", {}, "claude")["result"]
        lease = {"task_id": claimed["task_id"], "lease_id": claimed["lease_id"]}
        self.assertEqual(claimed["task_id"], created["task_id"])
        self.assertFalse(self.call("commander_task_progress", {**lease, "percent": 50})["ok"])
        self.assertTrue(self.call("commander_task_progress", {**lease, "percent": 50}, "claude")["ok"])
        finished = self.call("commander_task_finish", {**lease, "outcome": "done",
                             "summary": "password=synthetic-fixture-value"}, "claude")
        self.assertTrue(finished["ok"], finished)
        query = {"project": "stynpilot", "include_finished": True}
        result = self.call("commander_task_list", query)["result"][0]
        self.assertNotIn("synthetic-fixture-value", result["result"])
        self.assertEqual(result["result"], "password=[REDACTED:secret-assignment]")
        with board._tx() as db:
            db.execute("UPDATE tasks SET result=? WHERE task_id=?", ("password=synthetic-old-fixture", claimed["task_id"]))
        self.assertNotIn("synthetic-old-fixture", self.call("commander_task_list", query)["result"][0]["result"])
        self.clients.revoke("claude-connector")
        self.assertFalse(self.call("commander_task_list", query, "claude")["ok"])

    def _decide(self, rid, minutes):
        self.now[0] += timedelta(minutes=minutes)            # decisions happen at distinct times
        self.store.transition(rid, "pending", "approved")
        self.store.transition(rid, "approved", "running")
        self.store.transition(rid, "running", "done", result={"ok": True})

    def _assistants(self, board):
        with board._tx() as db:
            return {r["client_id"]: (json.loads(r["projects"]), r["can_assign"], r["enabled"])
                    for r in db.execute("SELECT * FROM assistants")}

    def test_board_enrollment_is_requested_then_applied_only_from_approved_requests(self):
        from stynpilot.board import Board
        from stynpilot.service import apply_board_enrollments, _board_after_run
        board = Board(self.tmp / "state" / "task-board.sqlite3")
        self.server = self.make_server(task_board=board)

        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        self.assertFalse(invoke("board.create", {"project": "stynpilot", "title": "x"})["ok"])   # not enrolled yet
        for minutes, (token, projects) in enumerate((("chatgpt", ["deckplay-hq", "stynpilot"]), ("claude", ["stynpilot"])), 1):
            filed = invoke("board.request-enrollment", {"projects": projects, "can_assign": token == "chatgpt"}, token)
            self.assertTrue(filed["ok"], filed)
            rid = filed["result"]["request_id"]
            payload = self.store.payload(rid)
            self.assertEqual(payload["action"], "board_enroll")
            self.assertFalse(filed["result"]["approved_by_ai"])
            self.assertEqual(apply_board_enrollments(board, self.store), 0)          # pending: nothing applied
            self._decide(rid, minutes)
            _board_after_run([board], self.store)(payload, rid, {"ok": True})
        self.assertEqual(apply_board_enrollments(board, self.store), 0)              # replay applies nothing again
        self.assertEqual(self._assistants(board), {"chatgpt-connector": (["deckplay-hq", "stynpilot"], 1, 1),
                                                   "claude-connector": (["stynpilot"], 0, 1)})
        created = invoke("board.create", {"project": "stynpilot", "title": "Review Dev40",
                                          "assignee_client_id": "claude-connector"})
        self.assertTrue(created["ok"], created)
        claimed = invoke("board.claim", {}, "claude")["result"]
        self.assertEqual(claimed["task_id"], created["result"]["task_id"])
        self.assertTrue(invoke("board.progress", {"task_id": claimed["task_id"], "lease_id": claimed["lease_id"],
                                                  "percent": 40}, "claude")["ok"])
        self.assertTrue(invoke("board.summary", {"project": "stynpilot"})["ok"])
        self.assertFalse(invoke("board.create", {"project": "stynpilot", "title": "x"}, "readonly")["ok"])
        self.assertEqual(invoke("board.request-enrollment", {"projects": ["Bad Name"]})["error"],
                         "capability_arguments_invalid")

    def test_the_latest_owner_decision_wins_across_restarts_and_revocation_stands(self):
        from stynpilot.board import Board
        from stynpilot.service import apply_board_enrollments, _board_after_run
        for order in ("narrow_first", "broad_first"):
            with self.subTest(order=order):
                path = self.tmp / "state" / ("board-%s.sqlite3" % order)
                board = Board(path)
                self.server = self.make_server(task_board=board)

                def invoke(arguments):
                    return self.call("stynpilot_invoke", self.d(operation="board.request-enrollment",
                                                                arguments=arguments, version=1), "claude")
                broad = invoke({"projects": ["deckplay-hq", "stynpilot"], "can_assign": True})["result"]["request_id"]
                narrow = invoke({"projects": ["stynpilot"]})["result"]["request_id"]
                first, second = (narrow, broad) if order == "narrow_first" else (broad, narrow)
                self._decide(first, 1)
                self._decide(second, 1)                                  # decided later = the owner's latest word
                # the live application ran for the second decision only (e.g. service down for the first)
                _board_after_run([board], self.store)(self.store.payload(second), second, {"ok": True})
                for _ in range(2):                                       # two restarts
                    apply_board_enrollments(Board(path), self.store)
                latest = (["deckplay-hq", "stynpilot"], 1) if second == broad else (["stynpilot"], 0)
                self.assertEqual(self._assistants(Board(path))["claude-connector"][:2], latest)
                Board(path).revoke_assistant("claude-connector")
                # an approval decided BEFORE the revocation but never applied (service was down) shows up later
                late = invoke({"projects": ["deckplay-hq"]})["result"]["request_id"]
                with self.store._tx() as db:
                    db.execute("UPDATE requests SET decided=?, state='done' WHERE request_id=?",
                               (self.now[0].timestamp() - 3600, late))
                for _ in range(2):
                    apply_board_enrollments(Board(path), self.store)
                self.assertEqual(self._assistants(Board(path))["claude-connector"], (*latest, 0))   # still revoked
                with self.store._tx() as db:
                    db.execute("DELETE FROM requests")                    # independent store per subtest

    # -- asking the owner --------------------------------------------------------------------------------
    def test_setup_and_authorization_requests_are_filed_for_the_owner_only(self):
        out = self.call("commander_request_runner_setup", self.d())
        self.assertTrue(out["ok"], out)
        result = out["result"]
        self.assertEqual((result["kind"], result["state"], result["approved_by_ai"]), ("runner", "pending", False))
        self.assertIn("/approve/" + result["request_id"], result["owner_approval_url"])
        self.assertIn("stynpilot-run", "\n".join(self.store.payload(result["request_id"]) and result["summary"]))
        self.assertEqual(self.call("commander_request_runner_setup", self.d(), "claude")["result"]["request_id"], result["request_id"])
        self.assertEqual([c for c in self.broker.calls if c[0] != "status"], [])          # nothing ran, nothing changed

    def test_asking_for_what_is_already_done_files_nothing(self):
        self.authorize("app")
        out = self.call("commander_request_runner_setup", self.d())
        self.assertTrue(out["ok"] and out["result"]["already_set_up"])
        self.assertEqual(self.call("commander_request_workspace_authorization", self.d(name="app"))["error"], "already_authorized")
        self.assertEqual(self.call("commander_request_workspace_removal", self.d(name="nope"))["error"], "workspace_not_authorized")

    def test_dedicated_checkout_requests_are_client_bound(self):
        from stynpilot import repo_git
        self.authorize("app")
        request = self.call("commander_request_workspace_authorization", self.d(name="stynpilot-dev-self"))
        self.assertTrue(request["ok"], request)
        result = request["result"]
        name = repo_git.checkout_name("chatgpt-connector")
        self.assertEqual(result["workspace"], name)
        self.assertEqual(self.store.payload(result["request_id"])["name"], name)
        self.assertIn("Only the enrolled assistant", " ".join(result["summary"]))
        denied = self.call("commander_request_workspace_authorization", self.d(name=name), "claude")
        self.assertEqual(denied["error"], "checkout_client_mismatch")
        other = self.call("commander_request_workspace_authorization", self.d(name="stynpilot-dev-self"), "claude")
        self.assertTrue(other["ok"], other)
        self.assertEqual(other["result"]["workspace"], repo_git.checkout_name("claude-connector"))
        self.assertNotEqual(other["result"]["request_id"], result["request_id"])

    def test_authorization_needs_setup_first_and_a_plain_name(self):
        self.assertEqual(self.call("commander_request_workspace_authorization", self.d(name="app"))["error"],
                         "runner_not_set_up_request_setup_first")
        self.broker.enabled = True
        for bad in ("../x", "a/b", ".hidden", "", "x" * 60, "a b"):
            self.assertEqual(self.call("commander_request_workspace_authorization", self.d(name=bad))["error"], "workspace_name_invalid", bad)
        ok = self.call("commander_request_workspace_authorization", self.d(name="new-app"))
        self.assertTrue(ok["ok"], ok)
        payload = self.store.payload(ok["result"]["request_id"])
        self.assertEqual((payload["kind"], payload["action"], payload["name"], payload["owner"]), ("runner", "enroll", "new-app", OWNER))

    # -- permissions -------------------------------------------------------------------------------------------
    def test_a_read_only_token_can_read_but_not_ask_edit_or_run(self):
        self.authorize("app")
        (self.projects / "app" / "a.txt").write_text("hello")
        for tool, args in (("workspace_list", {}), ("runner_status", {}), ("workspace_files", {"workspace_name": "app"}),
                           ("workspace_read", {"workspace_name": "app", "path": "a.txt"}), ("jobs_list", {}), ("job_status", {"job_id": "a" * 32})):
            self.assertTrue(self.call(tool, self.d(**args), "readonly")["ok"], tool)
        for tool, args in (("workspace_write", {"workspace_name": "app", "path": "x.txt", "content": "x"}),
                           ("workspace_edit", {"workspace_name": "app", "path": "a.txt", "old": "hello", "new": "x"}),
                           ("workspace_move", {"workspace_name": "app", "source": "a.txt", "destination": "b.txt"}),
                           ("workspace_delete", {"workspace_name": "app", "path": "a.txt"}),
                           ("job_run", {"workspace_name": "app", "recipe": "git-status"}), ("job_cancel", {"job_id": "a" * 32}),
                           ("runner_selftest", {}), ("commander_request_runner_setup", {})):
            out = self.call(tool, self.d(**args), "readonly")
            self.assertFalse(out["ok"], tool)
        self.assertEqual((self.projects / "app" / "a.txt").read_text(), "hello")
        self.assertEqual([c[0] for c in self.broker.calls if c[0] in ("run", "job_cancel", "selftest")], [])

    def test_strangers_and_unknown_devices_get_nothing(self):
        self.authorize("app")
        self.assertFalse(self.call("workspace_write", self.d(workspace_name="app", path="x.txt", content="x"), "stranger")["ok"])
        out = self.call("workspace_write", dict(device_id="dtdev_OTHER", workspace_name="app", path="x.txt", content="x"))
        self.assertFalse(out["ok"])
        self.assertFalse((self.projects / "app" / "x.txt").exists())

    # -- files ---------------------------------------------------------------------------------------------------
    def test_queue_mcp_busy_retry_authority_and_cancellation(self):
        from stynpilot.job_queue import Queue
        queue = Queue(self.tmp / "test-queue.sqlite3")
        self.addCleanup(queue.close)
        self.server = self.make_server(job_queue=queue)
        self.authorize("app")
        original = self.broker.runner
        busy = [True]
        def broker_runner(call, args=None):
            if call == "run" and busy[0]:
                raise Refused("too_many_jobs_running")
            return original(call, args)
        self.broker.runner = broker_runner
        args = self.d(workspace_name="app", recipe="pytest", args=["-q"])
        self.assertFalse(self.call("job_queue_submit", args, "readonly")["ok"])
        got = self.call("job_queue_submit", args)
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["result"]["state"], "queued")
        item = self.d(queue_id=got["result"]["id"])
        self.assertFalse(self.call("job_queue_advance", item, "claude")["ok"])
        self.assertFalse(self.call("job_queue_cancel", item, "claude")["ok"])
        self.assertFalse(self.call("job_queue_status", item, "claude")["ok"])
        busy[0] = False
        got = self.call("job_queue_advance", item)
        self.assertEqual(got["result"]["state"], "submitted")
        self.assertEqual(got["result"]["job_id"], "a"*32)
        self.assertEqual(self.call("job_queue_advance", item)["result"]["state"], "submitted")
        self.assertEqual(len([call for call, _ in self.broker.calls if call == "run"]), 1)
        busy[0] = True
        queued = self.call("job_queue_submit", args)["result"]["id"]
        self.assertEqual(self.call("job_queue_cancel", self.d(queue_id=queued))["result"]["state"], "cancelled")
        held = self.call("job_queue_submit", args)["result"]["id"]
        self.clients.revoke("chatgpt-connector")
        busy[0] = False
        self.assertFalse(self.call("job_queue_advance", self.d(queue_id=held))["ok"])
        self.assertEqual(len([call for call, _ in self.broker.calls if call == "run"]), 1)

    def test_batch_edit_is_authorized_and_checksum_bound(self):
        self.authorize("app")
        import hashlib
        path = self.projects / "app" / "a.txt"
        path.write_text("before")
        args = self.d(workspace_name="app", edits=[{"path": "a.txt",
            "sha256": hashlib.sha256(b"before").hexdigest(), "old": "before", "new": "after"}])
        self.assertFalse(self.call("workspace_edit_batch", args, "readonly")["ok"])
        self.assertEqual(path.read_text(), "before")
        got = self.call("workspace_edit_batch", args)
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["result"]["state"], "done")
        self.assertEqual(path.read_text(), "after")
        self.assertEqual(self.call("workspace_edit_batch", args)["error"], "batch_edit_stale_file")

    def test_files_can_be_created_read_edited_moved_and_trashed_in_an_authorized_folder_only(self):
        self.authorize("app")
        w = lambda **kw: self.call("workspace_write", self.d(workspace_name="app", **kw))
        self.assertTrue(w(path="src/main.py", content="print('a')\n")["ok"])
        self.assertEqual(self.call("workspace_read", self.d(workspace_name="app", path="src/main.py"))["result"]["text"], "print('a')\n")
        self.assertTrue(self.call("workspace_edit", self.d(workspace_name="app", path="src/main.py", old="a", new="b"))["ok"])
        self.assertTrue(self.call("workspace_move", self.d(workspace_name="app", source="src/main.py", destination="main.py"))["ok"])
        self.assertTrue(self.call("workspace_delete", self.d(workspace_name="app", path="main.py"))["ok"])
        self.assertEqual([e["name"] for e in self.call("workspace_files", self.d(workspace_name="app", path="src"))["result"]["entries"]], [])
        # not authorized, not a name, not a path, not a secret
        self.assertEqual(self.call("workspace_write", self.d(workspace_name="other", path="x.txt", content="x"))["error"], "workspace_not_authorized")
        self.assertEqual(self.call("workspace_write", self.d(workspace_name="../etc", path="x.txt", content="x"))["error"], "workspace_name_invalid")
        self.assertEqual(w(path="../x.txt", content="x")["error"], "path_invalid")
        self.assertEqual(w(path=".env", content="X=1")["error"], "protected_file_name")
        self.assertEqual(w(path=".git/hooks/pre-commit", content="x")["error"], "path_is_reserved")
        self.assertEqual(os.listdir(self.projects / "other"), [])

    def test_the_installers_list_is_the_only_authority_for_a_workspace(self):
        (self.projects / "other" / "f.txt").write_text("secret-ish")
        self.broker.workspaces = ["app"]
        self.assertEqual(self.call("workspace_read", self.d(workspace_name="other", path="f.txt"))["error"], "workspace_not_authorized")
        self.broker.workspaces = ["app", "other"]
        self.assertTrue(self.call("workspace_read", self.d(workspace_name="other", path="f.txt"))["ok"])

    # -- jobs -----------------------------------------------------------------------------------------------------
    def test_jobs_cross_to_the_installer_as_names_and_recipe_words_only(self):
        self.authorize("app")
        out = self.call("job_run", self.d(workspace_name="app", recipe="git-status", args=["--x"]))
        self.assertTrue(out["ok"], out)
        self.assertEqual(self.broker.calls[-1], ("run", {"workspace": "app", "recipe": "git-status", "args": ["--x"],
                                                        "client": "chatgpt-connector"}))
        self.assertTrue(self.call("job_status", self.d(job_id="a" * 32))["ok"])
        self.assertTrue(self.call("job_output", self.d(job_id="a" * 32, offset=10, limit=100))["ok"])
        self.assertEqual(self.broker.calls[-1], ("job_output", {"job_id": "a" * 32, "offset": 10, "limit": 100,
                                                            "client": "chatgpt-connector"}))
        self.assertTrue(self.call("job_cancel", self.d(job_id="a" * 32))["ok"])
        self.assertEqual(self.call("job_run", self.d(workspace_name="other", recipe="git-status"))["error"], "workspace_not_authorized")

    def test_the_installers_refusals_reach_the_assistant_in_plain_codes(self):
        self.authorize("app")
        self.broker.fail = "sandbox_self_test_required"
        self.assertEqual(self.call("job_run", self.d(workspace_name="app", recipe="git-status"))["error"], "sandbox_self_test_required")
        self.broker.fail = "installer_unavailable"
        self.assertEqual(self.call("runner_status", self.d())["error"], "installer_unavailable")

    def test_a_runaway_client_is_rate_limited(self):
        self.authorize("app")
        self.limiter.per_minute = 3
        outs = [self.call("runner_status", self.d()) for _ in range(5)]
        self.assertEqual([o["ok"] for o in outs], [True, True, True, False, False])
        self.assertEqual(outs[-1]["error"], "rate_limited_try_again_in_a_minute")

    def test_lab_status_is_read_only_and_not_launch_authority(self):
        names = {t.name for t in asyncio.run(self.server.list_tools())}
        self.assertIn("dev_lab_status", names)
        self.assertLessEqual({"dev_lab_start", "dev_lab_jobs", "dev_lab_job_status", "dev_lab_job_output", "dev_lab_cancel"}, names)
        out = self.call("dev_lab_status", self.d(), "readonly")
        self.assertTrue(out["ok"], out)
        self.assertFalse(out["result"]["launch_enabled"])
        self.assertFalse(self.call("dev_lab_status", self.d(), "stranger")["ok"])
        self.assertFalse(self.call("dev_lab_status", {"device_id": "dtdev_OTHER"})["ok"])
        self.lab_probe.assert_called_once_with()
        # Dev43 re-review 3: one read-only question to the installer about its own guest lab, nothing else.
        self.assertEqual(self.broker.calls, [("lab_guest_status", {"client": "stynpilot-status"})])
        self.assertIn("installer_guest_lab", out["result"])
        self.assertEqual(out["result"]["guest_scenarios_ready"], [])

    def test_lab_tools_require_propose_and_derive_client_from_authenticated_session(self):
        arguments = self.d(repository="bam5693/stynpilot", commit="a"*40, artifact_sha256="b"*64)
        self.assertFalse(self.call("dev_lab_start", arguments, "readonly")["ok"])
        self.assertEqual(self.broker.calls, [])
        self.assertTrue(self.call("dev_lab_start", arguments, "chatgpt")["ok"])
        self.assertEqual(self.broker.calls[-1], ("lab_start", {"client": "chatgpt-connector",
                         "repository": "bam5693/stynpilot", "commit": "a"*40,
                         "artifact_sha256": "b"*64, "scenario": "offline_normal"}))
        self.assertTrue(self.call("dev_lab_jobs", self.d(), "claude")["ok"])
        self.assertEqual(self.broker.calls[-1], ("lab_jobs", {"client": "claude-connector"}))


    # -- local inference: real MCP handlers, synthetic identity and model transport -------------------------------
    def test_local_ai_requires_propose_scope_device_and_open_authorized_workspace(self):
        from unittest.mock import patch
        from stynpilot.server.propose_tools import PROPOSE_ONLY_TOOLS
        tools = {"local_ai_submit", "local_ai_status", "local_ai_cancel"}
        self.assertLessEqual(tools, {t.name for t in asyncio.run(self.server.list_tools())})
        self.assertLessEqual(tools, PROPOSE_ONLY_TOOLS)
        with patch("stynpilot.local_ai.http.client.HTTPConnection") as transport:
            self.authorize("local-ai-pilot")
            for token in ("readonly", "stranger"):
                for tool, args in (("local_ai_submit", {"prompt": "test"}),
                                   ("local_ai_status", {"job_id": "x"}),
                                   ("local_ai_cancel", {"job_id": "x"})):
                    self.assertFalse(self.call(tool, self.d(**args), token)["ok"])
            self.assertFalse(self.call("local_ai_submit",
                                       dict(device_id="dtdev_OTHER", prompt="test"))["ok"])
            self.broker.gate = False
            self.assertEqual(self.call("local_ai_submit", self.d(prompt="test"))["error"],
                             "local_ai_workspace_or_gate_required")
            self.authorize("app")
            self.assertEqual(self.call("local_ai_submit", self.d(prompt="test"))["error"],
                             "local_ai_workspace_or_gate_required")
            self.authorize("local-ai-pilot")
            self.clients.revoke("chatgpt-connector")
            self.assertFalse(self.call("local_ai_submit", self.d(prompt="test"))["ok"])
            transport.assert_not_called()

    def test_local_ai_job_result_private_and_rechecks_revocation_and_workspace(self):
        from unittest.mock import patch
        from stynpilot.local_ai import MODEL
        self.authorize("local-ai-pilot")
        with patch("stynpilot.local_ai.http.client.HTTPConnection") as transport:
            reply = transport.return_value.getresponse.return_value.__enter__.return_value
            reply.status = 200
            reply.read.return_value = json.dumps(dict(done=True, model=MODEL, response="untrusted text")).encode()
            submitted = self.call("local_ai_submit", self.d(prompt="test"))
            self.assertTrue(submitted["ok"], submitted)
            jid = submitted["result"]["job_id"]
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                out = self.call("local_ai_status", self.d(job_id=jid))
                self.assertTrue(out["ok"], out)
                if out["result"]["state"] != "running":
                    break
                time.sleep(.01)
            self.assertEqual(out["result"]["state"], "done", out)
            self.assertEqual(out["result"]["output"], "untrusted text")
            transport.assert_called_once_with("127.0.0.1", 11435, timeout=5)
            for tool in ("local_ai_status", "local_ai_cancel"):
                self.assertEqual(self.call(tool, self.d(job_id=jid), "claude")["error"],
                                 "local_ai_unknown_job")
                self.assertFalse(self.call(tool, self.d(job_id=jid), "readonly")["ok"])
            self.broker.gate = False
            self.assertFalse(self.call("local_ai_status", self.d(job_id=jid))["ok"])
            self.authorize("app")
            self.assertFalse(self.call("local_ai_status", self.d(job_id=jid))["ok"])
            self.authorize("local-ai-pilot")
            self.clients.revoke("chatgpt-connector")
            for tool in ("local_ai_status", "local_ai_cancel"):
                self.assertFalse(self.call(tool, self.d(job_id=jid))["ok"])

    def test_local_ai_cancel_while_workspace_removed(self):
        import threading
        from unittest.mock import patch
        self.authorize("local-ai-pilot")
        entered, release = threading.Event(), threading.Event()
        with patch("stynpilot.local_ai.http.client.HTTPConnection") as transport:
            reply = transport.return_value.getresponse.return_value.__enter__.return_value
            reply.status = 200
            def read(_):
                entered.set()
                release.wait(5)
                from stynpilot.local_ai import MODEL
                return json.dumps(dict(done=True, model=MODEL, response="late text")).encode()
            reply.read.side_effect = read
            submitted = self.call("local_ai_submit", self.d(prompt="test"))
            self.assertTrue(submitted["ok"], submitted)
            jid = submitted["result"]["job_id"]
            try:
                self.assertTrue(entered.wait(3))
                self.authorize("app")
                self.assertFalse(self.call("local_ai_status", self.d(job_id=jid))["ok"])
                self.assertFalse(self.call("local_ai_cancel", self.d(job_id=jid), "claude")["ok"])
                cancelled = self.call("local_ai_cancel", self.d(job_id=jid))
                self.assertEqual(cancelled["result"]["state"], "cancelling")
            finally:
                release.set()
            self.authorize("local-ai-pilot")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                out = self.call("local_ai_status", self.d(job_id=jid))
                self.assertTrue(out["ok"], out)
                if out["result"]["state"] == "cancelled":
                    break
                time.sleep(.01)
            self.assertEqual(out["result"]["state"], "cancelled", out)
            self.assertNotIn("output", out["result"])

    def test_local_ai_containment_gate_and_readiness(self):
        from unittest.mock import patch
        self.authorize("local-ai-pilot")
        self.readiness.return_value = {"resource_checks_passed": False}
        report = self.call("local_ai_readiness", self.d(), "readonly")
        self.assertTrue(report["ok"], report)
        self.assertFalse(report["result"]["resource_checks_passed"])
        with patch("stynpilot.local_ai.http.client.HTTPConnection") as transport:
            out = self.call("local_ai_submit", self.d(prompt="test"))
            self.assertEqual(out["error"], "local_ai_containment_required")
            transport.assert_not_called()
        self.assertFalse(self.call("local_ai_readiness", self.d(), "stranger")["ok"])

    def test_settlement_only_requests_owner_approval(self):
        tool = "commander_request_local_ai_settlement"
        self.assertTrue(self.call(tool, self.d())["result"]["already_idle"])
        self.broker.inference_claim = {"kind": "inference", "job_id": "a"*32}
        self.assertFalse(self.call(tool, self.d(), "readonly")["ok"])
        self.assertFalse(self.call(tool, self.d(), "stranger")["ok"])
        result = self.call(tool, self.d())
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["result"]["state"], "pending")
        payload = self.store.payload(result["result"]["request_id"])
        self.assertEqual((payload["kind"], payload["action"], payload["name"]),
                         ("runner", "settle_inference", "a"*32))
        self.assertTrue(all(call == "inference_claim_status" for call, args in self.broker.calls))

    def test_dev45_green_settlement_reverify_clears_only_on_positive_evidence(self):
        def invoke(operation, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments={}, version=1), token)
        from stynpilot import local_ai
        self.broker.workspaces, self.broker.enabled, self.broker.gate = [local_ai.WORKSPACE], True, True
        status = invoke("local-ai.settlement-status")
        self.assertTrue(status["ok"], status)
        self.assertFalse(status["result"]["reserved"])
        self.assertTrue(invoke("local-ai.settlement-verify")["result"]["already_idle"])
        self.broker.inference_claim = {"kind": "inference", "job_id": "a"*32}
        self.broker.idle_refusal = "inference_quiescence_unverified"
        refused = invoke("local-ai.settlement-verify")
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["error"], "inference_quiescence_unverified")
        self.assertEqual(self.broker.inference_claim, {"kind": "inference", "job_id": "a"*32})   # kept
        self.assertNotIn("inference_finish", [c for c, _ in self.broker.calls])
        self.assertFalse(invoke("local-ai.settlement-verify", "readonly")["ok"])
        self.assertFalse(invoke("local-ai.settlement-verify", "stranger")["ok"])
        self.broker.idle_refusal = None
        self.broker.workspaces = []
        self.assertFalse(invoke("local-ai.settlement-verify")["ok"])                   # pilot workspace required
        self.assertIsNotNone(self.broker.inference_claim)
        self.broker.workspaces = [local_ai.WORKSPACE]
        done = self.call("local_ai_settlement_verify", self.d())
        self.assertTrue(done["ok"], done)
        self.assertEqual(done["result"], {"settled": True, "claim_job_id": "a"*32, "reserved": False})
        calls = [c for c, _ in self.broker.calls]
        self.assertLess(calls.index("inference_idle_probe"), calls.index("inference_finish"))
        self.assertIsNone(self.broker.inference_claim)
        self.assertIn("local-ai.settlement-verify", [op["name"] for op in self.call(
            "stynpilot_capabilities", self.d())["result"]["operations"]])

    def test_dev45_automatic_reconciler_settles_only_on_positive_evidence(self):
        import time as clock
        self.broker.inference_claim = {"kind": "inference", "job_id": "d"*32}
        self.broker.idle_refusal = "inference_quiescence_unverified"
        server = self.make_server(inference_reconcile=0.05)
        self.addCleanup(server.stynpilot_reconcile_stop.set)
        clock.sleep(0.3)
        self.assertEqual(self.broker.inference_claim, {"kind": "inference", "job_id": "d"*32})
        self.assertIn("inference_idle_probe", [c for c, _ in self.broker.calls])
        self.broker.idle_refusal = None
        deadline = clock.monotonic() + 5
        while self.broker.inference_claim is not None and clock.monotonic() < deadline:
            clock.sleep(0.02)
        self.assertIsNone(self.broker.inference_claim)

    def test_dev45_application_discovery_is_read_only_and_owner_home_scoped(self):
        apps = self.tmp / ".local/share/applications"
        apps.mkdir(parents=True)
        (apps / "org.example.Unfamiliar.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=Unfamiliar Tool\nExec=unfamiliar --key=abc %U\n")
        out = self.call("stynpilot_invoke", self.d(operation="software.discover-applications", arguments={}, version=1),
                        "readonly")
        self.assertTrue(out["ok"], out)
        found = {a["id"]: a for a in out["result"]["applications"]}
        self.assertEqual(found["org.example.Unfamiliar"]["program"], "unfamiliar")
        self.assertEqual(found["org.example.Unfamiliar"]["source"], "user")
        self.assertNotIn("abc", json.dumps(out))
        self.assertFalse(self.call("stynpilot_invoke", self.d(operation="software.discover-applications",
                                                               arguments={"include_hidden": "yes"}, version=1))["ok"])

    def test_dev45_system_service_inventory_through_the_stable_interface(self):
        from unittest.mock import patch
        def fake(argv, timeout=10):
            if argv[2] == "show":
                return 0, "Id=ssh.service\nActiveState=active\nLoadState=loaded\nSubState=running\n"
            return 0, "ssh.service loaded active running SSH\n" if argv[2] == "list-units" else "ssh.service enabled enabled\n"
        with patch("stynpilot.system_services.run_fixed", side_effect=fake):
            listed = self.call("stynpilot_invoke", self.d(operation="services.discover-system", arguments={}, version=1),
                               "readonly")
            one = self.call("stynpilot_invoke", self.d(operation="services.system-status",
                                                        arguments={"unit": "ssh.service"}, version=1), "readonly")
            bad = self.call("stynpilot_invoke", self.d(operation="services.system-status",
                                                        arguments={"unit": "--root.service"}, version=1))
        self.assertTrue(listed["ok"], listed)
        self.assertEqual(listed["result"]["services"][0]["startup"], "enabled")
        self.assertEqual(one["result"]["active"], "active")
        self.assertFalse(bad["ok"])

    def test_dev45_runtime_policy_request_and_green_start(self):
        from stynpilot import local_ai
        def invoke(operation, arguments, token="chatgpt"):
            return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)
        filed = invoke("local-ai.request-runtime", {"mode": "grant", "source": "/opt/ollama"})
        self.assertTrue(filed["ok"], filed)
        self.assertEqual(filed["result"]["state"], "pending")
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual((payload["action"], payload["mode"], payload["tree_sha256"], payload["executable_sha256"],
                          payload["files"]), ("local_ai_runtime", "grant", "e" * 64, "f" * 64, 49))
        self.assertNotIn("source", payload)                                # content, not a path, is approved
        self.assertFalse(invoke("local-ai.request-runtime", {"mode": "grant", "source": "/tmp/x"})["ok"])
        self.assertFalse(invoke("local-ai.request-runtime", {"mode": "grant", "source": "/opt/o llama"})["ok"])
        self.assertFalse(invoke("local-ai.request-runtime", {"mode": "grant", "source": "/opt/ollama"}, "readonly")["ok"])
        revoke = invoke("local-ai.request-runtime", {"mode": "revoke"})
        self.assertTrue(revoke["ok"], revoke)
        self.broker.workspaces, self.broker.enabled, self.broker.gate = [], True, True
        self.assertFalse(invoke("local-ai.runtime-start", {})["ok"])                     # pilot workspace required
        self.broker.workspaces = [local_ai.WORKSPACE]
        started = invoke("local-ai.runtime-start", {})
        self.assertTrue(started["ok"], started)
        self.assertEqual(self.broker.runtime_starts, 1)

    def test_dev45_reconciler_restarts_only_an_approved_stopped_runtime(self):
        import time as clock
        state = {"approved": False, "unit": {"active": "inactive"}}
        original = self.broker.runner
        def runner(call, args=None):
            if call == "local_ai_runtime_status":
                return dict(state)
            return original(call, args)
        self.broker.runner = runner
        server = self.make_server(inference_reconcile=0.05)
        self.addCleanup(server.stynpilot_reconcile_stop.set)
        clock.sleep(0.3)
        self.assertFalse(getattr(self.broker, "runtime_starts", 0))               # not approved: nothing started
        state["approved"] = True
        deadline = clock.monotonic() + 3
        while not getattr(self.broker, "runtime_starts", 0) and clock.monotonic() < deadline:
            clock.sleep(0.02)
        self.assertGreaterEqual(self.broker.runtime_starts, 1)
        state["unit"] = {"active": "active"}
        clock.sleep(0.15)
        before = self.broker.runtime_starts
        clock.sleep(0.3)
        self.assertEqual(self.broker.runtime_starts, before)                     # running: left alone

    def test_dev45_readiness_inventory_through_the_stable_interface(self):
        from stynpilot import local_ai
        self.broker.workspaces, self.broker.enabled, self.broker.gate = [local_ai.WORKSPACE], True, True
        self.broker.inference_claim = {"kind": "inference", "job_id": "a"*32}
        out = self.call("stynpilot_invoke", self.d(operation="capabilities.readiness", arguments={}, version=1))
        self.assertTrue(out["ok"], out)
        got = {row["capability"]: row for row in out["result"]["capabilities"]}
        self.assertTrue(got["runner"]["ready"])
        self.assertEqual(got["local_ai_inference"]["reserved"], True)
        self.assertFalse(got["containers"]["ready"])
        direct = self.call("stynpilot_readiness", self.d())
        self.assertEqual([r["capability"] for r in direct["result"]["capabilities"]], list(got))
        self.assertFalse(self.call("stynpilot_readiness", self.d(), "stranger")["ok"])
        before = list(self.broker.calls)
        self.call("stynpilot_readiness", self.d())
        changed = [c for c, _ in self.broker.calls[len(before):]]
        self.assertFalse({"inference_finish", "inference_idle_probe", "inference_claim"} & set(changed))

    def test_active_inference_withdrawal_is_observed_without_status_polling(self):
        import threading
        from unittest.mock import patch
        from stynpilot.local_ai import MODEL
        for action in ("revoke", "remove_workspace", "lose_claim"):
            self.authorize("local-ai-pilot")
            self.clients.reinstate("chatgpt-connector")
            entered, interrupted, release = threading.Event(), threading.Event(), threading.Event()
            with patch("stynpilot.local_ai.http.client.HTTPConnection") as transport:
                conn = transport.return_value
                reply = conn.getresponse.return_value.__enter__.return_value
                reply.status = 200
                def shutdown(_):
                    interrupted.set()
                    release.set()
                conn.sock.shutdown.side_effect = shutdown
                def read(_):
                    entered.set()
                    release.wait(5)
                    return json.dumps(dict(done=True,model=MODEL,response="discard")).encode()
                reply.read.side_effect = read
                result=self.call("local_ai_submit",self.d(prompt="test"))
                self.assertTrue(result["ok"],result)
                jid=result["result"]["job_id"]
                try:
                    self.assertTrue(entered.wait(3))
                    if action=="revoke":
                        self.clients.revoke("chatgpt-connector")
                    elif action=="remove_workspace":
                        self.authorize("app")
                    else:
                        self.broker.inference_claim=None
                    self.assertTrue(interrupted.wait(3),action)
                finally:
                    release.set()
                self.clients.reinstate("chatgpt-connector")
                self.authorize("local-ai-pilot")
                deadline=time.monotonic()+3
                while time.monotonic()<deadline:
                    out=self.call("local_ai_status",self.d(job_id=jid))
                    if out["ok"] and out["result"]["state"]=="cancelled":
                        break
                    time.sleep(.01)
                self.assertEqual(out["result"]["state"],"cancelled",out)
                self.assertNotIn("output",out["result"])
                self.assertFalse(any(call=="inference_finish" and args.get("job_id")==jid for call,args in self.broker.calls))


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class Dev43WorkforceAndBrowserTests(unittest.TestCase):
    setUp, make_server, call, d, authorize = (RunnerToolTests.setUp, RunnerToolTests.make_server, RunnerToolTests.call,
                                              RunnerToolTests.d, RunnerToolTests.authorize)

    def invoke(self, operation, arguments, token="chatgpt"):
        return self.call("stynpilot_invoke", self.d(operation=operation, arguments=arguments, version=1), token)

    def test_local_worker_identity_is_requested_for_owner_approval_and_never_assigns(self):
        from stynpilot.board import Board
        from stynpilot.server.local_workers import LOCAL_CODER
        from stynpilot.service import apply_board_enrollments
        board = Board(self.tmp / "state" / "task-board.sqlite3")
        self.server = self.make_server(task_board=board)
        filed = self.invoke("board.request-local-worker", {"projects": ["app"]})
        self.assertTrue(filed["ok"], filed)
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual((payload["client"], payload["worker"], payload["client_kind"], payload["can_assign"]),
                         ("chatgpt-connector", LOCAL_CODER, "local", False))
        self.assertFalse(filed["result"]["approved_by_ai"])
        self.assertEqual(apply_board_enrollments(board, self.store), 0)          # nothing until the owner decides
        self.assertIn("local-coder", " ".join(filed["result"]["summary"]))
        rid = filed["result"]["request_id"]
        self.now[0] += timedelta(minutes=1)
        for a, b in (("pending", "approved"), ("approved", "running")):
            self.store.transition(rid, a, b)
        self.store.transition(rid, "running", "done", result={"ok": True})
        self.assertEqual(apply_board_enrollments(board, self.store), 1)
        self.assertTrue(board.active(LOCAL_CODER))
        self.assertFalse(board.active("chatgpt-connector"))            # the requester itself gains nothing

    def test_direct_file_tools_refuse_paths_another_identity_claims(self):
        from stynpilot.board import Board
        board = Board(self.tmp / "state" / "task-board.sqlite3")
        board.enroll_assistant("chatgpt-connector", "chatgpt", "chatgpt", ["app"], can_assign=True)
        board.enroll_assistant("claude-connector", "claude", "claude", ["app"])
        self.server = self.make_server(task_board=board)
        self.authorize("app")
        board.create("chatgpt-connector", "app", "ChatGPT edits src", claims=["path:src"])
        write = {"workspace_name": "app", "path": "src/a.py", "content": "x = 1\n"}
        refused = self.call("workspace_write", self.d(**write), "claude")
        self.assertEqual(refused.get("error"), "path_claimed_by_another_task", refused)
        self.assertTrue(self.call("workspace_write", self.d(**write), "chatgpt")["ok"])       # its own claim
        self.assertTrue(self.call("workspace_write", self.d(**dict(write, path="docs/b.md")), "claude")["ok"])
        moved = self.call("workspace_move", self.d(workspace_name="app", source="docs/b.md", destination="src/b.md"),
                          "claude")
        self.assertEqual(moved.get("error"), "path_claimed_by_another_task", moved)

    def test_browser_operations(self):
        self.authorize("app")
        started = self.invoke("browser.test", {"workspace": "app", "spec_file": "tests/browser.json"})
        self.assertTrue(started["ok"], started)
        self.assertEqual(self.broker.calls[-1], ("run", {"workspace": "app", "recipe": "browser-test",
                                                         "args": ["tests/browser.json"], "client": "chatgpt-connector"}))
        self.assertFalse(self.invoke("browser.test", {"workspace": "app", "spec_file": "../x.json"})["ok"])
        filed = self.invoke("browser.request-install", {})
        self.assertTrue(filed["ok"], filed)
        payload = self.store.payload(filed["result"]["request_id"])
        self.assertEqual((payload["action"], payload["name"]), ("tool_install", "browser"))
        self.assertIn("Chromium 158.0.0", " ".join(filed["result"]["summary"]))
        results = self.projects / "app" / "stynpilot-browser-results"
        results.mkdir()
        png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (10).to_bytes(4, "big") + (20).to_bytes(4, "big") + b"x"
        (results / "home-mobile.png").write_bytes(png)
        shot = self.invoke("browser.screenshot", {"workspace": "app", "name": "home-mobile.png"})
        self.assertEqual((shot["result"]["width"], shot["result"]["height"]), (10, 20))
        self.assertFalse(self.invoke("browser.screenshot", {"workspace": "app", "name": "../../.env"})["ok"])
        self.assertFalse(self.invoke("browser.screenshot", {"workspace": "other", "name": "home-mobile.png"})["ok"])
