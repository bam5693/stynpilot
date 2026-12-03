"""Dev62: publish reviewed work of any authorized project to GitHub, GitLab or Forgejo."""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
import time
from unittest.mock import Mock, patch

from stynpilot import repo_git
from stynpilot.broker import publishing

DEVICE = "dtdev_SYNTHETIC900"
GH = "github_pat_" + "A" * 40
GL = "glpat-" + "b" * 20
FJ = "a" * 40
C1, C2 = "1" * 40, "2" * 40
ZERO = "0" * 40
PRIVATE = "shop-dev-" + "c" * 32


class UnitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)

    def test_urls_are_exact_https_repositories(self):
        self.assertEqual(publishing.check_url("github", "https://github.com/bam5693/shop"),
                         "https://github.com/bam5693/shop.git")
        self.assertEqual(publishing.check_url("gitlab", "https://gitlab.com/group/sub/shop.git"),
                         "https://gitlab.com/group/sub/shop.git")
        self.assertEqual(publishing.check_url("forgejo", "https://deckplayhq.tail4bc147.ts.net:3000/coty/shop.git"),
                         "https://deckplayhq.tail4bc147.ts.net:3000/coty/shop.git")
        for provider, url in (("github", "https://gitlab.com/a/b.git"), ("github", "http://github.com/a/b.git"),
                              ("github", "https://user:pw@github.com/a/b.git"), ("github", "https://github.com/a/b/c.git"),
                              ("forgejo", "https://localhost/a/b.git"), ("forgejo", "https://h.example/../b.git"),
                              ("github", "https://github.com/a/b.git?x=1"), ("other", "https://github.com/a/b.git")):
            with self.subTest(url=url), self.assertRaises(publishing.PublishRefused):
                publishing.check_url(provider, url)

    def body(self, **change):
        body = {"client": "claude", "project": "shop", "destination": "github", "provider": "github",
                "url": "https://github.com/bam5693/shop.git", "routine": True, "days": 90}
        body.update(change)
        return body

    def test_the_token_is_stored_private_and_never_listed(self):
        generation = publishing.save(self.state, self.body(), GH)
        path = self.state / publishing.FOLDER / "shop--github.json"
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        listed = publishing.listing(self.state)
        expires = listed[0].pop("expires_at")
        self.assertAlmostEqual(expires, time.time() + 90 * 86400, delta=60)
        self.assertEqual(listed, [{"project": "shop", "destination": "github", "provider": "github",
                                   "url": "https://github.com/bam5693/shop.git", "generation": generation,
                                   "routine": True, "expired": False}])
        self.assertNotIn(GH, str(listed))
        with self.assertRaisesRegex(publishing.PublishRefused, "does_not_match_provider"):
            publishing.save(self.state, self.body(destination="other"), GL)
        self.assertTrue(publishing.remove(self.state, self.body()))
        self.assertEqual(publishing.listing(self.state), [])

    def test_built_in_projects_use_their_own_flows(self):
        # Dev64: StyNpilot and DeckPlay HQ may be registered here, but only to this computer's own Forgejo.
        for project in ("stynpilot", "deckplay-hq"):
            self.assertTrue(publishing.valid_project(project))
            self.assertFalse(publishing.provider_allowed(project, "github"))
            self.assertFalse(publishing.provider_allowed(project, "forgejo"))
            self.assertTrue(publishing.provider_allowed(project, "forgejo-local"))

    def request(self, **change):
        data = publishing.record(self.state, "shop", "github")
        request = {"kind": "runner", "action": publishing.PUBLISH, "name": "shop.github", "client": "claude",
                   "project": "shop", "workspace": PRIVATE, "destination": "github", "url": data["url"],
                   "branch": "work/claude-cart", "commit": C2, "expected": C1, "generation": data["generation"]}
        request.update(change)
        return request

    def test_a_publication_is_bound_to_the_destination_generation_and_project(self):
        publishing.save(self.state, self.body(), GH)
        self.assertEqual(publishing.check_publish(self.request(), self.state)["token"], GH)
        for change, code in (({"generation": "f" * 64}, "publish_destination_changed"),
                             ({"url": "https://github.com/x/y.git"}, "publish_destination_changed"),
                             ({"workspace": "other-dev-" + "c" * 32}, "workspace_not_in_project"),
                             ({"destination": "pi"}, "not_registered"),
                             ({"commit": "0" * 40}, "git_push_binding_invalid"),
                             ({"extra": 1}, "project_publish_invalid")):
            with self.subTest(change=change), self.assertRaisesRegex(publishing.PublishRefused, code):
                publishing.check_publish(self.request(**change), self.state)

    def test_routine_is_only_new_or_own_work_and_test_branches_of_a_routine_destination(self):
        data = {"routine": True, "project": "shop", "destination": "github"}
        allowed = lambda branch, client="claude", expected=ZERO, d=data: publishing.routine_allowed(
            d, branch, client, expected, self.state)
        self.assertTrue(allowed("work/claude-cart"))
        self.assertTrue(allowed("test/ci/run-1"))
        for branch in ("main", "release/1.0", "work/../main", "work/", "WORK/x"):
            self.assertFalse(allowed(branch), branch)
        self.assertFalse(allowed("work/claude-cart", d=dict(data, routine=False)))
        # an existing remote branch nobody created here (default/protected, whatever its name) needs the owner
        self.assertFalse(allowed("work/main", expected=C1))
        publishing.claim_branch(self.state, "shop", "github", "work/claude-cart", "claude")
        self.assertTrue(allowed("work/claude-cart", expected=C1))               # its own branch: keeps pushing
        self.assertFalse(allowed("work/claude-cart", client="chatgpt", expected=C1))   # another assistant's branch
        self.assertFalse(allowed("work/claude-cart", client="chatgpt"))         # even when it "looks" new
        publishing.claim_branch(self.state, "shop", "github", "work/claude-cart", "chatgpt")   # never re-owned
        self.assertTrue(allowed("work/claude-cart", expected=C1))

    def test_a_registration_expires_and_a_new_repository_forgets_branch_owners(self):
        publishing.save(self.state, self.body(days=1), GH)
        publishing.claim_branch(self.state, "shop", "github", "work/claude-cart", "claude")
        data = publishing.record(self.state, "shop", "github")
        self.assertFalse(publishing.expired(data))
        self.assertTrue(publishing.expired(data, now=time.time() + 86401))
        with patch("time.time", return_value=time.time() + 86401):
            with self.assertRaisesRegex(publishing.PublishRefused, "expired_register_again"):
                publishing.check_publish(self.request(), self.state)
        for days in (0, 366, "90", True):
            with self.subTest(days=days), self.assertRaisesRegex(publishing.PublishRefused, "days_invalid"):
                publishing.check_destination({"action": publishing.DESTINATION, "name": "shop.github",
                                              **self.body(days=days)})
        publishing.save(self.state, self.body(), GH)                            # same repository: owners kept
        self.assertEqual(publishing.branch_owners(self.state, "shop", "github"), {"work/claude-cart": "claude"})
        publishing.save(self.state, self.body(url="https://github.com/bam5693/other.git"), GH)
        self.assertEqual(publishing.branch_owners(self.state, "shop", "github"), {})

    def test_the_sandbox_refuses_a_token_or_url_that_does_not_fit_the_provider(self):
        from stynpilot import repo_push
        for provider, remote, token in (("github", "https://github.com/a/b.git", GL),
                                        ("github", repo_git.ORIGIN, GH),
                                        ("gitlab", "https://github.com/a/b.git", GL)):
            with self.subTest(remote=remote), self.assertRaisesRegex(repo_git.WorkspaceError, "binding_invalid"):
                repo_push.push_bundle(b"x", "work/a", C2, C1, token, remote=remote,
                                      project=(provider, publishing.PROVIDERS[provider][2]))


class ExecutorFlowTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state"
        self.state.mkdir(mode=0o700)
        projects = Path(temp.name) / "projects"
        (projects / PRIVATE).mkdir(parents=True)
        self.executor = Executor(state_dir=self.state, owner="owner", device=DEVICE, verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.jobs = Mock(projects_dir=str(projects))
        self.jobs.workspace_allowed.side_effect = lambda path, client: client == "claude"
        self.jobs.export_push.return_value = b"bundle"
        self.executor.jobs = self.jobs
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)
        self.pushed = []
        p = patch("stynpilot.broker.repo_push.Transport.publish_project",
                  side_effect=lambda bundle, data, branch, commit, expected: self.pushed.append(
                      (bundle, data["url"], branch, commit, expected)))
        p.start()
        self.addCleanup(p.stop)

    def expires(self):
        return (datetime.now(timezone.utc) + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def destination(self, routine=True):
        return {"kind": "runner", "action": publishing.DESTINATION, "name": "shop.github", "owner": "owner",
                "device": DEVICE, "client": "claude", "project": "shop", "destination": "github",
                "provider": "github", "url": "https://github.com/bam5693/shop.git", "routine": routine, "days": 30,
                "expires_at": self.expires()}

    def register(self, routine=True):
        payload = self.destination(routine)
        with patch.object(self.executor, "_decide", return_value="r" * 64):
            result = self.executor.repository_credential_install(payload, "{}", "c" * 64, GH)
        self.assertTrue(result["ok"], result)
        return publishing.record(self.state, "shop", "github")

    def publication(self, branch="main", client="claude"):
        data = publishing.record(self.state, "shop", "github")
        return {"kind": "runner", "action": publishing.PUBLISH, "name": "shop.github", "owner": "owner",
                "device": DEVICE, "client": client, "project": "shop", "workspace": PRIVATE,
                "destination": "github", "url": data["url"], "branch": branch, "commit": C2, "expected": "0" * 40,
                "generation": data["generation"], "expires_at": self.expires()}

    def approve(self, payload):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        with patch.object(self.executor, "_prove", return_value=("proof-" + os.urandom(6).hex(), {"kid": "f"})), \
                patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def routine(self, request):
        body = {k: v for k, v in request.items() if k not in ("owner", "device", "expires_at")}
        return self.service.handle({"op": "runner", "call": "project_publish_routine",
                                    "args": {"client": body["client"], "request": body}})

    def test_registering_needs_the_phone_and_stores_the_token(self):
        summary = self.service.handle({"op": "challenge", "payload": self.destination(), "decision": "approve"})
        self.assertIn("work/... and test/...", " ".join(summary["challenge"]["summary"]))
        with self.assertRaises(Exception):
            self.executor.runner_admin(self.destination(), "t", "c" * 64)     # no token typed: refused
        self.assertEqual(self.register()["token"], GH)
        listed = self.service.handle({"op": "runner", "call": "publish_destinations", "args": {"client": "chatgpt"}})
        self.assertEqual(listed["result"]["destinations"][0]["url"], "https://github.com/bam5693/shop.git")
        self.assertNotIn(GH, str(listed))

    def test_main_needs_one_fingerprint_then_pushes_the_exact_commit(self):
        self.register()
        done = self.approve(self.publication("main"))
        self.assertTrue(done["result"]["ok"], done)
        self.assertIn("Branch main (a new branch) becomes commit 222222222222", " ".join(done["summary"]))
        self.assertEqual(self.pushed, [(b"bundle", "https://github.com/bam5693/shop.git", "main", C2, "0" * 40)])
        self.jobs.export_push.assert_called_once_with(str(Path(self.jobs.projects_dir) / PRIVATE), "main", C2)

    def test_routine_work_branches_go_without_a_fingerprint(self):
        self.register()
        done = self.routine(self.publication("work/claude-cart"))
        self.assertTrue(done["ok"] and done["result"]["ok"], done)
        self.assertEqual(self.pushed[0][2], "work/claude-cart")
        # the new branch is now Claude's: Claude keeps pushing it, ChatGPT needs the owner for it
        self.assertEqual(publishing.branch_owners(self.state, "shop", "github"), {"work/claude-cart": "claude"})
        again = dict(self.publication("work/claude-cart"), expected=C2)
        self.assertTrue(self.routine(again)["result"]["ok"])
        self.jobs.workspace_allowed.side_effect = lambda path, client: True
        theirs = dict(self.publication("work/claude-cart", client="chatgpt"), expected=C2)
        self.assertIn("needs_owner_approval", str(self.routine(theirs)))

    def test_routine_refuses_main_a_non_routine_destination_and_other_assistants_workspaces(self):
        self.register()
        self.assertIn("needs_owner_approval", str(self.routine(self.publication("main"))))
        self.assertIn("workspace_not_authorized", str(self.routine(self.publication("work/x", client="chatgpt"))))
        self.register(routine=False)
        self.assertIn("needs_owner_approval", str(self.routine(self.publication("work/claude-cart"))))
        self.assertEqual(self.pushed, [])

    def test_a_failed_push_is_reported_and_removal_needs_the_phone(self):
        self.register()
        with patch("stynpilot.broker.repo_push.Transport.publish_project",
                   side_effect=repo_git.WorkspaceError("git_push_refused_or_unverified")):
            done = self.approve(self.publication("main"))
        self.assertFalse(done["result"]["ok"])
        self.assertEqual(done["result"]["stopped"], "git_push_refused_or_unverified")
        removal = {"kind": "runner", "action": publishing.REMOVE, "name": "shop.github", "owner": "owner",
                   "device": DEVICE, "client": "claude", "project": "shop", "destination": "github",
                   "expires_at": self.expires()}
        self.assertTrue(self.approve(removal)["result"]["removed"])
        self.assertIsNone(publishing.record(self.state, "shop", "github"))


sys.path.insert(0, os.path.dirname(__file__))
try:
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class ServerTests(unittest.TestCase):
    if create_server is not None:
        call, d, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        self.routine = True
        original = self.broker.runner

        def runner(call, args=None):
            if call == "publish_destinations":
                self.broker.calls.append((call, dict(args or {})))
                return {"destinations": [{"project": "shop", "destination": "github", "provider": "github",
                                          "url": "https://github.com/bam5693/shop.git", "generation": "g" * 64,
                                          "routine": self.routine}]}
            if call == "project_publish_routine":
                self.broker.calls.append((call, dict(args or {})))
                if args["request"]["branch"] == "work/someone-elses":
                    raise fixtures.Refused("project_publish_needs_owner_approval")
                return {"ok": True, "branch": args["request"]["branch"]}
            return original(call, args)
        self.broker.runner = runner
        self.server = self.make_server()

    def invoke(self, operation, arguments):
        return self.call("stynpilot_invoke", self.d(operation=operation, version=1, arguments=arguments), "claude")

    def push(self, branch):
        return self.invoke("publish.push", {"workspace": PRIVATE, "destination": "github", "branch": branch,
                                            "commit": C2, "expected": "0" * 40})

    def test_routine_branch_goes_now_main_becomes_a_fingerprint_request(self):
        done = self.push("work/claude-cart")
        self.assertTrue(done["ok"], done)
        self.assertTrue(done["result"]["routine"])
        sent = [a for c, a in self.broker.calls if c == "project_publish_routine"][0]["request"]
        self.assertEqual((sent["url"], sent["generation"], sent["project"]),
                         ("https://github.com/bam5693/shop.git", "g" * 64, "shop"))
        asked = self.push("main")
        self.assertTrue(asked["ok"], asked)
        payload = self.store.payload(asked["result"]["request_id"])
        self.assertEqual((payload["action"], payload["branch"]), ("project_publish", "main"))
        self.routine = False
        self.assertEqual(self.store.payload(self.push("work/claude-cart")["result"]["request_id"])["action"],
                         "project_publish")

    def test_a_branch_the_installer_does_not_count_as_yours_becomes_a_fingerprint_request(self):
        asked = self.push("work/someone-elses")
        self.assertTrue(asked["ok"], asked)
        payload = self.store.payload(asked["result"]["request_id"])
        self.assertEqual((payload["action"], payload["branch"]), ("project_publish", "work/someone-elses"))

    def test_built_in_projects_and_bad_urls_are_refused(self):
        self.assertIn("local_forgejo_only", str(self.invoke("publish.request-destination", {
            "project": "stynpilot", "destination": "github", "provider": "github",
            "url": "https://github.com/bam5693/stynpilot"})))
        bad = self.invoke("publish.request-destination", {"project": "shop", "destination": "github",
                                                          "provider": "github", "url": "https://evil.example/a/b"})
        self.assertIn("url_invalid", str(bad))
        good = self.invoke("publish.request-destination", {"project": "shop", "destination": "github",
                                                           "provider": "github", "url": "https://github.com/bam5693/shop",
                                                           "routine": True})
        self.assertTrue(good["ok"], good)
        self.assertEqual(self.store.payload(good["result"]["request_id"])["url"], "https://github.com/bam5693/shop.git")


if __name__ == "__main__":
    unittest.main()
