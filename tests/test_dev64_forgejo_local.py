"""Dev64-A: this computer's own Forgejo as a publishing/import destination (exact loopback URL, loopback-only sandbox)."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import repo_git
from stynpilot.broker import publishing

LOCAL_URL = "http://127.0.0.1:3000/coty/shop.git"
FT = "a" * 40
C1, C2 = "1" * 40, "2" * 40


class UrlTests(unittest.TestCase):
    def test_only_the_exact_loopback_forgejo_url_is_accepted(self):
        self.assertEqual(publishing.check_url("forgejo-local", "http://127.0.0.1:3000/coty/shop"), LOCAL_URL)
        self.assertEqual(publishing.check_url("forgejo-local", LOCAL_URL), LOCAL_URL)
        for url in ("https://127.0.0.1:3000/coty/shop.git", "http://localhost:3000/coty/shop.git",
                    "http://127.0.0.1:3001/coty/shop.git", "http://127.0.0.1/coty/shop.git",
                    "http://[::1]:3000/coty/shop.git", "http://10.0.0.5:3000/coty/shop.git",
                    "http://127.0.0.1:3000/a/b/c.git", "http://u:p@127.0.0.1:3000/coty/shop.git",
                    "http://127.0.0.1:3000/coty/../shop.git", "http://127.0.0.1:3000/coty/shop.git?x=1"):
            with self.subTest(url=url), self.assertRaises(publishing.PublishRefused):
                publishing.check_url("forgejo-local", url)

    def test_other_providers_never_accept_plain_http(self):
        for provider, url in (("forgejo", LOCAL_URL), ("github", "http://github.com/a/b.git"),
                              ("gitlab", "http://gitlab.com/a/b.git")):
            with self.subTest(provider=provider), self.assertRaises(publishing.PublishRefused):
                publishing.check_url(provider, url)

    def test_registration_and_phone_text(self):
        payload = {"client": "claude", "project": "shop", "destination": "local", "provider": "forgejo-local",
                   "url": LOCAL_URL, "routine": True, "days": 30, "name": "shop.local"}
        self.assertEqual(publishing.check_destination(payload)["provider"], "forgejo-local")
        self.assertIn("this computer's own Forgejo", publishing.destination_summary(payload)[0])
        self.assertTrue(publishing.token_digest(FT))


class SandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def transport(self):
        from stynpilot.broker import repo_push
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
        return repo_push.Transport(self.tmp.name, run=run), calls

    def test_local_push_sandbox_reaches_only_loopback(self):
        t, calls = self.transport()
        t.publish_project(b"bundle", {"provider": "forgejo-local", "url": LOCAL_URL, "token": FT}, "work/a", C2, C1)
        props = [a for a in calls[0] if a.startswith("--property=")]
        self.assertIn("--property=IPAddressDeny=any", props)
        self.assertIn("--property=IPAddressAllow=localhost", props)
        self.assertEqual(calls[0][-6:], ["project", "forgejo-local", LOCAL_URL, "work/a", C2, C1])
        self.assertEqual(list(Path(self.tmp.name).glob("project-publish-*")), [])   # token file gone

    def test_remote_providers_keep_their_network(self):
        t, calls = self.transport()
        t.publish_project(b"bundle", {"provider": "forgejo", "url": "https://pi.example.net:3000/c/s.git",
                                      "token": FT}, "work/a", C2, C1)
        self.assertFalse(any("IPAddress" in a for a in calls[0]))

    def test_a_mismatched_provider_and_url_never_reaches_the_sandbox(self):
        t, calls = self.transport()
        with self.assertRaises((repo_git.WorkspaceError, publishing.PublishRefused)):
            t.publish_project(b"bundle", {"provider": "forgejo", "url": LOCAL_URL, "token": FT}, "work/a", C2, C1)
        self.assertEqual(calls, [])


class GitConfigTests(unittest.TestCase):
    """Inside the sandbox: plain-http git is enabled only for the loopback Forgejo."""

    def first_git_command(self, provider, remote):
        from stynpilot import repo_push
        seen = []

        def fake(cmd, **kw):
            seen.append(cmd)
            raise subprocess.CalledProcessError(1, cmd)
        with patch.object(repo_push.subprocess, "run", fake):
            with self.assertRaises(subprocess.CalledProcessError):
                repo_push.fetch_bundle(provider, remote, "work/a", FT)
        return seen[0]

    def test_http_protocol_only_for_local(self):
        local = self.first_git_command("forgejo-local", LOCAL_URL)
        self.assertIn("protocol.http.allow=always", local)
        self.assertIn("http.followRedirects=false", local)
        remote = self.first_git_command("forgejo", "https://pi.example.net:3000/c/s.git")
        self.assertNotIn("protocol.http.allow=always", remote)

    def test_push_refuses_a_wrong_token_or_url_for_local(self):
        from stynpilot import repo_push
        for remote, token in ((LOCAL_URL, "glpat-" + "x" * 20), ("http://localhost:3000/coty/shop.git", FT)):
            with self.subTest(remote=remote), self.assertRaisesRegex(repo_git.WorkspaceError, "binding_invalid"):
                repo_push.push_bundle(b"x", "work/a", C2, C1, token, remote=remote,
                                      project=("forgejo-local", "x-access-token"))


class BuiltInProjectTests(unittest.TestCase):
    """Dev64-A2: StyNpilot and DeckPlay HQ may publish here, but only to this computer's own Forgejo."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = self.tmp.name

    def body(self, project="stynpilot", provider="forgejo-local", url="http://127.0.0.1:3000/coty/stynpilot.git"):
        return {"client": "claude", "project": project, "destination": "local", "provider": provider, "url": url,
                "routine": True, "days": 30, "name": "%s.local" % project}

    def test_only_the_local_forgejo_for_built_in_projects(self):
        self.assertEqual(publishing.check_destination(self.body())["project"], "stynpilot")
        self.assertEqual(publishing.check_destination(self.body("deckplay-hq"))["project"], "deckplay-hq")
        for provider, url in (("github", "https://github.com/bam5693/stynpilot.git"),
                              ("forgejo", "https://pi.example.net:3000/coty/stynpilot.git")):
            with self.subTest(provider=provider), self.assertRaisesRegex(publishing.PublishRefused,
                                                                         "local_forgejo_only"):
                publishing.check_destination(self.body(provider=provider, url=url))
        self.assertEqual(publishing.check_destination(self.body("shop", "github", "https://github.com/a/shop.git"))
                         ["provider"], "github")                     # other projects unchanged

    def test_a_stored_non_local_record_for_a_built_in_project_is_ignored(self):
        body = self.body(provider="github", url="https://github.com/bam5693/stynpilot.git")
        publishing.save(self.state, body, "github_pat_" + "A" * 30)
        self.assertIsNone(publishing.record(self.state, "stynpilot", "local"))
        self.assertEqual(publishing.listing(self.state), [])

    def test_shared_checkout_or_private_copy_of_the_same_project(self):
        publishing.save(self.state, self.body(), FT)
        data = publishing.record(self.state, "stynpilot", "local")
        from stynpilot import project_workspaces
        for workspace, ok in (("stynpilot", True), (project_workspaces.private_name("stynpilot", "claude"), True),
                              ("deckplay-hq", False), (project_workspaces.private_name("shop", "claude"), False)):
            request = {"kind": "runner", "action": publishing.PUBLISH, "name": "stynpilot.local", "client": "claude",
                       "project": "stynpilot", "workspace": workspace, "destination": "local", "url": data["url"],
                       "branch": "work/dev64", "commit": C2, "expected": C1, "generation": data["generation"]}
            with self.subTest(workspace=workspace):
                if ok:
                    self.assertEqual(publishing.check_publish(request, self.state)["provider"], "forgejo-local")
                else:
                    with self.assertRaisesRegex(publishing.PublishRefused, "not_in_project"):
                        publishing.check_publish(request, self.state)


class LoopbackGateTests(unittest.TestCase):
    """The fail-closed gate that runs first inside the forgejo-local sandbox (no token read before it passes)."""

    def run_gate(self, v4=None, v6=None, reachable=True, no_v6=False, v6_socket_error=None):
        import errno
        import socket
        from stynpilot import repo_push
        outcomes = {socket.AF_INET: v4, socket.AF_INET6: v6}

        class Probe:
            def __init__(self, family, kind):
                if family == socket.AF_INET6 and no_v6:
                    raise OSError(errno.EAFNOSUPPORT, "no v6")
                if family == socket.AF_INET6 and v6_socket_error:
                    raise OSError(v6_socket_error, "x")
                self.family = family

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def sendto(self, data, address):
                self.sent = (data, address)
                code = outcomes[self.family]
                if code is not None:
                    raise OSError(code, "x")
                return 0

        def connect(address, timeout):
            self.assertEqual(address, ("127.0.0.1", 3000))
            if not reachable:
                raise ConnectionRefusedError()
            class C:
                def __enter__(s): return s
                def __exit__(s, *a): return False
            return C()
        with patch.object(socket, "socket", Probe), patch.object(socket, "create_connection", connect):
            repo_push.loopback_gate()

    def test_passes_only_with_the_filter_attached(self):
        import errno
        self.run_gate(errno.EPERM, errno.EPERM)
        self.run_gate(errno.EPERM, errno.ENETUNREACH)               # no IPv6 route: nothing reachable
        self.run_gate(errno.EPERM, no_v6=True)
        for kw in ({"v4": None, "v6": errno.EPERM},                  # IPv4 left the machine: no filter
                   {"v4": errno.ENETUNREACH, "v6": errno.EPERM},     # unroutable is not proof of a filter
                   {"v4": errno.EPERM, "v6": None},
                   {"v4": errno.EPERM, "v6_socket_error": errno.ENOBUFS},   # resource error is not "no IPv6"
                   {"v4": errno.EPERM, "v6_socket_error": errno.EMFILE},
                   {"v4": errno.EPERM, "v6": errno.EPERM, "reachable": False}):
            with self.subTest(**kw), self.assertRaises(repo_git.WorkspaceError):
                self.run_gate(**kw)

    def test_probe_mode_and_token_order(self):
        import sys
        from stynpilot import repo_push
        order = []
        with patch.object(repo_push, "loopback_gate", lambda: order.append("gate")), \
                patch.object(sys, "argv", ["x", "probe"]):
            self.assertEqual(repo_push.main(), 0)
        self.assertEqual(order, ["gate"])

        def refuse():
            raise repo_git.WorkspaceError("local_forgejo_confinement_unverified")
        with patch.object(repo_push, "loopback_gate", refuse), \
                patch.object(sys, "argv", ["x", "fetch", "forgejo-local", LOCAL_URL, "work/a"]), \
                patch.dict("os.environ", {}, clear=True):
            self.assertEqual(repo_push.main(), 1)                    # never reached the credential

    def test_push_reads_no_token_unless_the_gate_passes(self):
        import io
        import sys
        from stynpilot import repo_push
        read = []
        real = Path.read_text

        def spy(path, *a, **kw):
            read.append(str(path))
            return real(path, *a, **kw)

        def refuse():
            raise repo_git.WorkspaceError("local_forgejo_confinement_unverified")
        with tempfile.TemporaryDirectory() as creds:
            (Path(creds) / "publish").write_text(FT)
            for provider, remote in (("forgejo-local", LOCAL_URL), ):
                for mode in ("project", "fetch"):
                    argv = (["x", "project", provider, remote, "work/a", C2, C1] if mode == "project"
                            else ["x", "fetch", provider, remote, "work/a"])
                    with self.subTest(mode=mode), patch.object(repo_push, "loopback_gate", refuse), \
                            patch.object(sys, "argv", argv), patch.object(Path, "read_text", spy), \
                            patch.dict("os.environ", {"CREDENTIALS_DIRECTORY": creds}), \
                            patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b""))):
                        self.assertEqual(repo_push.main(), 1)
            self.assertEqual(read, [])                                # the token file was never opened


class LoopbackCheckTests(unittest.TestCase):
    def test_the_readiness_check_runs_with_no_credential(self):
        from stynpilot.broker import repo_push
        calls = []
        for code, ok in ((0, True), (1, False)):
            def run(cmd, **kw):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, code, stdout=b"", stderr=b"")
            with tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(repo_push.Transport(tmp, run=run).loopback_check()["ok"], ok)
        self.assertFalse(any("LoadCredential" in a for a in calls[0]))
        self.assertIn("--property=IPAddressDeny=any", calls[0])
        self.assertEqual(calls[0][-1], "probe")


if __name__ == "__main__":
    unittest.main()
