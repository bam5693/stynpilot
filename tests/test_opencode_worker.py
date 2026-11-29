"""Dev41: OpenCode worker path — sandbox launcher -> in-namespace forwarder -> owner relay -> local model (fakes)."""
import http.client
import http.server
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import inference_relay, local_ai, opencode_worker, runner


class FakeOllama(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOllama.seen.append((self.path, body))
        data = json.dumps({"choices": [{"message": {"role": "assistant", "content": "done"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def unix_http(path, method, target, body=None, length=None):
    s = inference_relay.connect(path)
    data = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    head = "%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % (method, target, len(data) if length is None else length)
    s.sendall(head.encode() + data)
    out = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        out += chunk
    s.close()
    status = int(out.split(b" ", 2)[1])
    return status, out.split(b"\r\n\r\n", 1)[1]


def _inet_available():
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
        return True
    except OSError:
        return False


@unittest.skipUnless(_inet_available(), "needs AF_INET (the release build sandbox allows only AF_UNIX)")
class RelayTests(unittest.TestCase):
    def setUp(self):
        FakeOllama.seen = []
        self.upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeOllama)
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.addCleanup(self.upstream.shutdown)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "relay"
        self.folder.mkdir(mode=0o711)
        self.allowed = [True]
        self.relay = inference_relay.Relay(self.folder / ("a" * 32 + ".sock"), upstream=self.upstream.server_address,
                                           allowed=lambda: self.allowed[0]).start()
        self.addCleanup(self.relay.stop)

    def test_only_the_pinned_model_and_two_endpoints(self):
        path = self.relay.path
        status, body = unix_http(path, "GET", "/v1/models")
        self.assertEqual((status, json.loads(body)["data"][0]["id"]), (200, local_ai.MODEL))
        status, body = unix_http(path, "POST", "/v1/chat/completions",
                                 {"model": "someone-elses-cloud-model", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(status, 200)
        self.assertEqual(FakeOllama.seen[-1], ("/v1/chat/completions",
                                               {"model": local_ai.MODEL, "messages": [{"role": "user", "content": "hi"}]}))
        for method, target in (("POST", "/api/pull"), ("DELETE", "/api/delete"), ("GET", "/api/tags"),
                               ("POST", "/v1/embeddings"), ("GET", "http://example.com/v1/models")):
            self.assertEqual(unix_http(path, method, target, {"messages": []})[0], 404, target)
        self.assertEqual(unix_http(path, "POST", "/v1/chat/completions", b"x", length=(2 << 20))[0], 413)
        self.assertEqual(unix_http(path, "POST", "/v1/chat/completions", {"no": "messages"})[0], 400)
        self.allowed[0] = False                                         # claim lost / client revoked
        self.assertEqual(unix_http(path, "POST", "/v1/chat/completions", {"messages": []})[0], 503)
        self.assertEqual(len(FakeOllama.seen), 1)
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o666")
        self.relay.stop()
        self.assertFalse(path.exists())

    def test_refuses_an_unsafe_folder_or_an_existing_socket(self):
        with self.assertRaises(inference_relay.RelayError):
            inference_relay.Relay(self.relay.path).start()
        os.chmod(self.folder, 0o777)
        with self.assertRaises(inference_relay.RelayError):
            inference_relay.Relay(self.folder / "b.sock").start()

    def test_the_sandbox_launcher_reaches_the_model_only_through_the_relay(self):
        folder = Path(tempfile.mkdtemp())
        (folder / "TASK.md").write_text("Add a docstring to app.py")
        fake = folder / "fake-opencode"
        fake.write_text("#!/usr/bin/python3\n"
                        "import json, os, sys, urllib.request\n"
                        "cfg = json.load(open(os.path.join(os.environ['XDG_CONFIG_HOME'], 'opencode', 'opencode.json')))\n"
                        "url = cfg['provider']['stynpilot']['options']['baseURL'] + '/chat/completions'\n"
                        "req = urllib.request.Request(url, data=json.dumps({'messages': [{'role': 'user', 'content': sys.argv[-1]}]}).encode(),"
                        " headers={'Content-Type': 'application/json'})\n"
                        "print(json.load(urllib.request.urlopen(req, timeout=10))['choices'][0]['message']['content'])\n"
                        "print(json.dumps({'permission': cfg['permission'], 'argv': sys.argv[1:4]}))\n")
        fake.chmod(0o755)
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        cwd = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, cwd)
        out = folder / "out.txt"
        import subprocess

        def run(argv, **kw):
            with open(out, "w") as handle:
                return subprocess.run(argv, stdout=handle, **kw)
        with patch.dict(os.environ, {"STYNPILOT_TEST_OPENCODE_HOME": str(folder / "home")}):
            code = opencode_worker.main(["TASK.md"], binary=str(fake), relay=str(self.relay.path), port=port, run=run)
        self.assertEqual(code, 0, out.read_text())
        lines = out.read_text().splitlines()
        self.assertEqual(lines[0], "done")
        seen = json.loads(lines[1])
        self.assertEqual(seen["permission"]["bash"], "deny")
        self.assertEqual(seen["permission"]["webfetch"], "deny")
        self.assertEqual(seen["argv"][:2], ["run", "--model"])
        self.assertEqual(FakeOllama.seen[-1][1]["model"], local_ai.MODEL)
        self.assertEqual(FakeOllama.seen[-1][1]["messages"][0]["content"], "Add a docstring to app.py")
        for bad in (["../etc/passwd"], [], ["missing.md"]):
            self.assertEqual(opencode_worker.main(bad, binary=str(fake), relay=str(self.relay.path), port=port, run=run), 2)


class RecipeAndBindTests(unittest.TestCase):
    def test_coding_recipe_only_with_the_two_fixed_binds(self):
        recipe = runner.RECIPES["opencode-run"]
        self.assertTrue(recipe.coding_worker)
        self.assertFalse(recipe.public_network)
        good = (("/home/o/.local/state/stynpilot/relay/%s.sock" % ("a" * 32), "/run/stynpilot-inference.sock", False),
                ("/home/o/StyNpilot-Projects/opencode-tools/node_modules/opencode-linux-x64/bin/opencode",
                 "/run/stynpilot-opencode", True))
        cmd = runner.unit_command("a" * 32, ["/usr/bin/python3"], "/home/o/StyNpilot-Projects/app", seconds=60,
                                  memory_mb=512, tasks=32, binds=good)
        props = [cmd[i + 1] for i, v in enumerate(cmd) if v == "-p"]
        self.assertIn("PrivateNetwork=yes", props)
        self.assertIn("BindPaths=%s:/run/stynpilot-inference.sock" % good[0][0], props)
        self.assertIn("BindReadOnlyPaths=%s:/run/stynpilot-opencode" % good[1][0], props)
        for bad in (((good[0][0], "/etc/passwd", False),), ((good[1][0], "/run/stynpilot-opencode", False),),
                    (("relative/path", "/run/stynpilot-inference.sock", False),),
                    (("/home/o/a b", "/run/stynpilot-inference.sock", False),)):
            with self.assertRaises(runner.RunnerError):
                runner.unit_command("a" * 32, ["/usr/bin/python3"], "/home/o/StyNpilot-Projects/app", seconds=60,
                                    memory_mb=512, tasks=32, binds=bad)


if __name__ == "__main__":
    unittest.main()


class JobGateTests(unittest.TestCase):
    """The coding recipe can never start through the ordinary job tool, nor without the systemd sandbox."""
    def fake(self, enforces=True):
        from types import SimpleNamespace
        from stynpilot.broker import jobs
        started = []
        me = SimpleNamespace(require_ready=lambda: None, _workspace_ok=lambda w: w,
                             backend=SimpleNamespace(enforces_limits=enforces),
                             coding_binds=lambda rid: (("/r.sock", "/run/stynpilot-inference.sock", False),),
                             _start=lambda real, rid, argv, limits, seconds: started.append(limits) or {"job_id": "x"})
        return me, started, jobs

    def test_refusals(self):
        me, started, jobs = self.fake()
        with self.assertRaisesRegex(jobs.JobError, "coding_worker_needs_the_owner_coordinator"):
            jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "opencode-run", ["TASK.md"])
        with self.assertRaisesRegex(jobs.JobError, "coding_worker_needs_the_owner_coordinator"):
            jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "npm-test", [], relay_id="a" * 32)
        jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "opencode-run", ["TASK.md"], relay_id="a" * 32)
        self.assertEqual(started[-1]["binds"], (("/r.sock", "/run/stynpilot-inference.sock", False),))
        local, _, _ = self.fake(enforces=False)
        with self.assertRaisesRegex(jobs.JobError, "coding_worker_needs_the_systemd_sandbox"):
            jobs.JobRunner.run(local, "/home/o/StyNpilot-Projects/app", "opencode-run", ["TASK.md"], relay_id="a" * 32)
        with self.assertRaisesRegex(jobs.JobError, "public_network_needs_the_systemd_sandbox"):
            jobs.JobRunner.run(local, "/home/o/StyNpilot-Projects/app", "npm-ci", [])
