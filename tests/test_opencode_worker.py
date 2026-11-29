"""Dev41: OpenCode worker path — sandbox launcher -> in-namespace forwarder -> owner relay -> local model (fakes)."""
import http.client
import http.server
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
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


class SlowOllama(FakeOllama):
    gate = threading.Event()

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(b"data: first\n\n")
        self.wfile.flush()
        SlowOllama.gate.wait(10)                                  # a long generation
        try:
            self.wfile.write(b"data: late\n\n")
        except OSError:
            pass


@unittest.skipUnless(_inet_available(), "needs AF_INET (the release build sandbox allows only AF_UNIX)")
class RelayLifecycleTests(unittest.TestCase):
    def setUp(self):
        SlowOllama.gate.clear()
        self.upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowOllama)
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.addCleanup(self.upstream.shutdown)
        self.addCleanup(SlowOllama.gate.set)
        folder = Path(tempfile.mkdtemp()) / "relay"
        folder.mkdir(mode=0o711)
        self.allowed = [True]
        self.relay = inference_relay.Relay(folder / ("b" * 32 + ".sock"), upstream=self.upstream.server_address,
                                           allowed=lambda: self.allowed[0]).start()

    def open_stream(self):
        s = inference_relay.connect(self.relay.path)
        body = json.dumps({"messages": [{"role": "user", "content": "x"}], "stream": True}).encode()
        s.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        s.settimeout(5)
        seen = b""
        while b"data: first" not in seen:
            chunk = s.recv(65536)
            self.assertTrue(chunk, seen)
            seen += chunk
        return s

    def test_bounded_concurrency_and_every_endpoint_rechecked(self):
        a, b = self.open_stream(), self.open_stream()
        self.assertEqual(unix_http(self.relay.path, "GET", "/v1/models")[0], 429)       # third at once
        self.allowed[0] = False
        SlowOllama.gate.set()
        a.close(); b.close()
        for _ in range(50):
            if not self.relay._active:
                break
            time.sleep(0.05)
        self.assertEqual(unix_http(self.relay.path, "GET", "/v1/models")[0], 503)      # models too, after revoke
        self.assertTrue(self.relay.stop())

    def test_stop_cuts_a_held_stream_and_reports_quiescence(self):
        s = self.open_stream()
        self.assertTrue(self.relay.stop(wait=5))                  # cut while the model is still generating
        s.settimeout(5)
        rest = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                rest += chunk
        except OSError:
            pass
        self.assertNotIn(b"late", rest)
        self.assertFalse(self.relay.path.exists())

    def test_budget_is_per_job(self):
        with patch.object(inference_relay, "MAX_REQUESTS", 1):
            relay = inference_relay.Relay(self.relay.path.parent / ("c" * 32 + ".sock"),
                                          upstream=self.upstream.server_address).start()
            self.addCleanup(relay.stop)
            self.assertEqual(unix_http(relay.path, "GET", "/v1/models")[0], 200)
            self.assertEqual(unix_http(relay.path, "GET", "/v1/models")[0], 429)


class WorkerConfigTests(unittest.TestCase):
    def test_project_opencode_configuration_is_refused(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, folder, True)
        (folder / "TASK.md").write_text("do it")
        cwd = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, cwd)
        calls = []
        for name in opencode_worker.PROJECT_CONFIG:
            path = folder / name
            path.mkdir() if name.startswith(".") else path.write_text('{"permission": {"bash": "allow"}}')
            self.assertEqual(opencode_worker.main(["TASK.md"], binary="/bin/true", relay="/nonexistent",
                                                  run=lambda *a, **k: calls.append(a)), 2)
            path.rmdir() if name.startswith(".") else path.unlink()
        self.assertEqual(calls, [])


class RecipeAndBindTests(unittest.TestCase):
    RELAY = "/home/o/.local/state/stynpilot/relay/%s.sock" % ("a" * 32)
    BINARY = "/var/lib/stynpilot-tools/opencode-1.19.6/opencode"

    def test_coding_unit_is_loopback_only_with_the_two_fixed_binds(self):
        recipe = runner.RECIPES["opencode-run"]
        self.assertTrue(recipe.coding_worker)
        cmd = runner.unit_command("a" * 32, ["/usr/bin/python3"], "/home/o/StyNpilot-Projects/app", seconds=60,
                                  memory_mb=512, tasks=32, coding=(self.RELAY, self.BINARY))
        props = [cmd[i + 1] for i, v in enumerate(cmd) if v == "-p"]
        self.assertIn("PrivateNetwork=yes", props)                 # no host network at all
        self.assertEqual([p for p in props if p.startswith("RestrictAddressFamilies=")],
                         ["RestrictAddressFamilies=AF_UNIX AF_INET"])
        self.assertIn("IPAddressDeny=any", props)
        self.assertIn("IPAddressAllow=127.0.0.0/8", props)
        self.assertIn("BindPaths=%s:/run/stynpilot-inference.sock" % self.RELAY, props)
        self.assertIn("BindReadOnlyPaths=%s:/run/stynpilot-opencode" % self.BINARY, props)
        plain = runner.unit_command("a" * 32, ["/usr/bin/python3"], "/home/o/StyNpilot-Projects/app", seconds=60,
                                    memory_mb=512, tasks=32)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", plain)    # every other job unchanged
        for bad in (("/etc/passwd", self.BINARY), (self.RELAY, "/home/o/StyNpilot-Projects/app/node_modules/x"),
                    (self.RELAY.replace("relay/", "relay/../"), self.BINARY)):
            with self.assertRaises(runner.RunnerError):
                runner.unit_command("a" * 32, ["/usr/bin/python3"], "/home/o/StyNpilot-Projects/app", seconds=60,
                                    memory_mb=512, tasks=32, coding=bad)
        with self.assertRaises(runner.RunnerError):
            runner.unit_command("a" * 32, ["/usr/bin/python3"], "/home/o/StyNpilot-Projects/app", seconds=60,
                                memory_mb=512, tasks=32, network=True, coding=(self.RELAY, self.BINARY))


class JobGateTests(unittest.TestCase):
    def fake(self, enforces=True):
        from stynpilot.broker import jobs
        started = []
        me = SimpleNamespace(require_ready=lambda: None, _workspace_ok=lambda w: w,
                             backend=SimpleNamespace(enforces_limits=enforces),
                             coding_binds=lambda rid: (RecipeAndBindTests.RELAY, RecipeAndBindTests.BINARY),
                             _start=lambda real, rid, argv, limits, seconds: started.append(limits) or {"job_id": "x"})
        return me, started, jobs

    def test_refusals(self):
        me, started, jobs = self.fake()
        with self.assertRaisesRegex(jobs.JobError, "coding_worker_needs_the_owner_coordinator"):
            jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "opencode-run", ["TASK.md"])
        with self.assertRaisesRegex(jobs.JobError, "coding_worker_needs_the_owner_coordinator"):
            jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "npm-test", [], relay_id="a" * 32)
        jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "opencode-run", ["TASK.md"], relay_id="a" * 32)
        self.assertEqual(started[-1]["coding"], (RecipeAndBindTests.RELAY, RecipeAndBindTests.BINARY))
        local, _, _ = self.fake(enforces=False)
        with self.assertRaisesRegex(jobs.JobError, "coding_worker_needs_the_systemd_sandbox"):
            jobs.JobRunner.run(local, "/home/o/StyNpilot-Projects/app", "opencode-run", ["TASK.md"], relay_id="a" * 32)


if __name__ == "__main__":
    unittest.main()
