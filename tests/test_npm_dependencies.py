"""Dev42: npm dependency setup = strict lock policy -> fetch-only sandbox -> offline install (review Dev41 B2)."""
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import npm_lock, npm_fetch_worker, runner
from stynpilot.broker import npm_fetch

GOOD = {"lockfileVersion": 3, "packages": {
    "": {"name": "t", "dependencies": {"left-pad": "1.3.0", "@types/node": "1.0.0"}},
    "node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                              "integrity": "sha512-" + "A" * 86 + "=="},
    "node_modules/@types/node": {"version": "1.0.0",
                                 "resolved": "https://registry.npmjs.org/@types/node/-/node-1.0.0.tgz",
                                 "integrity": "sha512-" + "B" * 86 + "=="},
    "node_modules/x/node_modules/bundled": {"inBundle": True, "version": "1.0.0"}}}
MANIFEST = json.dumps({"name": "t", "version": "1.0.0"}).encode()


def lock(**change):
    data = json.loads(json.dumps(GOOD))
    for path, entry in change.items():
        data["packages"]["node_modules/" + path] = entry
    return json.dumps(data).encode()


class LockPolicyTests(unittest.TestCase):
    def test_only_registry_tarballs_with_sha512(self):
        self.assertEqual(npm_lock.tarballs(lock(), MANIFEST, has_npmrc=False),
                         ["https://registry.npmjs.org/@types/node/-/node-1.0.0.tgz",
                          "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"])

    def test_everything_else_is_refused(self):
        sha = "sha512-" + "C" * 86 + "=="
        cases = {
            "git": {"resolved": "git+ssh://git@github.com/a/b.git#abc", "integrity": sha},
            "file": {"resolved": "file:../evil", "integrity": sha},
            "link": {"link": True, "resolved": "../evil"},
            "other-host": {"resolved": "https://evil.example/left-pad/-/left-pad-1.0.0.tgz", "integrity": sha},
            "approval-page": {"resolved": "https://deckplayhq.tail4bc147.ts.net:8443/x/-/x-1.0.0.tgz", "integrity": sha},
            "http": {"resolved": "http://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": sha},
            "lookalike": {"resolved": "https://registry.npmjs.org.evil.example/a/-/a-1.0.0.tgz", "integrity": sha},
            "query": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz?leak=secret", "integrity": sha},
            "encoded": {"resolved": "https://registry.npmjs.org/a/-/a%2F..-1.0.0.tgz", "integrity": sha},
            "other-file": {"resolved": "https://registry.npmjs.org/a/-/b-1.0.0.tgz", "integrity": sha},
            "no-integrity": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
            "sha1": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "sha1-" + "A" * 27 + "="},
            "two-hashes": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": sha + " " + sha},
        }
        for name, entry in cases.items():
            with self.subTest(name=name), self.assertRaises(npm_lock.LockRefused):
                npm_lock.tarballs(lock(**{name: entry}), MANIFEST, has_npmrc=False)
        with self.assertRaisesRegex(npm_lock.LockRefused, "npm_project_config_not_allowed"):
            npm_lock.tarballs(lock(), MANIFEST, has_npmrc=True)
        with self.assertRaisesRegex(npm_lock.LockRefused, "npm_workspaces_not_allowed"):
            npm_lock.tarballs(lock(), json.dumps({"workspaces": ["packages/*"]}).encode(), has_npmrc=False)
        for bad in (b"{", json.dumps({"lockfileVersion": 1, "dependencies": {}}).encode()):
            with self.assertRaises(npm_lock.LockRefused):
                npm_lock.tarballs(bad, MANIFEST, has_npmrc=False)

    def test_refusal_happens_before_any_fetch(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        (folder / "package.json").write_bytes(MANIFEST)
        (folder / "package-lock.json").write_bytes(lock())
        (folder / ".npmrc").write_text("registry=https://evil.example/\n")
        with patch.object(npm_fetch, "fetch") as fetch, self.assertRaisesRegex(npm_fetch.FetchRefused, "npm_project"):
            npm_fetch.plan(str(folder))
        fetch.assert_not_called()
        (folder / ".npmrc").unlink()
        os.symlink("/etc/passwd", folder / "package-lock.json.tmp")
        (folder / "package-lock.json").unlink()
        os.rename(folder / "package-lock.json.tmp", folder / "package-lock.json")
        with self.assertRaises(npm_fetch.FetchRefused):
            npm_fetch.plan(str(folder))                                       # symlinked lockfile refused


class FetchSandboxTests(unittest.TestCase):
    def test_sandbox_has_no_project_tree_and_egress_only_to_the_registry(self):
        cmd = npm_fetch.command("u", ["104.16.1.34/32", "2606:4700::6810:122/128"])
        props = [a.split("=", 1)[1] for a in cmd if a.startswith("--property=")]
        self.assertIn("IPAddressDeny=any", props)
        self.assertIn("IPAddressAllow=127.0.0.53/32 104.16.1.34/32 2606:4700::6810:122/128", props)
        self.assertIn("ProtectHome=yes", props)
        self.assertIn("DynamicUser=yes", props)
        self.assertFalse(any(p.startswith(("BindPaths", "BindReadOnlyPaths", "LoadCredential")) for p in props))

    def test_registry_resolution_must_be_public(self):
        import socket
        fake = lambda addrs: (lambda host, port, proto=0: [(socket.AF_INET, 1, 6, "", (a, port)) for a in addrs])
        self.assertEqual(npm_fetch.registry_addresses(fake(["104.16.1.34"])), ["104.16.1.34/32"])
        for bad in (["127.0.0.1"], ["10.0.0.5"], ["100.101.102.103"], []):
            with self.assertRaises(npm_fetch.FetchRefused):
                npm_fetch.registry_addresses(fake(bad))

    def test_worker_refuses_to_fetch_when_the_filter_is_not_enforced(self):
        calls = []
        stdin = io.BytesIO(json.dumps({"urls": ["https://registry.npmjs.org/a/-/a-1.0.0.tgz"]}).encode())
        with patch("sys.stdin", io.TextIOWrapper(stdin)), patch("sys.stdout", new_callable=io.StringIO) as out:
            npm_fetch_worker.main(run=lambda *a, **k: calls.append(a), probe=lambda: False)
        self.assertEqual(json.loads(out.getvalue())["error"], "npm_fetch_egress_not_restricted")
        self.assertEqual(calls, [])
        for request in ({"urls": ["https://evil.example/a/-/a-1.0.0.tgz"]}, {"urls": []}, {}):
            stdin = io.BytesIO(json.dumps(request).encode())
            with patch("sys.stdin", io.TextIOWrapper(stdin)), patch("sys.stdout", new_callable=io.StringIO) as out:
                npm_fetch_worker.main(run=lambda *a, **k: calls.append(a), probe=lambda: True)
            self.assertEqual(json.loads(out.getvalue())["error"], "npm_fetch_request_invalid")
        self.assertEqual(calls, [])


class OfflineInstallUnitTests(unittest.TestCase):
    def test_offline_recipe_keeps_no_network_and_reads_the_cache_only(self):
        recipe = runner.RECIPES["npm-ci-offline"]
        self.assertIn("--offline", recipe.argv)
        self.assertIn("--ignore-scripts", recipe.argv)
        cmd = runner.unit_command("a" * 32, list(recipe.argv), "/home/o/StyNpilot-Projects/app", seconds=60,
                                  memory_mb=512, tasks=32, npm_cache=True)
        props = [cmd[i + 1] for i, v in enumerate(cmd) if v == "-p"]
        self.assertIn("PrivateNetwork=yes", props)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", props)
        self.assertIn("BindReadOnlyPaths=/var/lib/private/stynpilot-npm-cache:/run/stynpilot-npm-cache", props)
        self.assertFalse(any(r.npm_cache for n, r in runner.RECIPES.items() if n != "npm-ci-offline"))


def _registry_reachable():
    try:
        return subprocess.run(["npm", "view", "left-pad@1.3.0", "version"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(shutil.which("npm") and _registry_reachable(), "needs npm and the public registry")
class EndToEndTests(unittest.TestCase):
    def test_fetch_only_then_offline_install_from_a_read_only_cache(self):
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work, True)
        (work / "package.json").write_text(json.dumps({"name": "t", "version": "1.0.0", "private": True,
                                                       "dependencies": {"left-pad": "1.3.0", "is-number": "7.0.0"}}))
        subprocess.run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
                       cwd=work, check=True, capture_output=True, timeout=120)
        urls = npm_fetch.plan(str(work))
        cache = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, cache, True)
        stdin = io.BytesIO(json.dumps({"urls": urls}).encode())
        with patch.object(npm_fetch_worker, "CACHE", str(cache)), \
                patch.object(npm_fetch_worker, "NPM", shutil.which("npm")), patch("sys.stdin", io.TextIOWrapper(stdin)), \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            npm_fetch_worker.main(probe=lambda: True)                  # the real filter is proven live on the Ryzen
        self.assertEqual(json.loads(out.getvalue()), {"ok": True, "fetched": 2})
        subprocess.run(["chmod", "-R", "a-w", str(cache)], check=True)
        self.addCleanup(subprocess.run, ["chmod", "-R", "u+w", str(cache)])
        argv = [a.replace("/run/stynpilot-npm-cache", str(cache)).replace("/tmp/npm-logs", str(work / ".logs"))
                for a in runner.RECIPES["npm-ci-offline"].argv]
        argv[0] = shutil.which("npm")
        done = subprocess.run(argv, cwd=work, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(sorted(os.listdir(work / "node_modules")), [".package-lock.json", "is-number", "left-pad"])
