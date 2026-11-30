"""Dev43 #3: isolated browser tests (desktop + mobile) on a root-held, digest-pinned Chromium, no network."""
import base64
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import runner
from stynpilot.broker import tools
from stynpilot.workspace import Workspace, WorkspaceError

HARNESS = Path(__file__).resolve().parents[1] / "src" / "stynpilot" / "browser_harness.mjs"
BROWSER = "/var/lib/stynpilot-tools/browser-1.65.0-158.0.0"


def _node():
    for candidate in ("/usr/bin/node", shutil.which("node"), "/opt/node22/bin/node"):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def _playwright_core():
    """A local playwright-core (the one bundled with the Python package) for the live harness test, if present."""
    try:
        import playwright
    except ImportError:
        return None
    path = Path(playwright.__file__).parent / "driver" / "package"
    return path if (path / "index.js").exists() else None


def _chrome():
    for candidate in ("/usr/bin/google-chrome", "/usr/bin/chromium", shutil.which("chromium") or ""):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


class RecipeAndUnitTests(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws, True)

    def test_recipe_takes_exactly_one_spec_path_inside_the_workspace(self):
        argv = runner.build_argv("browser-test", ["tests/browser.json"], self.ws)
        self.assertEqual(argv, ("/usr/bin/node", "/usr/lib/stynpilot/lib/stynpilot/browser_harness.mjs",
                                "tests/browser.json"))
        # Dev46.1: a project Playwright config and one test file or folder.
        self.assertEqual(runner.build_argv("browser-test", ["playwright.local.config.js", "tests/e2e/smoke.spec.js"], self.ws)[2:],
                         ("playwright.local.config.js", "tests/e2e/smoke.spec.js"))
        for bad in (["../x.json"], ["/etc/passwd"], ["--inspect"], [".hidden.json"], ["a.json", "b.json", "c.json"],
                    ["playwright.config.js", "--grep"], ["playwright.config.js", "../x.spec.js"]):
            with self.assertRaises(runner.RunnerError, msg=bad):
                runner.build_argv("browser-test", bad, self.ws)
        recipe = runner.RECIPES["browser-test"]
        self.assertTrue(recipe.browser)
        self.assertFalse(recipe.coding_worker or recipe.npm_cache)
        self.assertLess(recipe.tmp_mb, recipe.memory_mb)

    def unit(self, **extra):
        cmd = runner.unit_command("a" * 16, ("/usr/bin/node", "x"), "/home/o/StyNpilot-Projects/site",
                                  seconds=900, memory_mb=2048, tasks=512, tmp_mb=768, **extra)
        return [cmd[i + 1] for i, a in enumerate(cmd) if a == "-p"]

    def test_unit_keeps_the_private_network_and_allows_only_its_own_loopback(self):
        props = self.unit(browser=BROWSER)
        self.assertIn("PrivateNetwork=yes", props)
        self.assertEqual([p for p in props if p.startswith("RestrictAddressFamilies=")],
                         ["RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"])
        self.assertIn("IPAddressDeny=any", props)
        self.assertIn("IPAddressAllow=localhost", props)
        self.assertIn("BindReadOnlyPaths=%s:/run/stynpilot-browser" % BROWSER, props)
        self.assertIn("SystemCallErrorNumber=EPERM", props)
        # Everything else of the ordinary sandbox is unchanged.
        plain = self.unit()
        for p in plain:
            if not p.startswith("RestrictAddressFamilies="):
                self.assertIn(p, props)
        self.assertNotIn("SystemCallErrorNumber=EPERM", plain)
        self.assertFalse(any("stynpilot-browser" in p for p in plain))

    def test_unit_refuses_other_paths_network_and_mixing_with_coding(self):
        for bad in ("/home/o/browser", BROWSER + "/../x", "/var/lib/stynpilot-tools/opencode-1.19.6/opencode", 7):
            with self.assertRaises(runner.RunnerError):
                self.unit(browser=bad)
        with self.assertRaises(runner.RunnerError):
            self.unit(browser=BROWSER, network=True)
        with self.assertRaises(runner.RunnerError):
            self.unit(browser=BROWSER, coding=("/home/o/.local/state/stynpilot/relay/" + "a" * 32 + ".sock",
                                               "/var/lib/stynpilot-tools/opencode-1.19.6/opencode"))


def _tgz(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == "sym":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue())


def playwright_tgz(extra=()):
    return _tgz([("package/package.json", b'{"name":"playwright-core"}', "f"),
                 ("package/index.js", b"module.exports = {}", "f"),
                 ("package/lib/server/x.js", b"// x", "f"), *extra])


def chromium_tgz(extra=(), drop=None):
    files = [("package/bin/%s" % f, b"brotli " + f.encode(), "f") for f in tools.CHROMIUM_FILES if f != drop]
    return _tgz(files + [("package/bin/fonts.tar.br", b"fonts", "f"), ("package/build/index.js", b"js", "f"),
                         *extra])


class BrowserToolTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp()) / "tools"
        self.addCleanup(shutil.rmtree, self.root.parent, True)
        self.pw, self.cr = playwright_tgz(), chromium_tgz()
        self.pins = patch.multiple(tools, PLAYWRIGHT_SHA512=hashlib.sha512(self.pw).hexdigest(),
                                   CHROMIUM_SHA512=hashlib.sha512(self.cr).hexdigest())
        self.pins.start()
        self.addCleanup(self.pins.stop)

    def fetch(self, pw=None, cr=None):
        blobs = {tools.PLAYWRIGHT_URL: pw or self.pw, tools.CHROMIUM_URL: cr or self.cr}

        def fake(integrities, scratch):
            self.assertEqual(integrities, {tools.PLAYWRIGHT_URL: tools.PLAYWRIGHT_SHA512,
                                           tools.CHROMIUM_URL: tools.CHROMIUM_SHA512})
            for url, digest in integrities.items():
                path = scratch / "_cacache" / "content-v2" / "sha512" / digest[:2] / digest[2:4] / digest[4:]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(blobs[url])
        return fake

    def owned_by_root(self):
        real = os.lstat

        def fake(path, *a, **k):
            st = real(path, *a, **k)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime,
                                   st.st_mtime, st.st_ctime))
        return patch.object(tools.os, "lstat", fake)

    def test_install_keeps_only_the_library_and_the_three_browser_files(self):
        done = tools.install_browser(self.root, fetch=self.fetch())
        base = tools.browser_folder(self.root)
        files = sorted(str(p.relative_to(base)) for p in base.rglob("*") if p.is_file())
        self.assertEqual(files, ["al2023.tar.br", "chromium.br", "playwright-core/index.js",
                                 "playwright-core/lib/server/x.js", "playwright-core/package.json",
                                 "swiftshader.tar.br", "tool.json"])
        self.assertEqual(done["files"], 6)
        self.assertFalse(any(os.stat(p).st_mode & 0o022 for p in [base, *base.rglob("*")]))
        with self.owned_by_root():
            self.assertEqual(tools.verified_browser(self.root), str(base))

    def test_wrong_bytes_links_and_missing_files_are_refused_and_nothing_is_published(self):
        with self.assertRaisesRegex(tools.ToolError, "integrity_mismatch"):
            tools.install_browser(self.root, fetch=self.fetch(pw=playwright_tgz([("package/evil.js", b"x", "f")])))
        cases = [chromium_tgz(extra=[("package/bin/link", b"", "sym")]),
                 chromium_tgz(drop="chromium.br"),
                 chromium_tgz(extra=[("../escape", b"x", "f")])]
        for bad in cases:
            with patch.object(tools, "CHROMIUM_SHA512", hashlib.sha512(bad).hexdigest()):
                with self.assertRaisesRegex(tools.ToolError, "browser_package_unexpected"):
                    tools.install_browser(self.root, fetch=self.fetch(cr=bad))
        self.assertFalse(tools.browser_folder(self.root).exists())
        self.assertEqual([p.name for p in self.root.iterdir()], [])          # no scratch left behind

    def test_any_change_after_install_is_refused_before_a_job(self):
        self.addCleanup(os.umask, os.umask(0o022))                     # an added file is not unsafe merely by umask
        def fresh():
            tools.install_browser(self.root, fetch=self.fetch())
            return tools.browser_folder(self.root)
        changes = [lambda b: (b / "chromium.br").write_bytes(b"swapped"),
                   lambda b: (b / "playwright-core" / "lib" / "added.js").write_text("x"),
                   lambda b: (b / "playwright-core" / "index.js").unlink(),
                   lambda b: os.link(b / "chromium.br", b.parent / "hardlink")]
        for change in changes:
            base = fresh()
            change(base)
            with self.owned_by_root(), self.assertRaisesRegex(tools.ToolError, "browser_tool_changed"):
                tools.verified_browser(self.root)
            (base.parent / "hardlink").unlink(missing_ok=True)
        base = fresh()
        os.chmod(base / "playwright-core", 0o777)
        with self.owned_by_root(), self.assertRaisesRegex(tools.ToolError, "browser_storage_unsafe"):
            tools.verified_browser(self.root)
        os.chmod(base / "playwright-core", 0o755)
        os.symlink("/etc/passwd", base / "playwright-core" / "link.js")
        with self.owned_by_root(), self.assertRaisesRegex(tools.ToolError, "browser_storage_unsafe"):
            tools.verified_browser(self.root)
        if os.getuid() != 0:
            with self.assertRaisesRegex(tools.ToolError, "browser_storage_unsafe"):
                tools.verified_browser(self.root)                         # not root-owned (test account)

    def test_not_installed(self):
        with self.assertRaisesRegex(tools.ToolError, "browser_not_installed"):
            tools.verified_browser(self.root)


class JobAdmissionTests(unittest.TestCase):
    def test_browser_job_binds_the_verified_tool_and_needs_the_systemd_sandbox(self):
        from stynpilot.broker import jobs as jobs_mod
        ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, ws, True)
        fake = jobs_mod.JobRunner.__new__(jobs_mod.JobRunner)
        fake.require_ready = lambda: None
        fake._workspace_ok = lambda w: w
        fake._start = lambda real, recipe, argv, limits, seconds, **kw: {"job_id": "j", "argv": argv, "limits": limits}
        fake.backend = type("B", (), {"enforces_limits": False})()
        with self.assertRaisesRegex(jobs_mod.JobError, "browser_needs_the_systemd_sandbox"):
            fake.run(ws, "browser-test", ["spec.json"])
        fake.backend.enforces_limits = True
        with patch.object(tools, "verified_browser", side_effect=tools.ToolError("browser_tool_changed")):
            with self.assertRaisesRegex(jobs_mod.JobError, "browser_tool_changed"):
                fake.run(ws, "browser-test", ["spec.json"])
        with patch.object(tools, "verified_browser", return_value=BROWSER):
            started = fake.run(ws, "browser-test", ["spec.json"])
        self.assertEqual(started["limits"]["browser"], BROWSER)
        self.assertEqual(started["limits"]["tmp_mb"], 768)


class ScreenshotReadTests(unittest.TestCase):
    PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (393).to_bytes(4, "big") + (851).to_bytes(4, "big") + b"rest"

    def setUp(self):
        self.ws = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.ws, True)
        os.mkdir(os.path.join(self.ws, Workspace.SCREENSHOTS))

    def put(self, name, data):
        with open(os.path.join(self.ws, Workspace.SCREENSHOTS, name), "wb") as f:
            f.write(data)

    def test_reads_only_pngs_from_the_results_folder(self):
        self.put("home-mobile.png", self.PNG)
        shot = Workspace(self.ws).read_screenshot("home-mobile.png")
        self.assertEqual((shot["width"], shot["height"]), (393, 851))
        self.assertEqual(shot["sha256"], hashlib.sha256(self.PNG).hexdigest())
        self.put("fake.png", b"not an image")
        with self.assertRaisesRegex(WorkspaceError, "not_a_png"):
            Workspace(self.ws).read_screenshot("fake.png")
        for bad in ("../.env", "x.txt", ".hidden.png", "a/b.png"):
            with self.assertRaisesRegex(WorkspaceError, "screenshot_name_invalid"):
                Workspace(self.ws).read_screenshot(bad)
        os.symlink("/etc/hostname", os.path.join(self.ws, Workspace.SCREENSHOTS, "link.png"))
        with self.assertRaisesRegex(WorkspaceError, "not_a_plain_file"):
            Workspace(self.ws).read_screenshot("link.png")
        self.put("big.png", self.PNG + b"\x00" * (1 << 20))
        with self.assertRaisesRegex(WorkspaceError, "file_too_large"):
            Workspace(self.ws).read_screenshot("big.png")

    def test_results_folder_must_be_a_real_folder(self):
        shutil.rmtree(os.path.join(self.ws, Workspace.SCREENSHOTS))
        os.symlink("/tmp", os.path.join(self.ws, Workspace.SCREENSHOTS))
        with self.assertRaisesRegex(WorkspaceError, "not_a_plain_folder"):
            Workspace(self.ws).read_screenshot("x.png")


@unittest.skipUnless(_node(), "node is not available")
class HarnessLogicTests(unittest.TestCase):
    """The harness's own checks, run in node without a browser."""

    def node(self, script):
        out = subprocess.run([_node(), "--input-type=module", "-e",
                              "import * as h from %s;\n%s" % (json.dumps(str(HARNESS)), script)],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_spec_validation_refuses_anything_that_leaves_the_site(self):
        good = {"version": 1, "server": {"static": "site"},
                "pages": [{"name": "home", "path": "/", "actions": [{"click": "#go"}, {"screenshot": "after"}]}]}
        bad = [
            {**good, "server": {"static": "../etc"}},
            {**good, "server": {"static": "site", "npm_script": "dev"}},
            {**good, "server": {"npm_script": "dev; rm -rf /", "port": 3000}},
            {**good, "server": {"npm_script": "dev", "port": 80}},
            {**good, "pages": [{"name": "x", "path": "https://evil.example/"}]},
            {**good, "pages": [{"name": "x", "path": "//evil.example/"}]},
            {**good, "pages": [{"name": "x", "path": "/", "actions": [{"goto": "http://evil.example"}]}]},
            {**good, "pages": [{"name": "x", "path": "/", "actions": [{"evaluate": "fetch('x')"}]}]},
            {**good, "pages": [{"name": "x", "path": "/", "actions": [{"click": "a", "fill": ["b", "c"]}]}]},
            {**good, "pages": [{"name": "../x", "path": "/"}]},
            {**good, "layouts": ["tv"]},
            {**good, "extra": True},
            {**good, "version": 2},
            {**good, "pages": [{"name": "a", "path": "/"}] * 2},
        ]
        result = self.node(
            "const r=[];for (const s of %s) { try { h.validate(s); r.push('accepted'); } catch (e) { r.push(e instanceof h.SpecError ? 'refused' : 'crash:' + e.message); } }"
            "console.log(JSON.stringify({good: h.validate(%s).layouts, bad: r}));" % (json.dumps(bad), json.dumps(good)))
        self.assertEqual(result["good"], ["desktop", "mobile"])
        self.assertEqual(result["bad"], ["refused"] * len(bad))

    def test_tar_reader_extracts_plain_files_and_refuses_escapes_and_links(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)

        def tar(entries):
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name, kind in entries:
                    info = tarfile.TarInfo(name)
                    if kind == "dir":
                        info.type = tarfile.DIRTYPE
                        archive.addfile(info)
                    elif kind == "sym":
                        info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                        archive.addfile(info)
                    else:
                        info.size, info.mode = 5, 0o755
                        archive.addfile(info, io.BytesIO(b"hello"))
            return base64.b64encode(raw.getvalue()).decode()
        script = ("import fs from 'node:fs';const out={};"
                  "for (const [k,t] of Object.entries(%s)) { const d=%s+'/'+k; fs.mkdirSync(d);"
                  " try { h.untar(Buffer.from(t,'base64'), d); out[k]='ok'; } catch (e) { out[k]=e.message; } }"
                  "console.log(JSON.stringify(out));")
        cases = {"good": tar([("lib", "dir"), ("lib/libnss3.so", "file"), ("libEGL.so", "file")]),
                 "escape": tar([("../outside", "file")]),
                 "link": tar([("lib", "dir"), ("lib/x", "sym")])}
        result = self.node(script % (json.dumps(cases), json.dumps(tmp)))
        self.assertEqual(result, {"good": "ok", "escape": "tar_name_unsafe", "link": "tar_entry_type_refused"})
        self.assertEqual(Path(tmp, "good", "lib", "libnss3.so").read_bytes(), b"hello")
        self.assertFalse(Path(tmp, "outside").exists())
        self.assertFalse(Path(tmp, "link", "lib", "x").exists())


SITE = {
    "index.html": ("<!doctype html><title>Demo Shop</title><link rel=stylesheet href='https://cdn.example.com/x.css'>"
                   "<h1>Welcome</h1><a id=go href='/login.html'>Log in</a><script>console.error('boom')</script>"),
    "login.html": ("<!doctype html><title>Login</title><meta name=viewport content='width=device-width'>"
                   "<form onsubmit=\"event.preventDefault();out.textContent='Hello '+email.value;location.hash='done'\">"
                   "<input id=email><button>Go</button></form><p id=out></p>"),
}
SPEC = {"version": 1, "server": {"static": "site"}, "pages": [
    {"name": "home", "path": "/", "max_console_errors": 1,
     "actions": [{"expect_title": "Demo"}, {"click": "#go"}, {"expect_url": "/login.html"}, {"screenshot": "login"}]},
    {"name": "login", "path": "/login.html",
     "actions": [{"fill": ["#email", "sam@example.test"]}, {"press": ["#email", "Enter"]},
                 {"expect_text": "Hello sam@example.test"}, {"expect_url": "/login.html#done"}]},
    {"name": "missing", "path": "/nope.html"}]}


@unittest.skipUnless(_node() and _playwright_core() and _chrome(), "node, playwright-core or a local Chrome missing")
class HarnessLiveTests(unittest.TestCase):
    """A real headless browser run of the harness (outside the systemd sandbox, which is checked on the Ryzen)."""

    def test_desktop_and_mobile_with_screenshots_console_errors_navigation_and_steps(self):
        ws = os.path.realpath(tempfile.mkdtemp())
        tool = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, ws, True)
        self.addCleanup(shutil.rmtree, tool, True)
        os.symlink(_playwright_core(), os.path.join(tool, "playwright-core"))
        os.mkdir(os.path.join(ws, "site"))
        for name, html in SITE.items():
            Path(ws, "site", name).write_text(html)
        Path(ws, "browser.json").write_text(json.dumps(SPEC))
        Path(ws, "site", ".env").write_text("SECRET=1")
        env = dict(os.environ, STYNPILOT_TEST_BROWSER_TOOL=tool, STYNPILOT_TEST_CHROME=_chrome(), HOME=tool)
        out = subprocess.run([_node(), str(HARNESS), "browser.json"], cwd=ws, env=env, capture_output=True,
                             text=True, timeout=180)
        self.assertEqual(out.returncode, 1, out.stderr)                   # "missing" fails on purpose
        summary = json.loads(out.stdout.strip().splitlines()[-1])
        report = json.loads(Path(ws, "stynpilot-browser-results", "report.json").read_text())
        rows = {(r["page"], r["layout"]): r for r in report["results"]}
        self.assertEqual(set(rows), {(p, l) for p in ("home", "login", "missing") for l in ("desktop", "mobile")})
        for layout in ("desktop", "mobile"):
            self.assertTrue(rows[("login", layout)]["ok"], rows[("login", layout)])
            home = rows[("home", layout)]
            self.assertTrue(home["ok"], home)
            self.assertEqual(home["console_errors"], ["boom"])
            self.assertEqual(home["blocked_requests"], ["https://cdn.example.com/x.css"])
            missing = rows[("missing", layout)]
            self.assertFalse(missing["ok"])
            self.assertEqual(missing["status"], 404)
        shots = sorted(os.listdir(Path(ws, "stynpilot-browser-results")))
        self.assertIn("home-login-mobile.png", shots)
        self.assertIn("login-desktop.png", shots)
        width = lambda f: int.from_bytes(Path(ws, "stynpilot-browser-results", f).read_bytes()[16:20], "big")
        self.assertEqual(width("login-desktop.png"), 1366)
        self.assertEqual(width("login-mobile.png"), 393)          # Dev46.1: CSS pixels, not 2.75 device pixels
        self.assertTrue(report["ok"] is False and report["complete"] is True and report["exit_code"] == 1)
        self.assertTrue(all(s["scale"] == "css" for r in report["results"] for s in r["screenshots"]))
        self.assertEqual({(f["page"], f["layout"]) for f in summary["failed"]}, {("missing", "desktop"), ("missing", "mobile")})
        # The harness's static server never serves hidden files.
        hidden = subprocess.run([_node(), "--input-type=module", "-e",
                                 "import * as h from %s; import http from 'node:http';"
                                 "const s=await h.staticServer(%s);"
                                 "const get=p=>new Promise(r=>http.get(s.origin+p,x=>{x.resume();r(x.statusCode)}));"
                                 "console.log(JSON.stringify([await get('/.env'), await get('/../browser.json'), await get('/index.html')]));"
                                 "await s.stop();" % (json.dumps(str(HARNESS)), json.dumps(os.path.join(ws, "site")))],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(json.loads(hidden.stdout), [404, 404, 200], hidden.stderr)


if __name__ == "__main__":
    unittest.main()
