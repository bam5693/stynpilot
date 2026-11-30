"""Dev46.1: DeckPlay audit unblock for browser tests.

* Long pages on the mobile layout no longer crash the screenshot (CSS pixels, bounded height).
* ``report.json`` and the summary say ``ok: true`` only when every page ran and the exit code is 0: a failed
  screenshot, a lost page or a lost browser can never leave ``ok: true`` behind (live job 00c93031…).
* The project's own JavaScript Playwright suites run through the same recipe, forced onto the root-held Chromium,
  one worker, headless, no video/channel/remote browser, JSON report only.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


HARNESS = Path(__file__).resolve().parents[1] / "src" / "stynpilot" / "browser_harness.mjs"


def _node():
    for candidate in ("/usr/bin/node", shutil.which("node"), "/opt/node22/bin/node"):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def _playwright_core():
    try:
        import playwright
    except ImportError:
        return None
    path = Path(playwright.__file__).parent / "driver" / "package"
    return path if (path / "index.js").exists() else None


def _chrome():
    for candidate in (os.environ.get("STYNPILOT_TEST_CHROME_FOR_PW", ""), "/usr/bin/google-chrome", "/usr/bin/chromium",
                      shutil.which("chromium") or ""):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def _playwright_test_modules():
    """A node_modules with @playwright/test, playwright and playwright-core (e.g. from ``npm ci`` of a fixture project).
    Offline test environments usually have none; the live suite test then skips (the Ryzen qualification covers it)."""
    root = os.environ.get("STYNPILOT_TEST_PLAYWRIGHT_MODULES")
    if root and all(Path(root, p, "package.json").exists() for p in ("@playwright/test", "playwright", "playwright-core")):
        return Path(root)
    return None


def node_eval(script, cwd=None, env=None, timeout=240):
    done = subprocess.run([_node(), "--input-type=module", "-e", script], cwd=cwd, capture_output=True, text=True,
                          timeout=timeout, env=env)
    return done


H = json.dumps(str(HARNESS))


@unittest.skipUnless(_node(), "node missing")
class PlaywrightConfigEnforcementTests(unittest.TestCase):
    """The enforced configuration, independent of any installed test runner."""

    def config(self, base, **extra):
        settings = dict(configDir="/w/proj", executable="/tmp/stynpilot-chromium/chromium", env={"LD_LIBRARY_PATH": "/x"},
                        outputDir="/w/proj/stynpilot-browser-results/playwright-output", jsonReport="/tmp/r.json",
                        notesFile="/tmp/n.json", globalTimeoutMs=810000, **extra)
        done = node_eval("import { playwrightConfig } from %s;"
                         "try { console.log(JSON.stringify(playwrightConfig(%s, %s))); }"
                         "catch (e) { console.log(JSON.stringify({ error: e.message })); }" % (H, json.dumps(base), json.dumps(settings)))
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_deckplay_style_config_is_forced_onto_the_root_held_chromium(self):
        got = self.config({"testDir": "./tests/e2e", "outputDir": "test-results/local", "workers": 2,
                           "reporter": [["list"], ["html", {"outputFolder": "playwright-report/local"}]],
                           "use": {"baseURL": "http://127.0.0.1:8765", "trace": "off", "video": "on"},
                           "projects": [{"name": "local-mobile", "use": {"defaultBrowserType": "chromium", "isMobile": True}},
                                        {"name": "local-desktop", "use": {"channel": "chrome", "launchOptions": {"args": ["--x"]}}},
                                        {"name": "ff", "use": {"browserName": "firefox"}},
                                        {"name": "iphone", "use": {"defaultBrowserType": "webkit"}}],
                           "webServer": {"command": "python3 -m http.server 8765", "url": "http://127.0.0.1:8765/", "timeout": 999999},
                           "globalSetup": "./setup.cjs", "shard": {"total": 2, "current": 1}})
        c, notes = got["config"], got["notes"]
        self.assertEqual(c["testDir"], "/w/proj/tests/e2e")
        self.assertEqual(c["outputDir"], "/w/proj/stynpilot-browser-results/playwright-output")
        self.assertEqual(c["workers"], 1)
        self.assertEqual(c["reporter"], [["json", {"outputFile": "/tmp/r.json"}]])
        self.assertEqual(c["globalTimeout"], 810000)
        self.assertNotIn("shard", c)
        self.assertEqual(c["globalSetup"], "/w/proj/setup.cjs")
        self.assertEqual(c["webServer"]["cwd"], "/w/proj")
        self.assertEqual(c["webServer"]["timeout"], 120000)
        self.assertEqual([p["name"] for p in c["projects"]], ["local-mobile", "local-desktop"])
        self.assertEqual(notes["skipped_projects"], [{"name": "ff", "browser": "firefox"}, {"name": "iphone", "browser": "webkit"}])
        for use in [c["use"]] + [p["use"] for p in c["projects"]]:
            self.assertEqual(use["browserName"], "chromium")
            self.assertIs(use["headless"], True)
            self.assertEqual(use["video"], "off")
            self.assertNotIn("channel", use)
            self.assertNotIn("connectOptions", use)
            self.assertEqual(use["launchOptions"]["executablePath"], "/tmp/stynpilot-chromium/chromium")
            self.assertIs(use["launchOptions"]["chromiumSandbox"], False)
            self.assertNotIn("--x", use["launchOptions"]["args"])
            self.assertEqual(use["launchOptions"]["env"]["LD_LIBRARY_PATH"], "/x")
        self.assertIn("project local-desktop: installed browser channel replaced by the StyNpilot Chromium", notes["adjusted"])
        self.assertIn("workers: 1 (one browser in the job's memory)", notes["adjusted"])

    def test_remote_browsers_are_removed_and_a_suite_without_chromium_is_refused(self):
        got = self.config({"use": {"connectOptions": {"wsEndpoint": "ws://example.test/"}}})
        self.assertNotIn("connectOptions", got["config"]["use"])
        self.assertEqual(got["config"]["testDir"], "/w/proj")
        self.assertEqual(self.config({"projects": [{"name": "f", "use": {"browserName": "firefox"}}]}),
                         {"error": "no_chromium_projects"})
        self.assertEqual(self.config({"use": {"browserName": "webkit"}}), {"error": "no_chromium_projects"})
        self.assertEqual(self.config([1, 2]), {"error": "playwright_config_not_an_object"})


@unittest.skipUnless(_node(), "node missing")
class PlaywrightReportTests(unittest.TestCase):
    def test_counts_failures_and_only_screenshots_from_the_output_folder(self):
        base = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base, True)
        out, results = os.path.join(base, "out"), os.path.join(base, "results")
        os.makedirs(out)
        os.makedirs(results)
        Path(out, "fail.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 40)
        Path(base, "outside.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"1" * 40)
        test = lambda project, status, attachments=(): {
            "projectName": project, "status": status,
            "results": [{"status": "failed", "error": {"message": "\u001b[31mError: expect(locator).toHaveText\u001b[39m\nmore"},
                         "attachments": list(attachments)}]}
        report = {"stats": {"expected": 7, "unexpected": 2, "flaky": 1, "skipped": 3, "duration": 1234.5},
                  "errors": [{"message": "\u001b[31mTimed out waiting 810s for the test suite to run\u001b[39m"}],
                  "suites": [{"title": "smoke.spec.js", "file": "e2e/smoke.spec.js", "specs": [], "suites": [
                      {"title": "checkout", "file": "e2e/smoke.spec.js", "suites": [], "specs": [
                          {"title": "pays", "file": "e2e/smoke.spec.js", "line": 9, "tests": [
                              test("local-mobile", "unexpected", [{"contentType": "image/png", "path": os.path.join(out, "fail.png")}]),
                              test("local-desktop", "unexpected", [{"contentType": "image/png", "path": os.path.join(base, "outside.png")}]),
                              test("local-desktop", "expected")]}]}]}]}
        done = node_eval("import fs from 'node:fs'; import { readPlaywrightReport } from %s; "
                         "fs.copyFileSync = () => { throw new Error('copyFile must not be used'); }; "
                         "console.log(JSON.stringify(readPlaywrightReport(%s, %s, %s)));"
                         % (H, json.dumps(report), json.dumps(out), json.dumps(results)))
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout)
        self.assertEqual(Path(results, "pw-01-local-mobile-pays.png").read_bytes(), Path(out, "fail.png").read_bytes())
        self.assertEqual(got["stats"], {"passed": 7, "failed": 2, "flaky": 1, "skipped": 3, "duration_ms": 1235})
        self.assertEqual(got["errors"], ["Timed out waiting 810s for the test suite to run"])
        self.assertEqual([(f["project"], f["title"], f["line"], f["error"]) for f in got["failures"]],
                         [("local-mobile", "checkout › pays", 9, "Error: expect(locator).toHaveText"),
                          ("local-desktop", "checkout › pays", 9, "Error: expect(locator).toHaveText")])
        self.assertEqual([s["file"] for s in got["screenshots"]], ["pw-01-local-mobile-pays.png"])
        self.assertEqual(sorted(os.listdir(results)), ["pw-01-local-mobile-pays.png"])


@unittest.skipUnless(_node(), "node missing")
class HarnessInputTests(unittest.TestCase):
    def setUp(self):
        self.ws = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.ws, True)

    def run_harness(self, *args, env=None):
        done = subprocess.run([_node(), str(HARNESS), *args], cwd=self.ws, capture_output=True, text=True, timeout=120,
                              env=dict(os.environ, **(env or {})))
        return done.returncode, json.loads(done.stdout.strip().splitlines()[-1])

    def stale(self):
        out = Path(self.ws, "stynpilot-browser-results")
        out.mkdir(exist_ok=True)
        Path(out, "report.json").write_text(json.dumps({"ok": True, "complete": True, "exit_code": 0}))
        Path(out, "home-mobile.png").write_bytes(b"\x89PNG\r\n\x1a\nold")
        return out

    def test_a_refused_run_never_leaves_the_previous_report_behind(self):
        # Dev48: on Dev47 a refused spec/config/filter returned before the results folder was replaced, so the
        # previous run's ok:true report.json and screenshots were read as the new result.
        Path(self.ws, "b.json").write_text("{}")
        Path(self.ws, "playwright.config.js").write_text("module.exports = {}")
        for args, error in ((("missing.json",), "spec_path_invalid"), (("b.json",), "version_must_be_1"),
                            (("b.json", "tests"), "filter_needs_a_playwright_config"),
                            (("playwright.config.js",), "playwright_test_not_installed"),
                            ((), "one spec or Playwright config expected")):
            out = self.stale()
            done = subprocess.run([_node(), str(HARNESS), *args], cwd=self.ws, capture_output=True, text=True, timeout=120)
            self.assertEqual(done.returncode, 2, args)
            report = json.loads(Path(out, "report.json").read_text())
            self.assertEqual((report["ok"], report["complete"], report["exit_code"]), (False, False, 2), args)
            self.assertIn(error if error != "spec_path_invalid" else "spec", report["error"], args)
            self.assertEqual(sorted(os.listdir(out)), ["report.json"], args)

    def test_javascript_files_get_a_clear_answer_instead_of_spec_not_json(self):
        Path(self.ws, "tests").mkdir()
        Path(self.ws, "tests", "smoke.spec.js").write_text("require('@playwright/test')")
        code, out = self.run_harness("tests/smoke.spec.js")
        self.assertEqual((code, out["error"]), (2, "javascript_spec_needs_playwright_config"))
        self.assertFalse(out["ok"])

    def test_a_config_without_the_projects_playwright_is_refused_before_anything_runs(self):
        Path(self.ws, "playwright.local.config.js").write_text("module.exports = {}")
        code, out = self.run_harness("playwright.local.config.js")
        self.assertEqual((code, out["error"], out["ok"]), (2, "playwright_test_not_installed", False))
        # A runner reached through a link that leaves the workspace does not count.
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        Path(outside, "@playwright", "test").mkdir(parents=True)
        Path(outside, "@playwright", "test", "cli.js").write_text("")
        os.symlink(outside, os.path.join(self.ws, "node_modules"))
        code, out = self.run_harness("playwright.local.config.js")
        self.assertEqual(out["error"], "playwright_test_not_installed")

    def test_filters_are_only_for_configs_and_must_stay_inside(self):
        Path(self.ws, "b.json").write_text("{}")
        self.assertEqual(self.run_harness("b.json", "tests")[1]["error"], "filter_needs_a_playwright_config")
        pw = Path(self.ws, "node_modules", "@playwright", "test")
        pw.mkdir(parents=True)
        Path(pw, "cli.js").write_text("")
        Path(self.ws, "playwright.config.js").write_text("module.exports = {}")
        for bad in ("../etc", "missing.spec.js", ".hidden"):
            code, out = self.run_harness("playwright.config.js", bad)
            self.assertEqual((code, out["error"]), (2, "test_filter_invalid"), bad)


SITE = {"index.html": "<!doctype html><meta name=viewport content='width=device-width'><title>Short</title><h1>Hi</h1>",
        "long.html": ("<!doctype html><meta name=viewport content='width=device-width'><title>Long</title>"
                      "<div style='height:60000px;background:linear-gradient(red,blue)'>tall</div>")}
SPEC = {"version": 1, "server": {"static": "site"}, "pages": [{"name": "home", "path": "/"}, {"name": "long", "path": "/long.html"}]}


@unittest.skipUnless(_node() and _playwright_core() and _chrome(), "node, playwright-core or a local Chrome missing")
class HarnessFaultTests(unittest.TestCase):
    """Real headless runs with injected faults (outside the systemd sandbox, which is qualified on the Ryzen)."""

    def setUp(self):
        self.ws = os.path.realpath(tempfile.mkdtemp())
        self.tool = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws, True)
        self.addCleanup(shutil.rmtree, self.tool, True)
        os.symlink(_playwright_core(), os.path.join(self.tool, "playwright-core"))
        os.mkdir(os.path.join(self.ws, "site"))
        for name, html in SITE.items():
            Path(self.ws, "site", name).write_text(html)
        Path(self.ws, "b.json").write_text(json.dumps(SPEC))
        self.env = dict(os.environ, STYNPILOT_TEST_BROWSER_TOOL=self.tool, STYNPILOT_TEST_CHROME=_chrome(), HOME=self.tool)

    def run_with(self, inject):
        script = ("import * as h from %s;"
                  "const inject = %s;"
                  "const { code, report } = await h.run(process.cwd(), 'b.json', { runPageImpl: inject(h) });"
                  "console.log(JSON.stringify({ code, report, summary: h.summary(report) }));" % (H, inject))
        done = node_eval(script, cwd=self.ws, env=self.env)
        self.assertEqual(done.returncode, 0, done.stderr)
        out = json.loads(done.stdout.strip().splitlines()[-1])
        written = json.loads(Path(self.ws, "stynpilot-browser-results", "report.json").read_text())
        self.assertEqual(written["ok"], out["report"]["ok"])
        self.assertEqual(written["exit_code"], out["code"])
        self.assertEqual(out["summary"]["ok"], written["ok"])
        return out, written

    def test_long_mobile_pages_are_captured_bounded_in_css_pixels(self):
        out, report = self.run_with("h => h.runPage")
        self.assertEqual(out["code"], 0, report)
        self.assertTrue(report["ok"] and report["complete"])
        shots = {s["file"]: s for r in report["results"] for s in r["screenshots"]}
        path = lambda f: Path(self.ws, "stynpilot-browser-results", f).read_bytes()
        for layout, width in (("mobile", 393), ("desktop", 1366)):
            data = path("long-%s.png" % layout)
            self.assertEqual(int.from_bytes(data[16:20], "big"), width)
            self.assertLessEqual(int.from_bytes(data[20:24], "big"), 8000)
            self.assertLessEqual(len(data), 1000 * 1024)
            self.assertTrue(shots["long-%s.png" % layout]["clipped"])
            self.assertFalse(shots["home-%s.png" % layout]["clipped"])

    def test_a_failed_screenshot_fails_the_page_and_the_run(self):
        # The live job 00c93031…: the mobile screenshot failed, yet the report said ok:true.
        inject = ("h => (ctx, origin, page, layout, dir) => h.runPage(layout !== 'mobile' ? ctx : {"
                  " newPage: async () => { const t = await ctx.newPage();"
                  " t.screenshot = async () => { throw new Error('Target crashed'); }; return t; } }, origin, page, layout, dir)")
        out, report = self.run_with(inject)
        self.assertEqual(out["code"], 1)
        self.assertFalse(report["ok"])
        rows = {(r["page"], r["layout"]): r for r in report["results"]}
        self.assertTrue(rows[("home", "desktop")]["ok"])
        mobile = rows[("home", "mobile")]
        self.assertFalse(mobile["ok"])
        self.assertIn({"step": "screenshot", "ok": False, "error": "Target crashed"}, mobile["steps"])
        self.assertEqual({(f["page"], f["layout"]) for f in out["summary"]["failed"]}, {("home", "mobile"), ("long", "mobile")})

    def test_a_page_that_throws_is_recorded_and_never_drops_out_of_the_report(self):
        inject = ("h => async (ctx, origin, page, layout, dir) => {"
                  " if (layout === 'mobile' && page.name === 'home') throw new Error('page.close: Target closed');"
                  " return h.runPage(ctx, origin, page, layout, dir); }")
        out, report = self.run_with(inject)
        self.assertEqual(out["code"], 1)
        self.assertFalse(report["ok"])
        self.assertTrue(report["complete"])
        self.assertEqual(len(report["results"]), 4)

    def test_a_lost_browser_is_exit_3_incomplete_and_never_ok(self):
        inject = ("h => async (ctx, origin, page, layout, dir) => {"
                  " if (layout === 'mobile') { await ctx.browser().close(); throw new Error('browser has been closed'); }"
                  " return h.runPage(ctx, origin, page, layout, dir); }")
        out, report = self.run_with(inject)
        self.assertEqual(out["code"], 3)
        self.assertFalse(report["ok"])
        self.assertFalse(report["complete"])
        self.assertIn("browser_lost", report["error"])
        self.assertEqual([(r["layout"], r["ok"]) for r in report["results"]],
                         [("desktop", True), ("desktop", True), ("mobile", False), ("mobile", False)])
        self.assertEqual(out["summary"]["exit_code"], 3)


PW_CONFIG = """const { defineConfig, devices } = require('@playwright/test');
module.exports = defineConfig({
  testDir: './tests/e2e', outputDir: 'test-results/local', workers: 4,
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  use: { baseURL: 'http://127.0.0.1:%(port)d', screenshot: 'only-on-failure', video: 'on' },
  projects: [{ name: 'local-mobile', use: devices['Pixel 7'] },
             { name: 'local-desktop', use: { ...devices['Desktop Chrome'], channel: 'chrome' } },
             { name: 'firefox', use: devices['Desktop Firefox'] }],
  webServer: { command: 'node serve.cjs', url: 'http://127.0.0.1:%(port)d/', timeout: 30000 },
});
"""
SERVE = """const http = require('node:http'), fs = require('node:fs');
http.createServer((q, r) => { r.writeHead(200, { 'content-type': 'text/html' }); r.end(fs.readFileSync('site/index.html')); })
  .listen(%(port)d, '127.0.0.1');
"""
SPEC_JS = """const { test, expect } = require('@playwright/test');
test('home renders and a mocked API answers', async ({ page }) => {
  await page.route('**/api/listings', r => r.fulfill({ json: [{ id: 1, title: 'Mock card' }] }));
  await page.goto('/');
  await expect(page.locator('h1')).toHaveText('DeckPlay');
  const data = await page.evaluate(() => fetch('/api/listings').then(r => r.json()));
  expect(data[0].title).toBe('Mock card');
});
test('copies with fs.copyFile still work', async () => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-'));
  fs.writeFileSync(path.join(dir, 'a'), 'x');
  fs.copyFileSync(path.join(dir, 'a'), path.join(dir, 'b'));
  fs.cpSync(dir, dir + '-copy', { recursive: true });
  expect(fs.readFileSync(path.join(dir + '-copy', 'b'), 'utf8')).toBe('x');
});
test('intentional failure records a screenshot', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('h1')).toHaveText('Not this', { timeout: 1000 });
});
"""


@unittest.skipUnless(_node() and _chrome() and _playwright_test_modules(), "node, Chrome or @playwright/test missing")
class ProjectPlaywrightSuiteLiveTests(unittest.TestCase):
    """The project's own @playwright/test runner on (here) a local Chrome standing in for the root-held one."""

    def test_existing_javascript_suite_runs_mobile_and_desktop_with_accurate_results(self):
        ws = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, ws, True)
        modules = _playwright_test_modules()
        for name in ("@playwright/test", "playwright", "playwright-core"):     # copied: links out of the workspace are refused
            shutil.copytree(modules / name, Path(ws, "node_modules", name), symlinks=False)
        port = 18765 + os.getpid() % 1000
        Path(ws, "playwright.local.config.js").write_text(PW_CONFIG % {"port": port})
        Path(ws, "serve.cjs").write_text(SERVE % {"port": port})
        Path(ws, "site").mkdir()
        Path(ws, "site", "index.html").write_text("<!doctype html><title>DeckPlay</title><h1>DeckPlay</h1>")
        Path(ws, "tests", "e2e").mkdir(parents=True)
        Path(ws, "tests", "e2e", "smoke.spec.js").write_text(SPEC_JS)
        tool = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tool, True)
        env = dict(os.environ, STYNPILOT_TEST_BROWSER_TOOL=tool, STYNPILOT_TEST_CHROME=_chrome())
        done = subprocess.run([_node(), str(HARNESS), "playwright.local.config.js", "tests/e2e"], cwd=ws, env=env,
                              capture_output=True, text=True, timeout=600)
        summary = json.loads(done.stdout.strip().splitlines()[-1])
        report = json.loads(Path(ws, "stynpilot-browser-results", "report.json").read_text())
        log = Path(ws, "stynpilot-browser-results", "playwright.log").read_text()
        self.assertEqual(done.returncode, 1, (summary, log[-3000:]))
        self.assertEqual(report["stats"]["passed"], 4, log[-3000:])            # 2 passing tests x 2 Chromium projects
        self.assertEqual(report["stats"]["failed"], 2)
        self.assertFalse(report["ok"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["skipped_projects"], [{"name": "firefox", "browser": "firefox"}])
        self.assertEqual({f["project"] for f in report["failures"]}, {"local-mobile", "local-desktop"})
        self.assertTrue(all(f["title"].endswith("intentional failure records a screenshot") for f in report["failures"]))
        self.assertEqual(len(report["screenshots"]), 2)
        for shot in report["screenshots"]:
            data = Path(ws, "stynpilot-browser-results", shot["file"]).read_bytes()
            self.assertTrue(data.startswith(b"\x89PNG"))
        # Nothing the project config asked for outside the results folder was written; no video, no HTML report.
        self.assertFalse(Path(ws, "playwright-report").exists())
        self.assertFalse(Path(ws, "test-results").exists())
        self.assertFalse(list(Path(ws, "stynpilot-browser-results").rglob("*.webm")))
        self.assertEqual(summary["stats"], report["stats"])
        # Narrowed to a passing test file only: ok, exit 0.
        Path(ws, "tests", "e2e", "smoke.spec.js").write_text(SPEC_JS.split("test('intentional")[0])
        done = subprocess.run([_node(), str(HARNESS), "playwright.local.config.js", "tests/e2e/smoke.spec.js"], cwd=ws,
                              env=env, capture_output=True, text=True, timeout=600)
        report = json.loads(Path(ws, "stynpilot-browser-results", "report.json").read_text())
        self.assertEqual((done.returncode, report["ok"], report["stats"]["passed"]), (0, True, 4), report)


if __name__ == "__main__":
    unittest.main()
