// StyNpilot browser tests (Dev43 #3): a declarative, isolated desktop + mobile check of a project's web pages.
//
// Started ONLY by the fixed ``browser-test`` recipe, inside the runner sandbox: no network except the job's OWN empty
// loopback (PrivateNetwork=yes, IPAddressAllow=localhost), the workspace, a private /tmp, and the root-held browser
// tool bound read-only at /run/stynpilot-browser (Playwright core + Chromium, digest-verified by the installer before
// every job). Nothing here downloads anything.
//
// The caller names one file in the workspace:
//  * a JSON spec. It says how to serve the site (a static folder served by this harness, or one ``npm run <script>``
//    the project already has), and which pages to open with which steps. For every page and layout it records
//    navigation status, console errors, page errors, failed and blocked requests, the steps' results and a bounded
//    screenshot (Dev46.1: CSS pixels, at most MAX_SHOT_CSS_HEIGHT tall), or
//  * (Dev46.1) the project's own Playwright configuration (``playwright*.config.{js,cjs,mjs,ts}``). Its existing
//    JavaScript test suites then run with the project's own ``@playwright/test`` (installed by npm-ci-offline), but
//    always on this root-held Chromium, headless, one worker, no video, no remote browser, a JSON reporter: see
//    ``playwrightConfig``. An optional second argument narrows the run to one test file or folder.
// Results go to ``stynpilot-browser-results/`` in the workspace (replaced on each run), plus a short JSON summary on
// stdout. Exit 0 = all passed, 1 = a check failed, 2 = invalid spec, 3 = browser failed. ``report.json`` says
// ``ok: true`` ONLY when the run completed and the exit code is 0 (Dev46.1: a crash after earlier pages had passed
// used to leave ``ok: true`` behind).
import { createRequire } from "node:module";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";

export const TOOL = process.env.STYNPILOT_TEST_BROWSER_TOOL || "/run/stynpilot-browser";
export const RESULTS = "stynpilot-browser-results";
const MAX_SPEC = 64 * 1024, MAX_PAGES = 20, MAX_ACTIONS = 40, MAX_TEXT = 500, MAX_EVENTS = 50;
export const MAX_SHOT = 1000 * 1024;   // the owner service reads screenshots up to 1 MiB
// Dev46.1: a full-page capture at the mobile device scale (2.75) of a long page made a bitmap of hundreds of MB inside
// the 2 GiB job and crashed Chromium. Captures are now in CSS pixels (one pixel per CSS pixel) and at most this tall;
// a taller page is captured from the top and marked ``clipped``.
export const MAX_SHOT_CSS_HEIGHT = 8000;
const NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,40}$/;
const SCRIPT = /^[A-Za-z0-9][A-Za-z0-9:_.-]{0,60}$/;
const RELDIR = /^[A-Za-z0-9_][A-Za-z0-9_./-]{0,120}$/;
export const LAYOUTS = {
  desktop: { viewport: { width: 1366, height: 768 }, deviceScaleFactor: 1, isMobile: false, hasTouch: false },
  mobile: { viewport: { width: 393, height: 851 }, deviceScaleFactor: 2.75, isMobile: true, hasTouch: true,
            userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) " +
                       "Chrome/158.0.0.0 Mobile Safari/537.36" },
};
const ACTIONS = { click: "sel", fill: "pair", press: "pair", wait_for: "sel", expect_visible: "sel",
                  expect_text: "text", expect_title: "text", expect_url: "urlpath", goto: "urlpath", screenshot: "name" };

export class SpecError extends Error {}

function text(v, max = MAX_TEXT) {
  if (typeof v !== "string" || !v.length || v.length > max || /[\u0000-\u001f\u007f]/.test(v)) throw new SpecError("text");
  return v;
}
function urlpath(v) {
  text(v, 300);
  if (!v.startsWith("/") || v.startsWith("//") || v.includes("\\")) throw new SpecError("path_must_be_same_site");
  return v;
}
function reldir(v) {
  if (typeof v !== "string" || !RELDIR.test(v) || v.split("/").some(p => p === "" || p === ".." || p.startsWith(".")))
    throw new SpecError("static_folder_invalid");
  return v;
}

// Strict: unknown keys, wrong types and anything that could leave the site are refused before a browser starts.
export function validate(spec) {
  const keys = (o, allowed) => {
    if (!o || typeof o !== "object" || Array.isArray(o)) throw new SpecError("object_expected");
    for (const k of Object.keys(o)) if (!allowed.includes(k)) throw new SpecError("unknown_key:" + k.slice(0, 40));
  };
  keys(spec, ["version", "server", "layouts", "pages"]);
  if (spec.version !== 1) throw new SpecError("version_must_be_1");
  keys(spec.server, ["static", "npm_script", "port", "ready_path"]);
  const server = {};
  if ("static" in spec.server === "npm_script" in spec.server) throw new SpecError("server_static_or_npm_script");
  if ("static" in spec.server) {
    if ("port" in spec.server || "ready_path" in spec.server) throw new SpecError("static_server_takes_no_port");
    server.static = reldir(spec.server.static);
  } else {
    if (typeof spec.server.npm_script !== "string" || !SCRIPT.test(spec.server.npm_script)) throw new SpecError("npm_script_invalid");
    if (!Number.isInteger(spec.server.port) || spec.server.port < 1024 || spec.server.port > 65535) throw new SpecError("port_invalid");
    server.npm_script = spec.server.npm_script;
    server.port = spec.server.port;
    server.ready_path = urlpath(spec.server.ready_path ?? "/");
  }
  const layouts = spec.layouts ?? ["desktop", "mobile"];
  if (!Array.isArray(layouts) || !layouts.length || layouts.some(l => !(l in LAYOUTS)) || new Set(layouts).size !== layouts.length)
    throw new SpecError("layouts_invalid");
  if (!Array.isArray(spec.pages) || !spec.pages.length || spec.pages.length > MAX_PAGES) throw new SpecError("pages_invalid");
  const names = new Set();
  const pages = spec.pages.map(p => {
    keys(p, ["name", "path", "actions", "max_console_errors"]);
    if (typeof p.name !== "string" || !NAME.test(p.name) || names.has(p.name)) throw new SpecError("page_name_invalid");
    names.add(p.name);
    const actions = (p.actions ?? []).map(a => {
      if (!a || typeof a !== "object" || Array.isArray(a) || Object.keys(a).length !== 1) throw new SpecError("action_invalid");
      const [kind] = Object.keys(a), want = ACTIONS[kind], v = a[kind];
      if (!want) throw new SpecError("action_unknown:" + kind.slice(0, 40));
      if (want === "sel" || want === "text") return { kind, value: text(v) };
      if (want === "urlpath") return { kind, value: urlpath(v) };
      if (want === "name") { if (typeof v !== "string" || !NAME.test(v)) throw new SpecError("screenshot_name_invalid"); return { kind, value: v }; }
      if (!Array.isArray(v) || v.length !== 2) throw new SpecError("action_pair_invalid");
      return { kind, value: [text(v[0]), text(v[1], 2000)] };
    });
    if (!Array.isArray(p.actions ?? []) || actions.length > MAX_ACTIONS) throw new SpecError("actions_invalid");
    const max = p.max_console_errors ?? 0;
    if (!Number.isInteger(max) || max < 0 || max > 1000) throw new SpecError("max_console_errors_invalid");
    return { name: p.name, path: urlpath(p.path), actions, max_console_errors: max };
  });
  const shots = new Set();
  for (const p of pages) for (const l of layouts) {
    for (const n of [p.name, ...p.actions.filter(a => a.kind === "screenshot").map(a => p.name + "-" + a.value)]) {
      const file = n + "-" + l;
      if (shots.has(file)) throw new SpecError("screenshot_names_collide");
      shots.add(file);
    }
  }
  return { server, layouts, pages };
}

// A spec path relative to the workspace, inside it after links are followed, a small regular file.
export function readSpec(workspace, rel) {
  if (typeof rel !== "string" || !RELDIR.test(rel) || rel.split("/").some(p => p === ".." || p.startsWith(".")))
    throw new SpecError("spec_path_invalid");
  const full = path.join(workspace, rel), real = fs.realpathSync(full);
  if (!real.startsWith(workspace + path.sep)) throw new SpecError("spec_outside_workspace");
  const st = fs.statSync(real);
  if (!st.isFile() || st.size > MAX_SPEC) throw new SpecError("spec_not_a_small_file");
  if (/\.(c|m)?(j|t)s$/.test(real)) throw new SpecError("javascript_spec_needs_playwright_config");
  try { return JSON.parse(fs.readFileSync(real, "utf8")); } catch { throw new SpecError("spec_not_json"); }
}

// ------------------------------------------------------------------------------------------- the local web server
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".mjs": "text/javascript",
                ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png",
                ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
                ".ico": "image/x-icon", ".woff": "font/woff", ".woff2": "font/woff2", ".txt": "text/plain",
                ".map": "application/json", ".wasm": "application/wasm" };

export function staticServer(root) {
  const base = fs.realpathSync(root);
  const server = http.createServer((req, res) => {
    let rel;
    try { rel = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch { res.writeHead(400).end(); return; }
    let file = path.join(base, path.normalize(rel));
    try {
      if (fs.statSync(file).isDirectory()) file = path.join(file, "index.html");
      const real = fs.realpathSync(file);
      if (real !== base && !real.startsWith(base + path.sep)) throw new Error("outside");
      if (path.relative(base, real).split(path.sep).some(p => p.startsWith("."))) throw new Error("hidden");
      const st = fs.statSync(real);
      if (!st.isFile()) throw new Error("not a file");
      res.writeHead(200, { "content-type": TYPES[path.extname(real).toLowerCase()] || "application/octet-stream",
                           "content-length": st.size, "cache-control": "no-store" });
      if (req.method === "HEAD") { res.end(); return; }
      fs.createReadStream(real).pipe(res);
    } catch { res.writeHead(404, { "content-type": "text/plain" }).end("not found"); }
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve({ origin: "http://127.0.0.1:" + server.address().port,
                                                   stop: () => new Promise(r => server.close(() => r())) }));
  });
}

async function waitReady(url, seconds, child) {
  const end = Date.now() + seconds * 1000;
  while (Date.now() < end) {
    if (child && child.exitCode !== null) throw new Error("server_exited_" + child.exitCode);
    const ok = await new Promise(resolve => {
      const req = http.get(url, res => { res.resume(); resolve(res.statusCode < 500); });
      req.on("error", () => resolve(false));
      req.setTimeout(2000, () => { req.destroy(); resolve(false); });
    });
    if (ok) return;
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error("server_not_ready");
}

export async function npmServer(workspace, script, port, readyPath, npm = "/usr/bin/npm") {
  const log = fs.openSync("/tmp/stynpilot-server.log", "w", 0o600);
  const child = spawn(npm, ["run", "--silent", script], { cwd: workspace, detached: true,
                       stdio: ["ignore", log, log], env: { ...process.env, PORT: String(port), HOST: "127.0.0.1" } });
  const origin = "http://127.0.0.1:" + port;
  const stop = async () => {
    try { process.kill(-child.pid, "SIGTERM"); } catch {}
    await new Promise(r => setTimeout(r, 300));
    try { process.kill(-child.pid, "SIGKILL"); } catch {}
  };
  try { await waitReady(origin + readyPath, 60, child); } catch (e) { await stop(); throw e; }
  return { origin, stop };
}

// --------------------------------------------------------------------------------------------- the browser tool
// Minimal tar reader: regular files and folders only, every name inside ``dest``; anything else is refused.
export function untar(buf, dest) {
  for (let off = 0; off + 512 <= buf.length;) {
    const h = buf.subarray(off, off + 512);
    if (h.every(b => b === 0)) break;
    const field = (a, b) => h.subarray(a, b).toString("latin1").replace(/\0.*$/s, "");
    const name = (field(345, 500) ? field(345, 500) + "/" : "") + field(0, 100);
    const size = parseInt(field(124, 136).trim() || "0", 8), type = field(156, 157) || "0";
    const mode = parseInt(field(100, 108).trim() || "644", 8);
    const body = off + 512;
    off = body + Math.ceil(size / 512) * 512;
    if (type === "x" || type === "g") continue;                       // pax metadata: not a file
    const clean = name.replace(/^\.\//, "").replace(/\/$/, "");
    if (!clean) continue;
    if (clean.startsWith("/") || clean.split("/").includes("..")) throw new Error("tar_name_unsafe");
    const out = path.join(dest, clean);
    if (type === "5") { fs.mkdirSync(out, { recursive: true, mode: 0o700 }); continue; }
    if (type !== "0") throw new Error("tar_entry_type_refused");
    fs.mkdirSync(path.dirname(out), { recursive: true, mode: 0o700 });
    fs.writeFileSync(out, buf.subarray(body, body + size), { mode: (mode & 0o100) ? 0o700 : 0o600, flag: "wx" });
  }
}

export function prepareChromium(tool = TOOL, dir = "/tmp/stynpilot-chromium") {
  if (process.env.STYNPILOT_TEST_CHROME) return { executable: process.env.STYNPILOT_TEST_CHROME, env: {} };
  fs.mkdirSync(dir, { mode: 0o700 });
  const inflate = f => zlib.brotliDecompressSync(fs.readFileSync(path.join(tool, f)));
  const exe = path.join(dir, "chromium");
  fs.writeFileSync(exe, inflate("chromium.br"), { mode: 0o700, flag: "wx" });
  untar(inflate("swiftshader.tar.br"), dir);
  untar(inflate("al2023.tar.br"), path.join(dir, "al2023"));
  return { executable: exe, env: { LD_LIBRARY_PATH: path.join(dir, "al2023", "lib") + ":" + dir } };
}

export const CHROMIUM_ARGS = ["--no-sandbox", "--no-zygote", "--disable-dev-shm-usage", "--disable-extensions",
  "--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--disable-sync",
  "--no-first-run", "--no-default-browser-check", "--mute-audio", "--metrics-recording-only",
  "--disable-breakpad", "--disable-crash-reporter", "--password-store=basic", "--use-mock-keychain",
  "--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"];

// ------------------------------------------------------------------------------------------------------ running
function cap(list, item) { if (list.length < MAX_EVENTS) list.push(item); }
const short = s => String(s).slice(0, 400);

export async function runPage(context, origin, page, layout, outDir) {
  const tab = await context.newPage();
  const record = { page: page.name, layout, ok: true, status: null, console_errors: [], page_errors: [],
                   failed_requests: [], blocked_requests: [], steps: [], screenshots: [] };
  tab.on("console", m => {       // a refused outside request is listed under blocked_requests, not counted twice
    if (m.type() === "error" && !m.text().includes("ERR_BLOCKED_BY_CLIENT")) cap(record.console_errors, short(m.text())); });
  tab.on("pageerror", e => cap(record.page_errors, short(e.message)));
  tab.on("requestfailed", r => { if (!r.url().startsWith(origin)) return;
                                 cap(record.failed_requests, short(r.url().slice(origin.length) + " " + (r.failure()?.errorText || ""))); });
  // Only the local site: every other request is refused and recorded (the sandbox already has no route out).
  await tab.route(u => !u.href.startsWith(origin + "/"), route => {
    cap(record.blocked_requests, short(route.request().url().slice(0, 200)));
    return route.abort("blockedbyclient");
  });
  tab.setDefaultTimeout(10000);
  tab.setDefaultNavigationTimeout(30000);
  const fail = (step, error) => { record.ok = false; record.steps.push({ step, ok: false, error: short(error) }); };
  let crashed = false;
  tab.on("crash", () => { crashed = true; });
  const shoot = async name => {
    const file = name + "-" + layout + ".png";
    const base = { scale: "css", animations: "disabled", caret: "hide", timeout: 30000 };
    const height = await tab.evaluate(() => Math.ceil(Math.max(document.documentElement.scrollHeight,
                                                                 document.body ? document.body.scrollHeight : 0)));
    const width = (tab.viewportSize() || LAYOUTS[layout].viewport).width;
    let clipped = false, data;
    if (Number.isFinite(height) && height > 0 && height <= MAX_SHOT_CSS_HEIGHT) data = await tab.screenshot({ ...base, fullPage: true });
    else { data = await tab.screenshot({ ...base, fullPage: true, clip: { x: 0, y: 0, width, height: MAX_SHOT_CSS_HEIGHT } }); clipped = true; }
    if (data.length > MAX_SHOT) { data = await tab.screenshot({ ...base, fullPage: false }); clipped = true; }  // still readable later
    if (data.length > MAX_SHOT) throw new Error("screenshot_too_large");
    fs.writeFileSync(path.join(outDir, file), data, { mode: 0o644 });
    record.screenshots.push({ file, bytes: data.length, clipped, scale: "css",
                              sha256: crypto.createHash("sha256").update(data).digest("hex") });
  };
  try {
    const response = await tab.goto(origin + page.path, { waitUntil: "load" });
    record.status = response ? response.status() : null;
    if (!response || response.status() >= 400) fail("open " + page.path, "http_status_" + (response ? response.status() : "none"));
    else record.steps.push({ step: "open " + page.path, ok: true });
    for (const a of record.ok ? page.actions : []) {
      const step = a.kind + " " + (Array.isArray(a.value) ? a.value[0] : a.value);
      try {
        if (a.kind === "click") await tab.locator(a.value).first().click();
        else if (a.kind === "fill") await tab.locator(a.value[0]).first().fill(a.value[1]);
        else if (a.kind === "press") await tab.locator(a.value[0]).first().press(a.value[1]);
        else if (a.kind === "wait_for" || a.kind === "expect_visible") await tab.locator(a.value).first().waitFor({ state: "visible" });
        else if (a.kind === "expect_text") await tab.getByText(a.value, { exact: false }).first().waitFor({ state: "visible" });
        else if (a.kind === "expect_title") { const t = await tab.title(); if (!t.includes(a.value)) throw new Error("title was: " + t); }
        else if (a.kind === "expect_url") {
          await tab.waitForURL(u => u.origin === origin && (u.pathname + u.search + u.hash).startsWith(a.value), { timeout: 10000 });
        } else if (a.kind === "goto") {
          const r = await tab.goto(origin + a.value, { waitUntil: "load" });
          if (!r || r.status() >= 400) throw new Error("http_status_" + (r ? r.status() : "none"));
        } else if (a.kind === "screenshot") await shoot(page.name + "-" + a.value);
        record.steps.push({ step, ok: true });
      } catch (e) { fail(step, e.message); break; }
    }
    await tab.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
    if (!new URL(tab.url()).href.startsWith(origin)) fail("stayed on the site", "left the local site");
  } catch (e) { fail("open " + page.path, e.message); }
  // A screenshot that cannot be taken is a failed check (Dev46.1: it used to be recorded but the page stayed ok).
  try { await shoot(page.name); } catch (e) { fail("screenshot", e.message); }
  if (crashed) fail("page", "page_crashed");
  if (record.console_errors.length + record.page_errors.length > page.max_console_errors) {
    record.ok = false;
    record.steps.push({ step: "console errors at most " + page.max_console_errors, ok: false,
                        error: (record.console_errors.length + record.page_errors.length) + " found" });
  }
  await tab.close().catch(e => fail("close page", e.message));
  return record;
}

// One record for a page that could not run at all (the page or the whole browser was lost).
function lostRecord(page, layout, error) {
  return { page: page.name, layout, ok: false, status: null, console_errors: [], page_errors: [], failed_requests: [],
           blocked_requests: [], steps: [{ step: "run page", ok: false, error: short(error) }], screenshots: [] };
}

export function isPlaywrightConfig(rel) {
  return typeof rel === "string" && /(^|\/)playwright[A-Za-z0-9_.-]{0,60}\.config\.(js|cjs|mjs|ts|cts|mts)$/.test(rel);
}

// Dev48 (stale report, seen on Dev47): every run starts by replacing the results folder and always leaves its own
// report.json. Before, a refused spec, config or filter returned before the folder was cleared, so the PREVIOUS run's
// report.json (possibly ok:true) and screenshots stayed behind and were read as this run's result.
export function freshResults(workspace) {
  const outDir = path.join(workspace, RESULTS);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { mode: 0o755 });
  return outDir;
}
function refused(outDir, report) {
  const full = { ok: false, complete: false, exit_code: 2, ...report, version: 1 };
  try { fs.writeFileSync(path.join(outDir, "report.json"), JSON.stringify(full, null, 1), { mode: 0o644 }); } catch {}
  return { code: 2, report: full };
}

export async function run(workspace, specRel, { tool = TOOL, filter = null, runPageImpl = runPage } = {}) {
  const outDir = freshResults(workspace);
  if (isPlaywrightConfig(specRel)) return runPlaywright(workspace, specRel, { tool, filter });
  if (filter !== null) return refused(outDir, { kind: "spec", error: "filter_needs_a_playwright_config" });
  let spec;
  try { spec = validate(readSpec(workspace, specRel)); }
  catch (e) { return refused(outDir, { kind: "spec", error: e instanceof SpecError ? e.message : "spec_unreadable" }); }
  let server, browser, code = 3;
  // ``ok`` is only ever true in the written report when every page/layout ran and the exit code is 0.
  const report = { ok: false, complete: false, version: 1, kind: "spec", layouts: spec.layouts, results: [] };
  let failed = false;
  try {
    try {
      server = spec.server.static ? await staticServer(path.join(workspace, spec.server.static))
                                  : await npmServer(workspace, spec.server.npm_script, spec.server.port, spec.server.ready_path);
    } catch (e) { report.error = "server: " + short(e.message); code = 1; return { code, report }; }
    const require = createRequire(path.join(tool, "playwright-core", "package.json"));
    let chromium, prepared;
    try {
      ({ chromium } = require(path.join(tool, "playwright-core", "index.js")));
      prepared = prepareChromium(tool);
      browser = await chromium.launch({ executablePath: prepared.executable, args: CHROMIUM_ARGS, headless: true,
                                        chromiumSandbox: false, env: { ...process.env, ...prepared.env }, timeout: 60000 });
    } catch (e) { report.error = "browser: " + short(e.message); code = 3; return { code, report }; }
    report.browser = browser.version();
    let lost = null;
    for (const layout of spec.layouts) {
      let context = null;
      if (!lost) {
        try { context = await browser.newContext({ ...LAYOUTS[layout], serviceWorkers: "block", acceptDownloads: false }); }
        catch (e) { lost = "context: " + e.message; }
      }
      for (const page of spec.pages) {
        let record;
        if (lost) record = lostRecord(page, layout, "browser_lost: " + lost);
        else {
          try { record = await runPageImpl(context, server.origin, page, layout, outDir); }
          catch (e) { record = lostRecord(page, layout, e.message); }
          if (!browser.isConnected()) lost = "disconnected";
        }
        report.results.push(record);
        if (!record.ok) failed = true;
      }
      if (context) await context.close().catch(() => {});
    }
    report.complete = !lost;
    if (lost) report.error = "browser_lost: " + short(lost);
    code = lost ? 3 : failed ? 1 : 0;
    return { code, report };
  } finally {
    report.exit_code = code;
    report.ok = report.complete && code === 0;
    if (browser) await browser.close().catch(() => {});
    if (server) await server.stop().catch(() => {});
    try { fs.writeFileSync(path.join(outDir, "report.json"), JSON.stringify(report, null, 1), { mode: 0o644 }); } catch {}
  }
}


// ------------------------------------------------------------------------------- the project's Playwright suites
// Dev46.1. The project's tests are ordinary project code: they run in the same job sandbox as ``npm test`` plus the
// browser job's own empty loopback (no route out), so nothing here widens confinement. What this adds is the
// guarantee that they run on the root-held, digest-verified Chromium with bounded resources, whatever the
// project's configuration asks for: no browser download, no channel (installed Chrome/Edge), no remote browser
// (connectOptions), no video (needs a downloaded ffmpeg), one worker (one browser in the 2 GiB job), headless, a JSON
// report, output only under ``stynpilot-browser-results/``. Projects for Firefox/WebKit are skipped and listed.
export const PW_SECONDS = 840;                        // inside the recipe's 900 s, so the report is always written
const PW_LOG_MAX = 256 * 1024, PW_FAILURES = 50, PW_SHOTS = 20;
const ANSI = /\u001b\[[0-9;?]*[ -\/]*[@-~]/g;

function workspaceFile(workspace, rel, code, { dir = false } = {}) {
  if (typeof rel !== "string" || !RELDIR.test(rel) || rel.split("/").some(p => p === "" || p === ".." || p.startsWith(".")))
    throw new SpecError(code);
  let real;
  try { real = fs.realpathSync(path.join(workspace, rel)); } catch { throw new SpecError(code); }
  if (!real.startsWith(workspace + path.sep)) throw new SpecError(code);
  const st = fs.statSync(real);
  if (dir ? !(st.isFile() || st.isDirectory()) : !st.isFile()) throw new SpecError(code);
  return real;
}

// The project's own runner: the nearest node_modules from the config's folder up to the workspace root.
export function findPlaywrightCli(workspace, configDir) {
  for (let dir = configDir; dir === workspace || dir.startsWith(workspace + path.sep); dir = path.dirname(dir)) {
    for (const rel of ["node_modules/@playwright/test/cli.js", "node_modules/playwright/cli.js"]) {
      let real;
      try { real = fs.realpathSync(path.join(dir, rel)); } catch { continue; }
      if (!real.startsWith(workspace + path.sep) || !fs.statSync(real).isFile()) continue;
      let version = null;
      try { version = JSON.parse(fs.readFileSync(path.join(path.dirname(real), "package.json"), "utf8")).version; } catch {}
      return { cli: real, version: typeof version === "string" ? version.slice(0, 40) : null };
    }
    if (dir === workspace) break;
  }
  throw new SpecError("playwright_test_not_installed");
}

function browserOf(use) {
  return (use && (use.browserName || use.defaultBrowserType)) || "chromium";
}

// The enforced configuration. ``base`` is whatever the project's config exported; ``s`` the harness's settings.
export function playwrightConfig(base, s) {
  if (!base || typeof base !== "object" || Array.isArray(base)) throw new Error("playwright_config_not_an_object");
  const dir = s.configDir, notes = { skipped_projects: [], adjusted: [] };
  const abs = v => (typeof v === "string" ? path.resolve(dir, v) : v);
  const launchOptions = { executablePath: s.executable, args: CHROMIUM_ARGS, chromiumSandbox: false,
                          env: { ...process.env, ...s.env }, timeout: 60000 };
  const fixUse = (use, where) => {
    const u = { ...(use || {}) };
    for (const [key, why] of [["channel", "installed browser channel"], ["connectOptions", "remote browser"],
                              ["launchOptions", "project launch options"]])
      if (key in u) { delete u[key]; notes.adjusted.push(where + ": " + why + " replaced by the StyNpilot Chromium"); }
    if (u.video && u.video !== "off") notes.adjusted.push(where + ": video off (no ffmpeg in the sandbox)");
    if (u.headless === false) notes.adjusted.push(where + ": headless");
    return { ...u, browserName: "chromium", headless: true, video: "off", launchOptions };
  };
  const config = { ...base };
  config.testDir = abs(base.testDir ?? ".");
  for (const key of ["snapshotDir", "tsconfig"]) if (typeof base[key] === "string") config[key] = abs(base[key]);
  if (typeof base.snapshotPathTemplate === "string" && !base.snapshotPathTemplate.startsWith("{"))
    config.snapshotPathTemplate = abs(base.snapshotPathTemplate);
  for (const key of ["globalSetup", "globalTeardown"]) {
    if (typeof base[key] === "string") config[key] = abs(base[key]);
    else if (Array.isArray(base[key])) config[key] = base[key].map(abs);
  }
  if (base.webServer) {
    const servers = (Array.isArray(base.webServer) ? base.webServer : [base.webServer]).map(w =>
      ({ ...w, cwd: abs(w.cwd ?? "."), timeout: Math.min(Number.isInteger(w.timeout) ? w.timeout : 60000, 120000) }));
    config.webServer = Array.isArray(base.webServer) ? servers : servers[0];
  }
  config.use = fixUse(base.use, "config");
  if (Array.isArray(base.projects) && base.projects.length) {
    config.projects = [];
    for (const [i, project] of base.projects.entries()) {
      const name = typeof project?.name === "string" ? project.name.slice(0, 60) : "project-" + i;
      const merged = { ...(base.use || {}), ...(project?.use || {}) };
      if (browserOf(merged) !== "chromium") { notes.skipped_projects.push({ name, browser: String(browserOf(merged)).slice(0, 20) }); continue; }
      const p = { ...project, use: fixUse(project.use, "project " + name) };
      delete p.outputDir;
      for (const key of ["testDir", "snapshotDir"]) if (typeof project[key] === "string") p[key] = abs(project[key]);
      if (typeof project.snapshotPathTemplate === "string" && !project.snapshotPathTemplate.startsWith("{"))
        p.snapshotPathTemplate = abs(project.snapshotPathTemplate);
      config.projects.push(p);
    }
    if (!config.projects.length) throw new Error("no_chromium_projects");
  } else if (browserOf(base.use) !== "chromium") throw new Error("no_chromium_projects");
  if (base.workers !== undefined && base.workers !== 1) notes.adjusted.push("workers: 1 (one browser in the job's memory)");
  config.workers = 1;
  config.outputDir = s.outputDir;
  config.reporter = [["json", { outputFile: s.jsonReport }]];
  config.globalTimeout = s.globalTimeoutMs;
  config.preserveOutput = "failures-only";
  delete config.shard;
  return { config, notes };
}

// The wrapper the project's runner loads instead of the project config: import that config, enforce, export.
export function wrapperSource(configFile, settings, harness = fileURLToPathSafe(import.meta.url)) {
  return "import * as loaded from " + JSON.stringify(pathToFileURL(configFile).href) + ";\n" +
         "import { playwrightConfig } from " + JSON.stringify(pathToFileURL(harness).href) + ";\n" +
         "import fs from \"node:fs\";\n" +
         "const settings = " + JSON.stringify(settings) + ";\n" +
         "let base = loaded.default ?? loaded;\n" +
         "if (base && typeof base.then === \"function\") base = await base;\n" +
         "if (base && base.default && typeof base.default === \"object\" && !base.use && !base.projects && !base.testDir) base = base.default;\n" +
         "let made;\n" +
         "try { made = playwrightConfig(base, settings); }\n" +
         "catch (e) { fs.writeFileSync(settings.notesFile, JSON.stringify({ error: String(e && e.message || e).slice(0, 200) })); throw e; }\n" +
         "fs.writeFileSync(settings.notesFile, JSON.stringify(made.notes));\n" +
         "export default made.config;\n";
}
function fileURLToPathSafe(url) { return decodeURIComponent(new URL(url).pathname); }

// The JSON reporter's tree -> bounded counts, failures and failure screenshots.
export function readPlaywrightReport(json, outputDir, outDir) {
  const failures = [], shots = [];
  const walk = (suite, titles) => {
    const here = suite.title && !suite.file?.endsWith(suite.title) ? [...titles, suite.title] : titles;
    for (const spec of suite.specs || []) for (const test of spec.tests || []) {
      if (test.status !== "unexpected") continue;
      const last = (test.results || []).at(-1) || {};
      const message = String(last.error?.message || last.errors?.[0]?.message || last.status || "failed").replace(ANSI, "");
      if (failures.length < PW_FAILURES)
        failures.push({ file: short(spec.file || suite.file || ""), line: spec.line ?? null, project: short(test.projectName || ""),
                        title: short([...here, spec.title].join(" › ")), error: short(message.split("\n").filter(Boolean)[0] || "failed") });
      for (const a of last.attachments || []) {
        if (shots.length >= PW_SHOTS || a.contentType !== "image/png" || typeof a.path !== "string") continue;
        try {
          const real = fs.realpathSync(a.path);
          if (!real.startsWith(outputDir + path.sep) || !fs.statSync(real).isFile() || fs.statSync(real).size > MAX_SHOT) continue;
          const slug = (test.projectName + "-" + spec.title).replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "test";
          const file = "pw-" + String(shots.length + 1).padStart(2, "0") + "-" + slug + ".png";
          // The release test sandbox can still deny libuv's copyFile fchown call.
          // Copy the already bounded attachment with ordinary reads and writes instead.
          const fd = fs.openSync(real, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
          try {
            const st = fs.fstatSync(fd);
            if (!st.isFile() || st.size > MAX_SHOT || st.size < 8) continue;
            const buf = Buffer.alloc(st.size);
            let pos = 0;
            while (pos < buf.length) {
              const count = fs.readSync(fd, buf, pos, buf.length - pos, pos);
              if (!count) break;
              pos += count;
            }
            if (pos !== buf.length || !buf.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) continue;
            fs.writeFileSync(path.join(outDir, file), buf, { mode: 0o600, flag: "wx" });
          } finally { fs.closeSync(fd); }
          shots.push({ file, project: short(test.projectName || ""), title: short(spec.title) });
        } catch {}
      }
    }
    for (const child of suite.suites || []) walk(child, here);
  };
  for (const suite of json.suites || []) walk(suite, []);
  const st = json.stats || {};
  const n = k => (Number.isInteger(st[k]) ? st[k] : 0);
  return { stats: { passed: n("expected"), failed: n("unexpected"), flaky: n("flaky"), skipped: n("skipped"),
                    duration_ms: Math.round(Number(st.duration) || 0) },
           errors: (json.errors || []).slice(0, 10).map(e => short(String(e.message || e).replace(ANSI, "").split("\n")[0])),
           failures, screenshots: shots };
}

function tailFile(file, max) {
  try {
    const st = fs.statSync(file);
    if (st.size <= max) return;
    const fd = fs.openSync(file, "r"), buf = Buffer.alloc(max);
    fs.readSync(fd, buf, 0, max, st.size - max);
    fs.closeSync(fd);
    fs.writeFileSync(file, Buffer.concat([Buffer.from("[earlier output removed]\n"), buf]));
  } catch {}
}

export async function runPlaywright(workspace, configRel, { tool = TOOL, filter = null, seconds = PW_SECONDS,
                                                             scratch = null } = {}) {
  const report = { ok: false, complete: false, version: 1, kind: "playwright", config: configRel, exit_code: 2 };
  let configFile, filterPath = null, runner;
  try {
    configFile = workspaceFile(workspace, configRel, "playwright_config_invalid");
    if (filter !== null) filterPath = workspaceFile(workspace, filter, "test_filter_invalid", { dir: true });
    runner = findPlaywrightCli(workspace, path.dirname(configFile));
  } catch (e) { return refused(freshResults(workspace), { ...report, error: e instanceof SpecError ? e.message : "playwright_config_invalid" }); }
  report.playwright_test = runner.version;
  const outDir = freshResults(workspace), outputDir = path.join(outDir, "playwright-output");
  const tmp = scratch || fs.mkdtempSync("/tmp/stynpilot-playwright-");
  fs.chmodSync(tmp, 0o700);
  const jsonReport = path.join(tmp, "report.json"), notesFile = path.join(tmp, "notes.json"), log = path.join(outDir, "playwright.log");
  let code = 3;
  try {
    let prepared;
    try { prepared = prepareChromium(tool); }
    catch (e) { report.error = "browser: " + short(e.message); return { code: 3, report }; }
    const settings = { configDir: path.dirname(configFile), executable: prepared.executable, env: prepared.env,
                       outputDir, jsonReport, notesFile, globalTimeoutMs: (seconds - 30) * 1000 };
    const wrapper = path.join(tmp, "stynpilot.playwright.config.mjs");
    fs.writeFileSync(wrapper, wrapperSource(configFile, settings), { mode: 0o600, flag: "wx" });
    const fd = fs.openSync(log, "w", 0o644);
    const argv = [runner.cli, "test", "--config", wrapper, "--workers=1", ...(filterPath ? [filterPath] : [])];
    const child = spawn(process.execPath, argv, { cwd: settings.configDir, detached: true, stdio: ["ignore", fd, fd],
      env: { ...process.env, CI: "1", FORCE_COLOR: "0", NO_COLOR: "1", PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: "1",
             PLAYWRIGHT_BROWSERS_PATH: "/nonexistent/stynpilot-no-browser-downloads", PW_TEST_HTML_REPORT_OPEN: "never" } });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { process.kill(-child.pid, "SIGKILL"); } catch {} }, seconds * 1000);
    const exit = await new Promise(resolve => child.on("exit", (c, sig) => resolve({ c, sig })));
    clearTimeout(timer);
    try { process.kill(-child.pid, "SIGKILL"); } catch {}                  // anything the suite left behind
    fs.closeSync(fd);
    tailFile(log, PW_LOG_MAX);
    try { Object.assign(report, JSON.parse(fs.readFileSync(notesFile, "utf8"))); } catch {}
    report.runner_exit = exit.c === null ? "signal " + exit.sig : exit.c;
    let parsed = null;
    try { parsed = JSON.parse(fs.readFileSync(jsonReport, "utf8")); } catch {}
    if (parsed) Object.assign(report, readPlaywrightReport(parsed, outputDir, outDir));
    if (timedOut) { report.error = "timed_out_after_" + seconds + "s"; code = 3; }
    else if (report.error) code = 2;                                     // the config could not be enforced
    else if (!parsed) { report.error = "no_playwright_report"; code = 3; }
    else if (exit.c === 0 && report.stats.failed === 0 && !report.errors.length && report.stats.passed + report.stats.flaky > 0) {
      code = 0; report.complete = true;
    } else {
      code = exit.c === 1 ? 1 : 3;
      const ran = report.stats.passed + report.stats.flaky + report.stats.failed;
      // Complete = the suite itself ran to the end; a server/setup error or an empty run is not a completed check.
      report.complete = (exit.c === 0 || exit.c === 1) && !report.errors.length && ran > 0;
      // Playwright's own globalTimeout (seconds - 30) ends a long suite with a report of what ran; say so plainly so
      // the caller narrows the run with a test file/folder instead of reading it as a setup failure.
      if (report.errors.some(e => /Timed out waiting [0-9.]+s for the .{1,40} to run/.test(e))) report.error = "suite_time_limit_reached";
      else if (report.errors.length) report.error = "suite_setup_failed";
      else if (ran === 0) report.error = "no_tests_ran";
    }
    return { code, report };
  } finally {
    report.exit_code = code;
    report.ok = report.complete && code === 0;
    if (!scratch) fs.rmSync(tmp, { recursive: true, force: true });
    try { fs.writeFileSync(path.join(outDir, "report.json"), JSON.stringify(report, null, 1), { mode: 0o644 }); } catch {}
  }
}

export function playwrightSummary(r) {
  return { ok: r.ok, complete: r.complete, exit_code: r.exit_code, error: r.error, kind: "playwright",
           playwright_test: r.playwright_test, stats: r.stats, failures: (r.failures || []).slice(0, 10),
           errors: r.errors, skipped_projects: r.skipped_projects, adjusted: r.adjusted,
           screenshots: (r.screenshots || []).map(s => s.file), results_folder: RESULTS };
}

export function summary(report) {
  if (report.kind === "playwright") return playwrightSummary(report);
  if (!report.results) return report;
  return { ok: report.ok, complete: report.complete, exit_code: report.exit_code, error: report.error,
           browser: report.browser, checked: report.results.length,
           failed: report.results.filter(r => !r.ok).map(r => ({ page: r.page, layout: r.layout,
             steps: r.steps.filter(s => !s.ok), console_errors: r.console_errors.slice(0, 5), page_errors: r.page_errors.slice(0, 5) })),
           screenshots: report.results.flatMap(r => r.screenshots.map(s => s.file)), results_folder: RESULTS };
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length < 1 || args.length > 2) {
    refused(freshResults(process.cwd()), { error: "one spec or Playwright config expected" });
    process.stdout.write(JSON.stringify({ ok: false, error: "one spec or Playwright config expected" }) + "\n"); return 2;
  }
  const { code, report } = await run(process.cwd(), args[0], { filter: args.length === 2 ? args[1] : null });
  process.stdout.write(JSON.stringify(summary(report)) + "\n");
  return code;
}

if (import.meta.url === "file://" + process.argv[1]) {
  main().then(c => process.exit(c), e => { process.stdout.write(JSON.stringify({ ok: false, error: short(e.message) }) + "\n"); process.exit(3); });
}
