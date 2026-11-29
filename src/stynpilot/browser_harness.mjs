// StyNpilot browser tests (Dev43 #3): a declarative, isolated desktop + mobile check of a project's web pages.
//
// Started ONLY by the fixed ``browser-test`` recipe, inside the runner sandbox: no network except the job's OWN empty
// loopback (PrivateNetwork=yes, IPAddressAllow=localhost), the workspace, a private /tmp, and the root-held browser
// tool bound read-only at /run/stynpilot-browser (Playwright core + Chromium, digest-verified by the installer before
// every job). Nothing here downloads anything.
//
// The caller names one JSON spec file in the workspace. It says how to serve the site (a static folder served by this
// harness, or one ``npm run <script>`` the project already has), and which pages to open with which steps. For every
// page and layout it records navigation status, console errors, page errors, failed and blocked requests, the steps'
// results and a full-page screenshot, into ``stynpilot-browser-results/`` in the workspace (replaced on each run),
// plus a short JSON summary on stdout. Exit 0 = all passed, 1 = a check failed, 2 = invalid spec, 3 = browser failed.
import { createRequire } from "node:module";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";
import crypto from "node:crypto";
import { spawn } from "node:child_process";

export const TOOL = process.env.STYNPILOT_TEST_BROWSER_TOOL || "/run/stynpilot-browser";
export const RESULTS = "stynpilot-browser-results";
const MAX_SPEC = 64 * 1024, MAX_PAGES = 20, MAX_ACTIONS = 40, MAX_TEXT = 500, MAX_EVENTS = 50;
export const MAX_SHOT = 1000 * 1024;   // the owner service reads screenshots up to 1 MiB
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
  const shoot = async name => {
    const file = name + "-" + layout + ".png";
    let data = await tab.screenshot({ fullPage: true }), clipped = false;
    if (data.length > MAX_SHOT) { data = await tab.screenshot({ fullPage: false }); clipped = true; }  // still readable later
    fs.writeFileSync(path.join(outDir, file), data, { mode: 0o644 });
    record.screenshots.push({ file, bytes: data.length, clipped, sha256: crypto.createHash("sha256").update(data).digest("hex") });
  };
  const fail = (step, error) => { record.ok = false; record.steps.push({ step, ok: false, error: short(error) }); };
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
  try { await shoot(page.name); } catch (e) { record.steps.push({ step: "screenshot", ok: false, error: short(e.message) }); }
  if (record.console_errors.length + record.page_errors.length > page.max_console_errors) {
    record.ok = false;
    record.steps.push({ step: "console errors at most " + page.max_console_errors, ok: false,
                        error: (record.console_errors.length + record.page_errors.length) + " found" });
  }
  await tab.close();
  return record;
}

export async function run(workspace, specRel, { tool = TOOL } = {}) {
  let spec;
  try { spec = validate(readSpec(workspace, specRel)); }
  catch (e) { return { code: 2, report: { ok: false, error: e instanceof SpecError ? e.message : "spec_unreadable" } }; }
  const outDir = path.join(workspace, RESULTS);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { mode: 0o755 });
  let server, browser;
  const report = { ok: true, version: 1, layouts: spec.layouts, results: [] };
  try {
    try {
      server = spec.server.static ? await staticServer(path.join(workspace, spec.server.static))
                                  : await npmServer(workspace, spec.server.npm_script, spec.server.port, spec.server.ready_path);
    } catch (e) { return { code: 1, report: { ok: false, error: "server: " + short(e.message) } }; }
    const require = createRequire(path.join(tool, "playwright-core", "package.json"));
    let chromium, prepared;
    try {
      ({ chromium } = require(path.join(tool, "playwright-core", "index.js")));
      prepared = prepareChromium(tool);
      browser = await chromium.launch({ executablePath: prepared.executable, args: CHROMIUM_ARGS, headless: true,
                                        chromiumSandbox: false, env: { ...process.env, ...prepared.env }, timeout: 60000 });
    } catch (e) { return { code: 3, report: { ok: false, error: "browser: " + short(e.message) } }; }
    report.browser = browser.version();
    for (const layout of spec.layouts) {
      const context = await browser.newContext({ ...LAYOUTS[layout], serviceWorkers: "block", acceptDownloads: false });
      for (const page of spec.pages) {
        const record = await runPage(context, server.origin, page, layout, outDir);
        report.results.push(record);
        if (!record.ok) report.ok = false;
      }
      await context.close();
    }
    return { code: report.ok ? 0 : 1, report };
  } finally {
    if (browser) await browser.close().catch(() => {});
    if (server) await server.stop().catch(() => {});
    try { fs.writeFileSync(path.join(outDir, "report.json"), JSON.stringify(report, null, 1), { mode: 0o644 }); } catch {}
  }
}

export function summary(report) {
  if (!report.results) return report;
  return { ok: report.ok, browser: report.browser, checked: report.results.length,
           failed: report.results.filter(r => !r.ok).map(r => ({ page: r.page, layout: r.layout,
             steps: r.steps.filter(s => !s.ok), console_errors: r.console_errors.slice(0, 5), page_errors: r.page_errors.slice(0, 5) })),
           screenshots: report.results.flatMap(r => r.screenshots.map(s => s.file)), results_folder: RESULTS };
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length !== 1) { process.stdout.write(JSON.stringify({ ok: false, error: "one spec file expected" }) + "\n"); return 2; }
  const { code, report } = await run(process.cwd(), args[0]);
  process.stdout.write(JSON.stringify(summary(report)) + "\n");
  return code;
}

if (import.meta.url === "file://" + process.argv[1]) {
  main().then(c => process.exit(c), e => { process.stdout.write(JSON.stringify({ ok: false, error: short(e.message) }) + "\n"); process.exit(3); });
}
