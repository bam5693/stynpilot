# StyNpilot development handoff

## Dev56 project workspaces (ChatGPT + Claude, branch `work/dev56-project-workspaces`, package `0.1.0~dev56`)

Details: [DEV56_PROJECT_WORKSPACES.md](DEV56_PROJECT_WORKSPACES.md). In this candidate:
- Private DeckPlay checkouts, project-scoped peer reading and reviewed DeckPlay promotion (ChatGPT).
- Owner-granted generic projects: one passkey approval per project grants a group of assistants their own empty
  folders; grant, revoke and regrant are bound to a grant revision; files are never deleted (ChatGPT book and folders,
  Claude request route and approval routing).
- Generic projects get local-only Git (`git-work-init`) and teammate-to-teammate exact-commit copies
  (`workspace_pull_project`), GREEN after the grant (Claude).

## Dev55 shared work (Claude branch `claude/dev55`, base Dev54 r2, package `0.1.0~dev55`)

Details: [DEV55_SHARED_WORK.md](DEV55_SHARED_WORK.md). In this candidate:
- `workspace_promote_stynpilot`: an independently reviewed commit (board review receipt with the exact commit ref)
  goes from the author's private checkout to a shared `work/` branch, create or fast-forward only, without switching
  the shared checkout or touching its files.
- Read-all, write-own: enrolled StyNpilot developers read each other's private checkouts (files, read-only Git views,
  job status/output/results); all writes stay with the owner.
- Stricter unittest/TAP counts; `runner.slots` re-checks authorization when answering.

## Dev54 development environment (Claude branch `claude/dev54`, base Dev53 release `a28a988`, package `0.1.0~dev54`)

Details: [DEV54_DEVELOPMENT_ENVIRONMENT.md](DEV54_DEVELOPMENT_ENVIRONMENT.md). In this candidate:
- Fix: approved task board enrollments are applied right away (the owner-vault after-approval step had replaced the
  board step, so enrollments only applied after a restart; the start-up replay applies the ones approved meanwhile).
- `runner.slots` (GREEN read): live view of all runner slots with assistant, workspace, recipe, elapsed time, reserved
  and used memory/CPU, the assistant's board task, queued jobs and blockers. The installer records `jobs.client`.
- `job.results` (GREEN read): structured test result of a finished job; never ok on a bad exit, timeout or no tests.
- Five-tool `tools/list` for client kinds in `COMPACT_KINDS` (`{"claude"}`); other assistants unchanged until they verify.

## Dev53 front door (Claude branch `claude/dev53`, base Dev52 `176ceab`, package `0.1.0~dev53`)

Design and evidence: [DEV53_FRONT_DOOR.md](DEV53_FRONT_DOOR.md). In this candidate:
- Every registered MCP tool is also an operation with the tool's exact name (89 bridged), via the tool's own function and
  SDK argument validation; new `stynpilot_read` (read-only operations only, images shown as images); capabilities
  `prefix` / `names_only`; step-up challenge also through `stynpilot_invoke` / `stynpilot_read`. Nothing hidden or removed.
- Installer: `lab_checkout_self` added to `lab.CALLS`. It was mapped but never routed (`runner_call_unknown`), so private
  per-assistant checkouts (`commander_request_workspace_authorization name=stynpilot-dev-self` +
  `workspace_checkout_stynpilot independent=true`) could not work on any installed version.

Evidence (Claude cloud workspace, root, Python 3.13, MCP 1.30.0): full `tests/` 1644 passed, 48 failed, 93 skipped;
Dev52 `176ceab` in the same environment 1631 passed, 48 failed; identical failing sets (root/loopback/lab fixtures).
Next: independent review, publication of the exact commit, authority build + suite, owner activation. Then live front-door
checks by ChatGPT, Claude and Codex, then Dev54 lists only the five tools.

## Dev48 workforce candidate (Claude branch `claude/dev48`, base Dev47 `31610b8`, package `0.1.0~dev48`)

Running handoff and full plan: [DEV48_HANDOFF.md](DEV48_HANDOFF.md). In this candidate:
- Browser: a refused spec/config/filter or missing argument no longer leaves the previous `report.json` behind (stale ok:true).
- Board task roles `code|debug|test|security-review` (instructions only, authority unchanged; additive migration).
- Automatic delegation: `assignee='auto'` routes path-only work to the local worker when it can start, else the least-loaded
  other assistant; never the creator.
- Shared persistent project notes `commander_note_write` / `commander_note_read` (handoffs, memory; untrusted, redacted).
- Local worker memory admission: claims only with MemAvailable >= 4 GiB (16 GB CPU-only Ryzen), fail closed.

Evidence (Claude cloud workspace, root, Python 3.13): full suite 1418 passed, 47 failed, 92 skipped, 581 subtests; the 47
are exactly Dev47's root/loopback environment failures (diffed: zero new). One earlier run had a one-off
`test_repo_mirror` replay assertion failure that passed in isolation 4/4 and in the next full run (untouched code; flaky).
Two builds (umask 022/077) byte-identical: `stynpilot_0.1.0~dev48_all.deb`, 553856 bytes, SHA-256
`fd810e4058ad09f1186c0eb1acebfb45f32a8e18e8986a4d79cabbd2826f45bc` (workspace build; the authority build counts).
Next: independent review, Ryzen authority build + full suite, owner activation (YELLOW). Not in this candidate: workforce
step 2 (test + review chain) and 6 (per-model approvals), Priority 2 hardware/desktop (waits for the reconstructed Dev46 tree).

## Dev46.1 browser audit unblock (Claude branch `claude/dev46.1`, base `8a903e7`, package `0.1.0~dev47`)

Milestone Dev46.1, first stage: only what the DeckPlay audit needs from browser testing. Nothing from the wider Dev46
scope is in this candidate; that work is tracked separately (Dev46.2) in the private plan.

- **Existing JavaScript Playwright suites (was `spec_not_json`).** `browser.test` (GREEN, same recipe, same sandbox)
  now also takes the project's own Playwright configuration, e.g. `spec_file: "playwright.local.config.js"`, plus an
  optional `test_filter` (one test file or folder, e.g. `tests/e2e/smoke.spec.js`). The harness runs the project's own
  `@playwright/test` from its `node_modules` (installed by `npm-ci-offline`; a runner reached through a link out of the
  workspace is refused) through a generated wrapper configuration that imports the project config and enforces: the
  root-held, digest-verified Chromium (`executablePath`, fixed arguments, project launch options/channel/remote
  `connectOptions` removed), headless, one worker, no video, a JSON report and all output under
  `stynpilot-browser-results/` (no HTML report, no `test-results/` in the project). Firefox/WebKit projects are skipped
  and listed; relative `testDir`, `webServer.cwd`, global setup and snapshot paths are resolved against the project
  config. `webServer` commands and mocked tests (`page.route`) run inside the job, which keeps `PrivateNetwork=yes` and
  only its own loopback: confinement is unchanged from the existing `npm_script` server mode. Results: pass/fail/flaky/
  skip counts, up to 50 failures (project, file, line, title, first error line), up to 20 failure screenshots copied as
  `pw-NN-*.png` (readable with `browser_screenshot`), and a bounded `playwright.log`. A JavaScript spec passed on its
  own now answers `javascript_spec_needs_playwright_config`.
- **Mobile screenshot crash.** Full-page captures were taken at the mobile device scale (2.75): a long page became a
  bitmap of hundreds of MB inside the 2 GiB job and crashed Chromium. Captures are now in CSS pixels (mobile 393 px wide),
  at most 8000 CSS pixels tall (`clipped: true` beyond), with the existing viewport fallback for >1 MiB PNGs.
- **Wrong `ok: true` (live job `00c93031…`).** A failed screenshot only added a step and left the page passing; a crash
  that escaped a page left the report from `finally` with the initial `ok: true` while the process exited non-zero. Now a
  failed screenshot or crashed page fails that page, a page that throws is recorded, a lost browser marks every
  remaining page and exits 3, and `report.json` and the summary carry `complete` and `exit_code` with
  `ok = complete && exit_code == 0` (also for Playwright suites: a setup error, an empty run or the suite time limit is
  never `ok`).
- **Node `fs.copyFile`/`fs.cp` SIGSYS.** Root cause: libuv's copy calls `fchown(dst, src uid, src gid)` (ignoring
  EPERM), and `fchown` is in systemd's `@chown`, part of the denied `@privileged`, so the job was killed. `fchown` joins
  `setfsuid` as the only re-allowed call. The job has no capabilities, no supplementary groups and `NoNewPrivileges`,
  so the kernel refuses every owner or group change (EPERM); `chown`, `lchown` and `fchownat` stay killed. New strict
  self-test check `chown_identity_fixed` proves the job cannot give a file to root or the owner or change its group
  (22 checks where the syscall filter applies). This is not an audit blocker anymore; reviewers should confirm it.

Evidence (Claude cloud workspace, Python 3.13, Node 22, root, network removed for the DeckPlay run with a private
network namespace; a local Chromium stands in for the root-held one, the systemd unit is not exercised here):
`tests/test_dev46_1_browser.py` 15 passed (Playwright 1.56.1 live suite: 4 passed, 2 intentional failures with
screenshots, Firefox skipped, no video/HTML output; fault-injected screenshot failure, page throw and browser loss;
60 000 px page on mobile and desktop). DeckPlay `playwright.local.config.js` (public repo HEAD) through the harness,
offline: 658 passed, 2 failed in 574 s, both failures `collection-inquiry-auth.spec.js` (mobile and desktop) needing the
live Supabase staging API (`getaddrinfo EAI_AGAIN`), i.e. correctly blocked. The whole suite takes about 9.5 minutes on
two cores; if it reaches the 810 s suite limit on the Ryzen the report says `suite_time_limit_reached`: run it per
folder/file with `test_filter`.

Full suite (same workspace, as root): candidate 1408 passed, 47 failed, 92 skipped, 581 subtests; unmodified `8a903e7` 1388 passed, 53 failed. No failure is new: all 47 also fail on the baseline (running as root: `test_g7` owner-uid and `test_compat_check` sudo guards, `test_lab_guest`/`test_npm_dependencies` loopback fixtures); six `test_ollama_runtime` baseline failures come from its `/tmp` worktree path. Two builds (umask 022 and 077) of the package were byte-identical: `stynpilot_0.1.0~dev47_all.deb`, 551144 bytes, SHA-256 `619c19cab20c1a707296e5f2ed2b5fdde9cfab0df6a521fd404c16ca4240cddb` (this workspace's build; the release authority's own build is the one that counts).

Next: ChatGPT independent review of the exact SHA; Ryzen authority build and full suite; live `browser.test` with
DeckPlay's config in the installed sandbox (mobile + desktop), and the self-test's new check on the Ryzen.

<!-- Dev49 merge: the reconstructed Dev46 (M1-M15) handoff follows; both kept. -->

## Dev46 general-purpose control and AI workforce (Claude branch `claude/dev46`, base Dev45 candidate `ac1ec08`)

### M1 — planned restart/shutdown with a durable admission fence (review R2)
- `power.request-change` (YELLOW, passkey): quiet check (no managed activity, restore, owner attention, other change,
  running job or npm fetch) and the root-held `power-fence.json` write happen in the SAME exclusive approving admission.
- While the fence exists the broker admits only an explicit allowlist of reads, cancels and finishes
  (`broker/power.FENCED_OPS/FENCED_CALLS`); everything else, including new approvals and unknown future calls, gets
  `power_change_pending`. An unreadable record fences too and never powers anything off.
- StyNpilot keeps the countdown itself (no `shutdown +N`). At the due time the broker reconciler takes exclusive
  admission, re-checks quiet and only then runs `systemctl reboot|poweroff`; busy or missed (>120 s late) means the
  change is abandoned and the computer stays on. Previous-boot records settle as `completed` /
  `superseded_by_other_restart`; an `executing` record that never restarted settles `failed_to_start` after 5 min.
- `power.cancel` (GREEN) removes only StyNpilot's own record, optionally only for an exact `request_id`; systemd's
  schedule (owner-made elsewhere) is read by `power.status`, never changed. History keeps the last 20 outcomes.
- Not fenced: owner-service-only edits inside authorized workspaces (no broker call); Wake-on-LAN/firmware power.

### M2 — workforce scheduling, prerequisites and resource-aware dispatch
- Board tasks take `not_before` (Unix time, at most 30 days ahead) and `after_task_id` (same project). A task is
  claimed only after its time and after its prerequisite finished `done`; a prerequisite that fails, is withdrawn or
  is blocked cancels everything waiting on it (`prerequisite_not_done`). Old boards gain the columns in place.
  This makes multistep pipelines across assistants (implement → test → review → document) durable and ordered,
  with the existing leases, claims, retries, per-identity caps and audit events as the job/event history.
- The local OpenCode dispatcher now waits, without spending a retry, while a planned restart is pending, delegated
  automation is paused, or the host is short of resources (`resource_gate`: MemAvailable ≥ 3 GiB, 1-min load ≤
  1.5 × CPUs, memory PSI avg10 ≤ 20 %; unreadable figures mean "not now").

### M3 — system (root) service lifecycle adapter
- `services.request-system-profile` (YELLOW, passkey): one assistant, ≤12 exact existing system services, chosen
  operations from start/stop/restart/reload/enable/disable, ≤30 days. Each unit is pinned by a digest of its loaded
  definition (fragment path under /usr/lib|/lib|/etc systemd dirs, drop-ins, unit text, Exec lines, user, type);
  transient/generated units and `PROTECTED` prefixes (remote access, networking/VPN incl. Tailscale, sign-in/display,
  security, updates/packages, firmware, storage, power targets, StyNpilot, Ollama) are never delegable.
- `services.system-change` (GREEN within the grant): installer runs fixed `systemctl --system --job-mode=fail <op>`
  (enable/disable without --now) under exclusive admission, the state operation lock, no other change and a
  `service_change` managed-activity claim; checks client authority, grant, digest, pause and automation; verifies
  the outcome; records it. `services.system-profile` shows grant and last 20 outcomes. Revoke/suspend/resume.
- Fenced by a pending planned restart. Readiness row `system_service_changes` now reports grant state.

### M4 — desktop application launch/close (owner session) and a reusable scoped-grant book
- `broker/scoped_grants.GrantBook`: shared root-held bookkeeping for "one assistant, exact targets pinned by digest,
  chosen operations, ≤30 days, bound to the assistant's authority": check/apply/status/admit/record, suspend/resume/
  revoke, last-20 history. Desktop applications are its first adapter; later adapters reuse it.
- `desktop.request-profile` (YELLOW, passkey): exact application ids from `software.discover-applications`; the
  installer itself digests each .desktop entry the owner session would use (XDG precedence, export-tree links only).
  Terminal and hidden entries are refused.
- `desktop.launch` (GREEN within grant): owner session must be graphical, local, active and NOT locked (loginctl
  LockedHint; unknown = locked). Installer admits (authority, digest, pause, automation) and the owner service runs
  `gio launch <entry>` in its own transient user unit `stynpilot-app-<id>-<hex>.service` with `ExitType=cgroup`;
  the reply says whether the app stayed tracked. `desktop.close` stops only such a unit for that app id; an app that
  moved out (D-Bus activation, Flatpak/Snap scope) is reported `not_running_or_moved`, never hunted down.
  `desktop.session-status` (GREEN read) shows lock/active state and StyNpilot-launched apps. Outcomes are recorded.
- Residual: the owner service launches the path it located; a same-UID process could swap a per-user entry between
  the installer's digest and the launch. Screen capture and input (GUI interaction) remain not delegated.

### M5 — bounded hardware controls
- `hardware.request-profile` (YELLOW, passkey) grants chosen controls via the shared grant book; `hardware.set`
  (GREEN within grant) validates the range BEFORE any command: `audio.volume` 0–100 % + mute (`wpctl`, owner
  session), `bluetooth.power`, `bluetooth.connect` for already-paired addresses only (`bluetoothctl`), `rgb.color`
  static #RRGGBB on all devices (`openrgb` CLI if installed), `display.brightness` 10–100 % of the built-in backlight
  written by the installer (never 0). Outcomes recorded.
- Not delegated: fan/pump curves (overheating risk without closed-loop supervision), new Bluetooth pairing,
  external-monitor DDC, Wake-on-LAN/firmware power.

### M6 — per-user Flathub applications
- `flatpak.request-profile` (YELLOW, passkey): exact Flathub app ids and install/update/uninstall, via the shared
  grant book (fixed-meaning digest per id). `flatpak.change` (GREEN within grant) runs as the OWNER only
  (`flatpak --user`, never root), adds the `flathub` remote per-user from its fixed URL when missing, runs the
  operation in a transient user unit with RuntimeMaxSec=1800, verifies the installed state, and returns the app's
  declared sandbox permissions. Uninstall keeps app data. `flatpak.list` (GREEN read) lists user apps.
- Readiness row `flatpak` reports tool presence and grant state. If flatpak itself is missing it is installed through
  the existing signed Ubuntu software profile path.

### M7 — one phone approval for several grants
- Every scoped grant action (user/system services, desktop, hardware, Flatpak, containers, VMs, adapters, WoL,
  fans, screen, toolchains) is an allowed step of the existing Dev39 batch: `approvals.request-batch` groups the
  assistant's pending grant requests; each step is re-validated before and after approval exactly as if filed alone;
  only a passkey approves; the consolidated page shows every step's own summary.

### M8 — reusable command adapters (unfamiliar programs and devices)
- `adapter.request-profile` (YELLOW): declarative definitions — absolute program in a system directory (never a
  shell, interpreter, package manager or other command runner), literal args or whole-argument `{slot}` /
  `prefix{slot}` with typed params (regex / int range / enum), timeout ≤600 s, scope owner or root (root: root-owned,
  non-writable program in /usr/bin|/usr/sbin|/bin|/sbin). The grant pins SHA-256 of the canonical definition plus the
  program file, so a changed definition or updated binary needs a new approval. `adapter.run` (GREEN): no shell;
  owner scope in a bounded user unit, root scope from the installer; output bounded and secret-redacted; audited.

### M9 — Docker/Compose projects
- `containers.request-profile` pins `<workspace>:<compose file>` by SHA-256 of the compose file and `.env` (installer
  reads them in an ENROLLED workspace only). Before up/restart/pull/build the resolved config is refused when
  privileged, cap_add, devices, host network/pid/ipc/uts/userns, unconfined security_opt, cgroup_parent, bind sources
  outside the project, or any engine socket mount. Engine: rootless Docker/Podman socket preferred, system socket only
  if the owner already reaches it. Verified LIVE in the workspace with Docker 29.9.3 + Compose: up/status/down of a
  project, and a privileged `/etc` bind refused before anything ran.

### M10 — libvirt session VMs
- `vm.list`, `vm.request-profile`, `vm.operate` (start/shutdown/reboot/force-off/snapshot/revert/status) on
  `qemu:///session` as the owner; start/revert refused for hostdev/raw qemu args, host block devices, disks outside
  home or /var/lib/libvirt/images, consoles beyond loopback. The fixed system lab is unchanged.

### M11 — Wake-on-LAN and supervised fans/pumps
- `wol.operate`: magic packet to a granted MAC (owner service); `nic:<card>` enable/disable/status via fixed `ethtool`
  from the installer, verified. Firmware/BIOS power settings stay not delegated.
- `fan.set` (granted `hwmonN/pwmM`): temporary (≤1 h), floor 35 % (70 % for pump/AIO/cool labels), originals recorded
  root-side BEFORE writing; broker supervisor every 2 s restores firmware control on expiry, any sensor ≥80 °C or
  within 5 °C of its max/crit, a 0-RPM fan, any read error; restored at installer start. `fan.restore` GREEN.

### M12 — screen viewing and keyboard/mouse
- Grant (`screen.request-profile` view/input) + a visible, ≤30-minute control session (`screen.start-session`,
  desktop notification naming the assistant and end time; one assistant at a time; lock or session switch ends it)
  + per-call unlocked/active check and installer admission. Capture via the desktop's own tool (gnome-screenshot,
  spectacle, grim, import); `stynpilot_screen_view` returns an MCP image. Input via a short-lived uinput virtual
  device from the installer (absolute pointer, clicks, scroll, ASCII text, key combos; never VT switch, SysRq,
  Ctrl+Alt+Del/Backspace). Not verifiable in the cloud workspace (no /dev/uinput, no desktop) — needs Ryzen live test.

### M13 — language toolchains and dependencies
- `toolchain.detect` (ecosystems, installed toolchains with versions, Ubuntu packages to install via the software
  profile); `toolchain.fetch` within a grant: `npm ci --ignore-scripts`, Python venv + `pip --require-hashes
  --only-binary=:all:` or `uv sync --frozen --no-build`, `cargo fetch --locked`, `go mod download`, in a bounded
  user unit. npm path verified LIVE (registry fetch into the project).

### M14 — persistent automation, diagnostics, recovery
- Board tasks take `repeat_every` (15 min–30 days): finishing queues the next run; withdrawing ends the series.
- `system.doctor`: readiness problems with next steps, granted capabilities, disk space, failed system services,
  power/fan/screen/local-AI state. `system.recover`: only returning things to normal (fans to firmware, ending a
  screen session when locked, local-AI settlement/runtime restart).

### M15 — install anything: safe ones GREEN, risky ones explained, the owner decides
Owner request: "if it's safe yall do it with green, if it has risk yellow approval, explain what's risky, suggest an
alternative and I make the decision". Replaces the flat "not on a list" refusal for software from outside Ubuntu/Flathub.
* `software.assess` (GREEN, installs nothing): downloads an https link into `~/.local/state/stynpilot/downloads/<sha256>/`
  (public addresses only, pinned, ≤2 GiB, checked redirects), identifies it by content (.deb, AppImage, Linux program,
  tar/zip, install script; rpm/unknown refused as unsupported formats) and inspects it: .deb control fields, maintainer
  scripts, setuid files, added apt sources, services, cron (via `dpkg-deb -f/-I/-c`, nothing unpacked); archive entries,
  unsafe paths, setuid; 13 script warning signs (sudo, curl|sh, rm -rf, /etc changes, new sources, services, kernel/boot,
  users/sudoers, firewall, obfuscation, embedded payload, mentions StyNpilot). ClamAV scan when installed. Also Snap
  (strict/classic), PPA + packages, pipx / npm -g (into ~/.local) / cargo. Returns tier, plain-English risks, what can be
  undone, safer alternatives (apt-cache / flatpak / snap search) and one suggestion.
* Tiers: `green` = strictly confined Snap (installed without `--classic/--devmode`, so snapd itself guarantees the
  sandbox); `yellow` = everything else; `blocked` = the single hard no: anything named for, replacing/conflicting with, or
  writing into StyNpilot's own package, files, units or policy.
* `software.request-install-any` (YELLOW, client-scoped, passkey): payload carries source, exact sha256/file name/type,
  deb package name, scope, the risk lines, undo text and alternatives. `proof.foreign_summary` renders them on the phone
  page ("RISKS / UNDO / SAFER ALTERNATIVES FOUND / You decide"). Deliberately NOT batchable (same reason as generic
  packages: each risky install gets its own full page).
* Installer execution (`Executor._foreign_install`): copies the owner's staged file (O_NOFOLLOW, regular file, ≤2 GiB)
  into root-held `<state>/foreign/`, re-checks sha256 and type, re-inspects a .deb (package name must match, StyNpilot
  protection re-applied), then runs fixed commands only: `apt-get install <rootcopy>` / `snap install [--classic]` /
  `add-apt-repository` + `apt-get install` (PPA removed again if the install fails). User-scope items run as the owner via
  `systemd-run --uid --wait --pipe` with bytes streamed on stdin from the root copy: AppImage → `~/Applications` +
  desktop entry, program → `~/.local/bin`, archive → `~/.local/opt/<name>` (GNU tar/unzip skip escaping paths), user
  scripts, pipx/npm/cargo. A ROOT script runs in a transient unit with StyNpilot's directories read-only and without
  CAP_SYS_ADMIN/CAP_SYS_PTRACE; the page says plainly that a root script cannot be undone or fully contained.
  A changed file → `foreign_install_file_changed`, nothing runs. Root copy deleted afterwards.
* Ledger `<state>/foreign-installs.json` (last 500): `software.installed-any` (GREEN, fenced-allowed read) and
  `software.uninstall-any` (GREEN, confirmed authority) which runs only the installer-recorded undo commands.
* `software.request-safe-installs` (YELLOW once, fixed grant book `safe_install`, target `strict-snaps`, batchable) then
  `software.install-safe` (GREEN, admit+act+record at the installer; classic → `safe_install_needs_approval`).
* Readiness rows `install_anything`, `safe_installs`. Power fence: `foreign_list`, `safe_install_profile` allowed reads.
* Tests: `tests/test_foreign_software.py` (12) and the HTTP E2E
  `test_install_anything_risk_explained_owner_decides_safe_ones_green_and_undo` (assess → request → page text → approve →
  install of the exact root copy → list → undo; StyNpilot-touching .deb refused; swapped file refused at install time;
  safe-installs grant → strict Snap GREEN, classic refused).
* Ryzen live qualification still needed: a real .deb/AppImage/script download (this workspace has no direct internet or
  apt sources), real `systemd-run --uid` user installs, snapd, pipx/npm/cargo, ClamAV if installed.

### Dev46 end-to-end evidence
- `tests/test_dev46_mcp_http.py`: official MCP client over Streamable HTTP → owner tools → BrokerClient → real
  BrokerService/Executor on a Unix socket: the assistant files three YELLOW grants, groups them, one simulated phone
  passkey approval applies all three, then GREEN `adapter.run` really executes (/usr/bin/echo), hardware and Flatpak
  use the live authority binding, out-of-grant/out-of-range calls are refused, readiness flips to ready, a pending
  planned restart fences use, and doctor/recover run against the real installer.

## Dev45 reliability and owner-authorized control (Claude branch `claude/dev45`, base `346f89f`)

Candidate package version `0.1.0~dev45`. Local evidence (Claude cloud workspace, Python 3.13, non-root, not the release authority): full suite 1355 passed, 121 skipped, 581 subtests passed, 6 failed, identical to the unmodified Dev44 baseline in the same workspace (1319 passed, 6 failed: three `test_lab_guest` and three `test_npm_dependencies` loopback/fetch fixtures that also fail on clean `346f89f` there). Two local builds with `SOURCE_DATE_EPOCH=1764460800` were byte-identical (534556 bytes); the Dev45 tests also pass against the extracted package's `usr/lib/stynpilot/lib`. The Ryzen release authority must still build, run the full suite and inspect the exact commit.

### Review 80bbdfc fixes and M7–M10 (second Dev45 round)

- **B1 (blocker, fixed):** every inference claim is now bound, in the same exclusive admission, to what it covers: plain text inference or one exact coding job ID, plus the boot ID (`inference-claim-binding.json`; claim file format unchanged). If the binding cannot be written the claim is removed before anything starts. `coding_run` refuses a job ID that is not the claim's bound job. Settlement of a coding claim requires native proof (`coding_state`) that the bound job stopped; an ID that never started is durably recorded as settled only at the exclusive finish (so a delayed start can never run). Nothing is force-stopped. Unbound legacy claims are refused by the GREEN paths and keep the owner passkey settlement. The owner service passes the coding job ID with the claim and never re-settles a claim whose relay failed to stop while that process lives.
- **B2 (blocker, fixed):** the runtime is no longer launched from an owner path. An owner-UID helper (ProtectHome=read-only, no network) streams only `bin/ollama` and `lib/ollama/**` of a named release folder; root extracts it with the portable-bundle unpacker into `/var/lib/stynpilot-runtimes/ollama/<tree sha256>/` (root-owned, read-only files, confined relative links). The owner approves the tree and program digests (file count and bytes shown). Start re-fingerprints that tree, launches only the exact fixed argv for it (`launch_allowed` checks the whole argv, including `UnsetEnvironment` for loader overrides), then requires the unit's MainPID executable to be that file; an unproven launch of ours is stopped.
- **S1 (fixed):** an already-running Ollama is accepted only when its executable is the approved root-held file; otherwise `local_ai_runtime_unmanaged_instance_running` (never adopted or stopped). Revoke says future starts are refused and a running service keeps running. The policy is device-wide; start requires the pilot workspace on the MCP side and the pause check in the installer.
- **S2 (fixed):** readiness rows are probe-based (system services and applications are actually queried; the lab row uses `tools_installed`), with new `coding_worker`, `browser_testing` and `npm_offline_install` rows backed by a root-side `worker_tools_status` re-verification of the pinned OpenCode and browser tools and the guest-confinement proof. Flatpak's symlinked `.desktop` exports resolve only inside the Flatpak export/app trees; other links and unreadable entries are counted in `omitted`.
- **DeckPlay npm blocker (fixed):** `plan_invalid` came from `plan.MAX_PACKAGES = 32` per apt step; Ubuntu's `npm` needs several hundred `node-*` packages. The limit is 512, each package still exact-version pinned and archive-hashed, and large dependency sets are listed compactly within the 72 stored summary lines. Refusals now return the fixed validator `reason`. The npm request can now be filed normally; offline `npm ci`, Playwright/Chromium and browser runs still need live verification.
- **M7 persistent Ollama:** the owner-service reconciler (every 30 s, backing off while busy) starts the approved runtime again when it is stopped after a reboot, crash or settlement, through the same installer checks.
- **M8 hardware inventory:** `hardware.inventory` (GREEN) reads sysfs/procfs only: temperatures, fans, PWM duty, USB devices (no serials), Bluetooth controllers and rfkill, sound cards, display connectors and modes, power supplies, and presence of OpenRGB/liquidctl/bluetoothctl/wpctl/kscreen-doctor. Changes stay undelegated.
- **M9 power (withdrawn from Dev45 after review R2):** planned restart/shutdown and cancel are not in this release: a one-time quiescence check is not an admission fence for a 1–60 minute countdown, and `shutdown -c` could cancel a schedule StyNpilot did not create. The work is preserved on branch `dev46/power-preserved` for Dev46 (durable exact schedule identity, fail-closed status, admission fence at every workload entry, no external-schedule cancel, restart reconciliation). Dev45 keeps only `power.status` (GREEN, read-only, fail-closed: an unreadable or unrecognized record is `unknown`).

### M1 — local inference settlement (P0)

Live Dev44 inference job `ab1aae…` completed its HTTP response but ended `local_ai_activity_unsettled`, keeping the durable claim that blocks KVM and other managed work. Two source-level causes, confirmed by reading the exact code and by regression tests (not yet by a live re-run):

1. `verify_idle` rejected when the unit's `memory.current` exceeded 1 GiB. `memory.current` includes reclaimable page cache charged while the GGUF file was read; it stays charged after the model runner exits (the live idle service shows about 2 GiB). The check now applies the same 1 GiB ceiling to `anon + shmem + file_mapped` from `memory.stat`, which still covers weights held or mapped by any process in the unit. The process proof is unchanged: exactly the server PID in `cgroup.procs`, no descendant or dying cgroups, sole loopback listener, no swap.
2. `inference_finish` ran the whole bounded wait under the installer's exclusive admission lock, and admission was non-blocking. Status reads during that window failed with `restore_admission_busy`, and an exclusive settlement could fail merely because a status read held the shared lock at that instant. Settlement is now two calls: `inference_idle_probe` (read-only, shared admission, up to 45 s, never clears or stops) and then `inference_finish` (exclusive, fresh two-sample re-check, then clear). Ordinary installer messages wait up to 15 s for admission (inference claim/finish 10 s, validate 3 s); approval and restore paths still refuse immediately.

Each check records typed, bounded evidence (`reason`, sample count, process and listener counts, resident, cached and swap bytes; no raw output) in the root-private `inference-settlement-evidence.json`. `inference_claim_status` returns it. New stable operations, reachable through the existing `stynpilot_invoke` without reconnecting: `local-ai.settlement-status` (GREEN, `health.read`) and `local-ai.settlement-verify` (GREEN, `workspace.propose`, pilot workspace required). Verify runs only when no local inference or coding job is active in the owner service, holds the same worker fence lease, and clears the exact retained claim only on positive evidence. It never stops or restarts Ollama. The owner passkey settlement (`commander_request_local_ai_settlement`) remains the path when the service really stays busy. `local_ai_status` now reports `settlement_error` and the next step.

### M3 — automatic and boot-time inference recovery (P0)

A new inference claim is bound to the kernel boot ID in the root-private sidecar `inference-claim-boot`; the claim file format is unchanged. A claim whose valid binding names a different boot is positively stale (a reboot ends the model runner, relays and coding units), so `inference_idle_probe` and `inference_finish` settle it without the idle proof and record outcome `previous_boot`. A claim without a valid binding (older builds, a failed sidecar write, unreadable boot ID) keeps the normal proof. Only the inference kind uses this; lab, service-change, archive and checkout claims are unchanged.

The owner service runs a reconciler (60 s, doubling to 30 min while the service stays busy) that applies the same positive-evidence settlement when no local inference or coding job is active there. The settlement-verify operation remains for an immediate re-check, and the owner passkey settlement for a service that really stays busy.

The HTTP proof `tests/test_dev45_mcp_http.py` starts the production `create_server` app under uvicorn and uses the official MCP Streamable HTTP client with a bearer token: tool catalog, `stynpilot_capabilities`, `stynpilot_invoke` for readiness and settlement, and 401 for an unauthenticated request. It falls back to a unix socket in the AF_UNIX-only release sandbox.

### M4 — installed application discovery (P1 foundation)

`software.discover-applications` (GREEN, `health.read`) lists installed desktop applications from the fixed XDG directories for Ubuntu packages, `/usr/local`, Flatpak (system and user), Snap and per-user installs, in XDG precedence (a user entry shadows a system one, including a hidden override). It runs no commands. Each entry has its id, display name, source, program basename only (never arguments or paths, which can carry tokens), hidden flag and categories. Files are read without following links and bounded; control characters are rejected. This is the discovery half of desktop application lifecycle; launch and close remain undelegated until owner-session consent and lock-state checks exist.

### M5 — system service inventory (P1, read-only)

`services.discover-system` and `services.system-status` (GREEN, `health.read`) report system (root) systemd services: load, active and sub state, startup state, restarts, memory and tasks, plus installed-but-not-loaded units. The owner service runs only fixed `systemctl --system list-units/list-unit-files/show` queries with a minimal environment and bounded output, parses them into enumerations and sanitized descriptions, and validates the unit name before `--`. Changes to system services stay undelegated (`system_service_changes` in the readiness inventory) until a separately reviewed privileged adapter exists. The live owner unit's sandbox has not been checked against these queries; a refusal returns `system_service_query_failed` or `system_service_query_unavailable`.

### M6 — managed Ollama runtime start (P0)

After the approved Dev44 settlement the transient Ollama unit is gone, and no operation could start it again. `local-ai.request-runtime` (YELLOW, passkey) files one decision for an exact executable: an absolute canonical path named `ollama`, a regular non-linked file owned by root or the owner, not group/world-writable, in directories not writable by others, outside `/tmp`, `/run`, `/dev` and outside the AI-writable project and relay folders. The installer hashes it (`local_ai_runtime_inspect`) and the phone page shows the path and SHA-256. Approval writes the root-private `local-ai-runtime.json` and starts the service. `local-ai.runtime-start` (GREEN, pilot workspace) later starts it within the same policy, for example after a reboot or settlement: it re-hashes the file, refuses while any managed claim is held or automation is paused, resets a failed transient unit, and asks the owner's user manager for the fixed transient `stynpilot-local-ollama.service` with `KillMode=control-group`, the exact readiness limits (7G/9G, no swap, 400% CPU, 128 tasks) and the six fixed `OLLAMA_*` settings, running `<executable> serve`. Start runs under exclusive admission. `local-ai.runtime-status` reports approval, byte integrity and unit state. `mode=revoke` removes the policy and leaves a running service alone. The readiness inventory now points a stopped service at the right next step. Starting is not readiness: callers still check `local-ai.readiness`. Not persistent across boot by itself (one GREEN start after reboot), and not yet exercised against a real systemd user manager.

### M2 — capability and readiness inventory (P2)

`stynpilot_readiness` and the stable operation `capabilities.readiness` (GREEN, `health.read`) return one row per capability with separate `supported`, `installed`, `authorized` (for the calling client), `ready`, a stable `blocked` code and a safe `next` step. Rows cover the runner, the automation switch, local inference (including a retained reservation), the KVM lab, signed Ubuntu packages, user services and workspace files/Git. Capabilities this build deliberately does not delegate (system services, desktop applications, GUI interaction, Flatpak, containers, general VMs, hardware controls, power) are listed as `supported: false` with the owner-controlled path instead of being silently absent. Each probe is a fixed existing installer read; a failing probe becomes that row's `probe_error` code and never hides the rest. No state changes and no raw output.

## Dev44 software management work branch

### Ryzen KVM qualification and follow-up

An installed disposable Ryzen guest completed the real KVM provisioning and nested claimed-path confinement check for `03ec1d99db20648ba5e13a624bbe362e89b8387c`. The signed Ubuntu virtualization helper was installed via the generic passkey-reviewed APT path. The installer recorded a qualification receipt tied to that package's confinement fingerprint. The host continues to run Dev43 and autonomous worker admission remains gated.

The follow-up requires a locked APT acknowledgement for manual and delegated installs. Recovery now checks exact reviewed package versions and journals the original failed request and snapshot before a recovery attempt. Fetch recovery uses an inherited launcher lease and exact systemd quiescence before reclaiming an abandoned reservation. The generic service adapter binds the unit sources and eligible lifecycle dependencies, checks startup effects separately and retains an activity claim until its exact helpers and the user unit's pending jobs are clear.

The publisher adapter can install signed gzip and supported Zstandard Linux archives into a content-addressed portable library. It validates the entry point and architecture, confines extraction to the library, fingerprints the installed tree, and retains previous bytes for rollback. `automation.request-pause` lets the owner pause new delegated package, artifact, service, download, lab and local AI work with one approved request. It preserves existing grants and requests cancellation of an active asynchronous npm download. Work already admitted to APT or systemd may settle safely.

### Native authorization and user service lifecycle

APT's guarded hook requests the current delegated authority only once the native package manager holds its frontend lock and presents the exact reviewed transaction. The installer records the rollback snapshot before any package changes. The Ubuntu recovery request can restore an interrupted transaction whose package database is clean and whose installed versions still match the reviewed plan. It requires a new owner passkey decision for the exact failed request and snapshot. Recovery preserves unrelated package state and requires native review if the outcome includes ambiguous changes.

The elevated APT path records the digest of each reviewed hook file and requires that the path be absent at the native install boundary. Rollback removes the newly created hook only when its bytes still match the reviewed archive. A later owner edit blocks recovery before package removal. The disposable Ryzen APT test exercised the actual Ubuntu virtualization helper and confirmed both cases.

`services.discover` and `services.status` inventory existing user systemd services and report native state. A single `services.request-profile` passkey decision authorizes a named group of service definitions and permitted actions for a bounded time. `services.change` supports start, stop, restart, startup enable/disable, and bounded CPU, memory and task configuration. It runs through the owner's user manager, checks the current definition and client authority again, refuses changes while a managed workload holds the device, and journals the result. A disposable Ryzen guest exercised those operations, grant persistence, suspension, resume and revocation against a real user systemd manager. System services, desktop application launch and boot restoration of the managed Ollama unit remain outside this adapter.

### Shared downloader on Ryzen

`libbpf1` is an optional runtime prerequisite for the confined network fetch feature. It must be installed separately through the signed Ubuntu package review/owner approval path if absent. The core StyNpilot package retains the Dev43 base Depends list so the existing release authority can enforce its unchanged dependency policy. A missing library or symbol causes the packet-filter admission check to refuse before any worker receives network authorization; offline/core operations remain available. Do not relax the native filter or package-upgrade checks.

The npm and Ubuntu image fetchers now wait for the installer to verify the exact transient unit, its address policy, and effective kernel ingress and egress filters. Only then can a blocked connection to a known live loopback listener count as a packet drop. The npm worker connects to pinned IPv4 registry addresses using hostname TLS without DNS, proxies, redirects or npm execution. It streams integrity-addressed content that the installer rehashes before publication.

A networked disposable Ubuntu guest on Ryzen used the real systemd filters to publish an npm dependency plan, install and rehash the pinned OpenCode and browser bundles, and fetch and verify the Ubuntu 26.04 KVM image against the official signed manifest. A separate offline disposable guest exercised the native APT install and removal guard with signed Ubuntu package data. These checks leave the installed StyNpilot version and host package database unchanged. The remaining acceptance work includes testing offline npm installation, live host KVM provisioning, and exact packaged runtime qualification.

### Independent Ryzen handoff reconciliation

The exact checkpoint `0342ff56bc091905cc853e58456da4ef88d715a4` preserves the second Dev44 work session. It adds passkey-bound review of a narrow class of signed Ubuntu APT hooks, a dispatch confirmation from the owner service, an APT transaction hook that examines the locked package-manager plan, and a portable library for publisher-signed AppImages, Linux binaries, and GGUF models. The records and artifacts remain development work. The exact checkout requires independent review and disposable-guest verification before activation.

The private handoff recorded 67 isolated Ryzen tests. Production integration reuses the tested stream byte counting and bounded child-exit classification for npm plans, pinned npm tools, and guest images. The shared fetch lifecycle checks the exact systemd unit and cgroup before publication or release of a durable reservation. An uncertain reservation survives restart and requires positive resolution. The npm worker creates a private cache within its unit's bounded writable mount. The guest fetch cell connects to pinned IPv4 addresses with hostname TLS and rejects timeout-only confinement evidence. Effective cgroup filters, dynamic-user cache writes, manager faults and restart resolution still need verification together in a real transient unit.

The handoff's service-state classifier is retained in the authorized Ryzen diagnostics workspace. General service lifecycle integration, signed-source and hook policy qualification, interrupted package recovery, packaged KVM qualification, broader capability profiles, configuration, and the remaining source adapters are open.

The Ubuntu adapter previews catalog and package-name transactions using the complete APT change set. Installed prerequisites can satisfy a request without being added to its mutation set. The installer checks the source and every archive hash, reports protected package paths on the owner page, and binds approval to the inspected archive hashes. Packages that change authentication, boot or APT configuration route to native system package review. Packages that target StyNpilot enforcement are rejected. Batch installs keep the same checks. The native installer resolves its own current versions and asks for its own confirmation.

`software.request-profile` requests one passkey decision for a device and enrolled client. The routine Ubuntu profile allows packages with constrained contents and no installer actions. The owner can include updates that have a verified copy of the installed version for rollback. The installer resolves dependencies and verifies each archive, checks limits, prepares the existing rollback snapshot and atomically checks the profile revision before committing dispatch. `software.profile-status` and `software.profile-history` show the grant and recent transactions. `revoke` withdraws one grant and `suspend` blocks new routine transactions on the device. Work already committed to APT can settle. The existing rollback request accepts the software ID and rollback ID returned by a successful run. Removals and privileged package effects require separate review.

The KVM confinement check uses a signed Ubuntu cloud image and a verified `acl` package placed on read-only guest media. Ubuntu 26.04 supplies the required cloud-image keyring through `ubuntu-keyring`. A completed installer-managed KVM job records proof only for the exact confinement code and check packaged in the active build. The installer checks that proof at local worker enrollment and coding admission. The disposable source-based guest launcher can test a candidate before release and its evidence is separate from the installed service's proof.

The work branch covers Ubuntu packages. The remaining Dev44 work includes publisher enrollment and isolated adapters for non-APT sources, general removal and configuration, and profiles for additional capabilities. See the private master plan for live device evidence and release status.

## Current development

Dev23 Stage 2 is released as `0.1.0~dev24` at `3a7aaf2c0c8e71af442803abf9c660942318f0c6`. Independent release verification recorded reproducible builds, 915 passing tests, 95 skips and all 21 confinement checks passing. The package SHA-256 is `4d23df45c1216354cd96dff0b77ef55b2a5abe12548f206f78c84dd00ad97d10` (352,632 bytes).

Dev23 Stage 3 targets `0.1.0~dev25` on `codex/dev23-stage3-root-restore`, based on that release. The new YELLOW request recovers installer records from one complete verified root archive. The owner confirms the archive fingerprint, settings-preserving scope and security-state binding with an enrolled passkey. See the [installer restoration design](DEV23_STAGE3_ROOT_RESTORE.md).

ChatGPT independently reviews the exact candidate recorded in the private master plan. A booted disposable guest is the next integration boundary for systemd, owner-endpoint health and the full confinement probe together. Live restoration is outside the review procedure.

## Dev26 repository management review

The Dev26 candidate combines verified StyNpilot checkout and fetch, offline branch and commit operations, and a passkey-approved native work-branch push. Push binds the repository, local branch, exact commit, and expected remote head. A missing expected remote head is encoded as forty zeroes for branch creation. Native Git performs the update without force, and an independent transport verifies the resulting remote ref.

The transport needs a separate owner-provisioned GitHub credential with write access limited to the StyNpilot repository. Store it as the installer-owned mode-0600 file `repository-github-token` in the installer state directory. The workspace runner never receives it. The release signing credential stays separate.

After independent review and activation, prepare an exact GitHub revision with the live release authority, obtain its `checkout_bundle_sha256`, and consume it through `workspace_fetch_stynpilot`. Confirm the exact new local ref and compare the workspace HEAD before and after. Preserve occupied workspaces. The NIC-free packaged fixture tests the combined MCP workflow against a disposable HTTPS smart-Git origin and synthetic credential.

## Phone-based GitHub credential review

The Dev27 candidate adds `commander_request_stynpilot_credential_setup`. Its MCP arguments contain only the enrolled device and repository. The private approval page accepts the fine-grained token in a masked field and binds the entered value to the existing WebAuthn challenge. The authenticated broker writes the credential atomically to its protected installer state only after verifying that exact value and consuming the independent approval. The token is absent from tool arguments, request records, status and backup payloads.

Provision a GitHub fine-grained token for only the StyNpilot repository with Contents read and write. A saved credential means local provisioning succeeded. A separately approved work-branch push verifies real repository access after activation. The transport now sets `LimitCORE=0` and requests a stop on timeout. Treat a lost push response as uncertain and inspect the remote ref before repeating the operation.

## Full-history intake review

Dev27 is active. The archive review adds read-only HTTPS intake for an exact broker-admitted GitHub, GitLab, or Forgejo repository. It verifies the pinned branch and tag inventory and default HEAD before and after fetching into a fresh bare repository. It verifies full object integrity with strict Git fsck and publishes the bundle and independently bound receipt in a single no-replace rename after syncing both files. Restoring the receipt creates an isolated bare comparison repository with the verified default branch. The archive covers Git objects reachable from the advertised branches and tags. Hidden or deleted refs, submodule repositories, Git LFS contents, and other forge assets require separate preservation.

Before adding a live MCP route, run this worker in a broker-managed transient unit with private storage, an aggregate allocation limit, and a full deadline. Enroll each exact source independently and pass its read credential through the unit. The review tests use synthetic repositories and verify the local Git fetch and archive path. Packaged HTTPS and live provider acceptance remain open.

The Dev28 review adds read-only MCP access to existing imported archives. An owner uses `stynpilot archive-adopt` with the approved manifest digest, bundle digest and enrolled client name. Adoption reconstructs an isolated bare repository offline, reserves capacity before staging, and atomically publishes the verified files and client grant. It does not run Git hooks, select a development baseline, update a worktree, contact a remote or accept archive paths from MCP. Startup reconciles an interrupted adoption before opening the MCP listener. An unavailable archive store does not prevent the rest of the owner service from starting.

The authenticated client can list its archives, page refs and commit links, inspect a commit tree, read small text files, and compare two commit trees when it has access to both archives. This mode covers inspection. The separate remote intake worker still requires provider authorization and an approved broker route. Test the package with `tools/dev/restore-media.sh PACKAGE --archive-mcp-case` and require `STYNPILOT_PACKAGED_ARCHIVE_MCP_OK` and `FIXTURE_EXIT=0` from the disposable guest.

The private-history follow-up applies the existing secret-name policy to historical paths and redacts recognized credentials in the entire returned text. Contents of the original blob and bundle stay byte-identical. Protected paths are withheld from tree and comparison output. Redaction is heuristic, and private-archive grants remain an explicit owner decision. The read routes recheck retained storage and refuse inspection if recovery is unresolved or the store is unsafe or exceeds capacity.

## Private repository authorization review

Dev29 adds passkey-approved, client-specific and expiring private repository grants. The GitLab adapter uses an owner browser device sign-in, exact configured provider and repository, a pinned dedicated project-only provider account, and `read_repository` scope. The installer verifies the provider application, account and scope before retaining a credential. It renews on demand and requires a new sign-in after an uncertain refresh. The phone can revoke a grant or suspend and resume private access through new approved requests. Secrets stay in installer state, outside MCP, logs and the workspace runner. Push uses its separately approved policy and credentials.

The broker must have an independently verified project-only GitLab account and a public device-flow application registered for `read_repository`. Their public identifiers and the exact HTTPS repository are set in the root-only `repository-authorization.json`. Without an enrolled source, the managed path refuses access. A GitLab grant pools no privileges across accounts. The repository readiness tool verifies native private Git read access without transmitting the credential or repository content to the client. The full private bundle transfer into the owner archive store is a separate remaining integration.

GitHub App installation credentials can be narrowed to one repository with Contents read-only. Forgejo's OAuth authorization follows the user account's full rights, so this build leaves it disabled. A repository-specific Forgejo provider grant still needs an approved credential lifecycle. No broad OAuth or PAT fallback is offered by the new path. Run `restore-media.sh PACKAGE --repository-auth-case` for the disposable GitLab HTTPS fixture, owner passkey and MCP test with archive regression checks.

The archive publication follow-up holds the installer permit lock across the receiver's final authority check and atomic rename. Cancellation and authorization withdrawal invalidate the permit under the same lock. A mutation that encounters an in-progress rename reports contention. If withdrawal wins, the receiver discards its staged archive. The full capture, object validation and disk synchronization precede this lock. Deterministic regressions cover cancellation and withdrawal after staging and contention during the rename.

## Milestones and versions

Dev40 (`0.1.0~dev40`) admits the original DeckPlay staging baseline (`test/staging-reporting` `0e88fe31…`, tree `258270a9…`, 420 entries). Reviewed pins now apply to a fixed set of reviewed trees instead of one, so a byte-identical file reviewed for the original tree is admitted in the staging tree too, and in no other tree. Content pins are keyed by (path, raw blob), so a path can have one reviewed blob per tree without one replacing another. Of the 103 content and 52 protected holds the live preview reported, all but 11 blobs were already exact pins; those 11 (57 findings) were reviewed by hand and contain no credential (workflow `id-token: write` permissions, the two known Supabase publishable keys, code, `process.env` lookups, run links, a branch-style workflow name). Snapshot policy `deckplay-clean-snapshot-v8`. The opt-in real-source tests cover both trees.

Dev40 also finishes secure DeckPlay publishing (`deckplay.request-publish` v1, YELLOW, passkey only) to the CANONICAL GitHub repository `bam5693/Deckplay-hq`. An AI that holds the DeckPlay workspace commits its reviewed change on a local branch named like the destination (`work/stynpilot-…` or `test/stynpilot-…`), then files one request with the approved checkout request ID, the branch, the exact work commit and tree, the expected remote tip, and an anchor branch. The plan and plan digest come from the stored checkout request, never from the caller; provenance (state done, source commit and tree, snapshot commit) comes only from the installer's own run record, never from the workspace's `.git`. After the owner's passkey, the installer exports the exact local branch, the owner-uid helper (no network) rebuilds the approved tree as one commit on the ORIGINAL DeckPlay parent, the installer refuses unless that tree and parent are exactly the approved ones, and pushes non-forced in the same systemd sandbox as StyNpilot pushes using a separate fine-grained token for that one repository (`deckplay.request-github-credential`, typed on the phone; never visible to an AI; a different file from StyNpilot's own GitHub token). CI, workflow and submodule changes, main, tags and deletes are refused; GitLab is refused as a DeckPlay publication destination (`deckplay_canonical_repository_is_github`), so there is one DeckPlay history; the GitLab transport stays available for mirroring and other projects. Merging stays the owner's decision on GitHub. A publication can also be one step of a batch; any failure after it starts is unverified and never replays.

Dev40 repository topology (GitHub canonical → GitLab mirror → Raspberry Pi mirror/backup): `repository.mirror-plan` (GREEN) fetches GitHub with full history inside the push sandbox and reports, per mirror, the refs it can create or fast-forward, those in sync, and those that DIVERGED (never forced; the owner decides, e.g. GitLab's independent recovery `main`). `repository.request-mirror-sync` (YELLOW, passkey, batchable) files exactly the planned refs, commits and destination old values; the sandbox re-fetches GitHub, refuses if anything moved, pushes each mirror atomically and non-forced (a pre-push hook checks the advertised old values, CI skipped on GitLab) and reads it back. GitLab uses the live-validated publisher slot (token on disk only during the run). `repository.request-mirror-destination` (YELLOW) registers the Pi's Forgejo repository URL with a phone-typed Forgejo token. No deletions ever.

Dev40 #6, shared task board: `board.request-enrollment` (YELLOW, passkey) asks for the calling AI's own identity and projects; the installer proves the owner's decision, the owner service applies it to its private board (idempotent replay of approved requests at start-up; never re-enables a revoked identity). The board now always exists (empty admits nobody), and `board.create/claim/progress/finish/withdraw/instruct/ack/list/summary` are stable operations with the same identity and scope rules as the `commander_task_*` tools.

Dev40 revision (independent review of `5518d9df`, all six findings accepted). B1: the mirror sandbox records each destination BEFORE its push is dispatched and marks it done only after the read-back; every answer carries that record, and the installer classifies only from it (no-change only when no push was dispatched; otherwise unknown, owner attention, batch step unverified and never replayed). B2: the Pi URL, token and a fresh generation are ONE root-private record replaced by one atomic rename; each run reads it once; sync approvals bind the generation, so a same-URL token replacement invalidates them; incomplete records fail closed. B3: each approved board enrollment applies at most once (receipt = request ID) and only if its owner decision time is newer than everything already decided for that identity, including console changes and revocations; start-up replay runs in decision order. S1: board enrollments are NOT batchable; each AI's enrollment is its own fingerprint approval (documentation corrected). S2: containment records the original values durably before any change; any failure after dispatch triggers the put-back, which must be proven on the real cgroup controls, else owner attention; a rollback can use the record after a crash. S3: the mirror approval page lists every ref with old and new commits (max 64 per sync) and states each mirror is updated directly from GitHub.

Dev43 second revision (review of `c18374e6`; two recovery issues and the lab; all six milestones kept):
1. **No time-based release anywhere.** The runner records `quiesced` durably per job (1 only after the backend proved the stop). Exclusion covers every job of the workspace not yet proven stopped, however old; unproven rows and settled ids are never pruned. The coding job id is chosen by the owner side and written into the board's claim hold BEFORE the installer is asked; a hold without an id means nothing was ever asked and is dropped. Holds are released only after the installer proves that exact job stopped. A lost reply, including `installer_unavailable`, is settled for that id; a never-started id is recorded as settled so it can never start later.
2. **Restricted durable cancellation and recovery.** The installer calls `coding_job_settle` and `coding_job_state` take exactly `{job_id}`, for coding jobs only. No client is named or checked, so recovery still works after the client is revoked, including for private DeckPlay jobs, and no privilege is restored; they return only state and `stopped`. `settle` cancels a live job, kills and stops an earlier installer's unit by its exact name, or records the id as never started. The coordinator's watcher and the dispatcher use only these calls. Proven again under systemd 255 (`tools/dev/claimed-paths-nspawn.sh`): a fresh JobRunner after a simulated installer restart still refuses writers, settles the exact id to a proven stop, and a settled id can never start.
3. **Installer-managed KVM lab, through the restricted MCP interface, with no terminal and no owner-home cache.**
   - Tools come from the new catalog entry `kvm-lab` (qemu-system-x86, qemu-utils, ovmf, genisoimage, ubuntu-cloudimage-keyring): one YELLOW approval, batchable, with the usual signed downloads, backup and rollback.
   - `dev-lab.guest-prepare` (GREEN, lab-enrolled client) fetches the fixed Ubuntu 26.04 cloud image through a confined unit (dynamic user, no AF_UNIX, IP egress only to cloud-images.ubuntu.com, no redirects, streamed to root, nothing written by the unit). Root checks the cloud-image signature over SHA256SUMS with gpgv and the distribution keyring, then the image digest, and publishes it root-owned under `/var/lib/stynpilot-lab-guest`. It is re-hashed at every launch.
   - `dev_lab_status` now reports `installer_guest_lab` (tools, verified image, KVM, disk, memory, next step) and `guest_scenarios_ready`.
   - `dev-lab.start` with scenario `guest_claimed_paths` builds two read-only ISOs from fixed text and the digest-verified source archive. It boots a fresh copy-on-write overlay under QEMU/KVM in a transient unit: dynamic user in the `kvm` group, `DevicePolicy=closed` with only `/dev/kvm`, `PrivateNetwork=yes` and `-nic none`, no home folders, bounded memory, tasks and time, and the overlay in the unit's own state directory. It reuses the lab's dispatch revocation, quiescence, evidence and recovery.
   - Inside the guest, cloud-init checks the disposable DMI marker, loopback-only networking, the commit and the archive digest, then runs the candidate's `tools/dev/claimed_paths_check.py` as root. The job passes only when `STYNPILOT_CLAIMED_PATHS_OK` appears and QEMU exits cleanly; the guest disk is deleted after proven quiescence.
   - After Dev43 is installed, the remaining steps are one owner fingerprint for `kvm-lab`, then GREEN `dev-lab.guest-prepare` and `dev-lab.start`.
   - Residual risk: if the Ubuntu cloud image lacks `acl`, the serial log says `STYNPILOT_GUEST_MISSING setfacl` and the check fails closed.

Dev43 revision (independent review of `92146644`, HOLD; all six points accepted, every milestone kept):
1. **Two-way workspace exclusion.** At admission, under the workspace lock: a coding job (`opencode-run`, delegated or not) never starts beside any job there that is not PROVEN stopped, and no writable job starts beside a coding job until that job is proven stopped (`workspace_busy_for_delegated_coding` / `workspace_busy_with_delegated_coding`). Read-only jobs are unaffected. Rows from the last two hours are checked (longer than any unit's RuntimeMaxSec plus stop), so an installer restart cannot hide a coding job.
2. **Proven stop.** `job_status` reports `stopped`: for systemd, the unit is inactive or failed with no pending job and its cgroup is empty or gone; locally, the process group is gone. A cancel writes `cancelled` BEFORE the kill, so the database state is never taken as proof. The coding coordinator keeps the relay, the inference claim and the board's claim hold until `stopped` is true.
3. **Claim holds.** Claiming a task for the local worker creates, in the same board transaction, a durable hold of its claims. New overlapping tasks and direct file changes (by anyone) are refused while it exists. Withdrawal, revocation, lease expiry and restarts do not touch it. It is released only after the job is proven stopped, after a definite start refusal (no job), or, when a start reply was lost, after the longest job lifetime. A failed cancel is retried on every pass. After a restart the dispatcher finds the holds in the board, cancels their jobs and settles each only when its job is proven stopped. A re-queued task is not claimed again while its old hold exists.
4. **Atomic check-and-write.** `workspace_write/edit/move/delete` run the claim check and the change inside `Board.guard`, which holds the board's lock; task creation, claiming and holds commit under the same lock, so nothing can be claimed between the check and the write. Any workspace-relative path is compared (a file with an unusual name inside a claimed folder is covered).
5. **Real-systemd proof.** `tools/dev/claimed_paths_check.py` runs the production JobRunner, SystemdBackend, owner-uid helper and unit properties as root under a real systemd and verifies from the host side. In a throwaway Ubuntu 24.04 container with systemd 255 as PID 1 (`tools/dev/claimed-paths-nspawn.sh`), it printed `STYNPILOT_CLAIMED_PATHS_OK`: claimed file and folder writable; unclaimed write, create, delete, mkdir, chmod and symlink refused with EROFS; renaming a claimed file out refused with EXDEV; the owner's home invisible; the host files changed only inside the claims; both admission orders refused; a cancelled-but-running unit still blocking; admission only after the stop is proven. The Ryzen KVM lab is only reachable from the owner's terminal: the installed MCP lab runs only `offline_normal` (Bubblewrap, no root or systemd). `tools/dev/claimed-paths-media.sh` builds the seed and payload for `tools/dev/guest.py --marker STYNPILOT_CLAIMED_PATHS_OK`. Until that KVM run is recorded, the owner should not approve `board.request-local-worker`; delegated jobs cannot run without that identity.
6. **The six workspace-only errors, investigated.** (a) Two `test_repo_archive` errors: this workspace's `/usr/local/bin/python3` (3.13.18, custom build) lacks `fcntl.F_ADD_SEALS`, although the kernel supports memfd seals. Ubuntu's `/usr/bin/python3` has it, which is why the Ryzen passed. `repo_intake` now uses the Linux ABI values when the names are missing and verifies the seals with `F_GET_SEALS`. (b) Four `test_repo_git` errors: with Git 2.43, a commit on the checked-out branch lists `HEAD` and the branch ref in one reference transaction, and the guard hook refused two entries ("ref updates aborted by hook"); the Ryzen's newer Git lists only the branch. The hook now accepts the HEAD line ONLY as the identical update of the same branch (same old and new commit), never alone; regression tests cover HEAD alone, a different HEAD update, another branch and a wrong old value. Both were genuine portability defects (an Ubuntu 24.04 host such as the Pi would have hit the Git one), not harmless. `scripts/check.sh` now runs with zero errors here.

Dev43 (`0.1.0~dev43`), on live Dev42 `979786cb`, one comprehensive candidate (branch `claude/dev43`):
- **Secure npm dependency setup** (`deps.fetch-npm/status/cancel` GREEN, `npm-ci-offline` recipe). The owner-uid helper snapshots `package.json`/`package-lock.json` fd-relative (no links, special files or other file systems). The lock policy accepts only registry.npmjs.org tarballs with sha512 integrity (no git/file/link, workspaces or `.npmrc`). A confined fetch unit (DynamicUser, AF_INET/AF_INET6 only, a live probe that requires EPERM and no AF_UNIX, IPAddressAllow only the registry's resolved addresses, a private /run with only the resolver file, a 1.5 GiB tmpfs cache) runs `npm cache add` and streams a tar back. Root extracts only expected cacache entries, re-verifies every sha512, and atomically publishes a plan named by the exact file bytes. The offline job binds that plan read-only; admission re-snapshots the files and refuses without a matching plan. One fetch at a time; disk preflight, byte caps, retention (6 plans), cancellation and a held state when a unit is not proven stopped.
- **OpenCode coding worker** (`local-ai.code` GREEN, `local-ai.request-opencode-install` YELLOW passkey). OpenCode 1.19.6 is installed by the installer from the pinned npm tarball (sha512) through the same fetch unit, kept root-owned under `/var/lib/stynpilot-tools`, re-hashed before every job and bound read-only. Each job gets a fresh per-job relay socket (owner side) that serves only `/v1/models` and `/v1/chat/completions` for the pinned model, with concurrency, request and byte budgets, and is cut on budget, revocation or job end; the job keeps `PrivateNetwork=yes` (AF_INET only for its own empty loopback). The launcher refuses project OpenCode configuration (`opencode.json`, `opencode.jsonc`, `.opencode`) and writes its own with shell and web tools denied. Requires the inference claim and proven containment.
- **Browser tests** (`browser.test`, `browser.screenshot` GREEN; `browser.request-install` YELLOW passkey; `browser_screenshot` tool returns the image). A StyNpilot harness (`browser_harness.mjs`) reads a strict JSON spec in the workspace (static folder or one `npm run` script; pages; steps click/fill/press/wait_for/expect_visible/expect_text/expect_title/expect_url/goto/screenshot; desktop 1366x768 and mobile 393x851 at 2.75x with touch). Paths must be same-site; every outside request is refused and recorded. It writes `stynpilot-browser-results/` (report.json with status, console and page errors, failed and blocked requests, step results; PNG screenshots, viewport-only above 1000 KiB). The browser tool is playwright-core 1.65.0 + @sparticuz/chromium 158.0.0 (both pinned sha512 from the npm registry, no install scripts), root-held and re-hashed file by file before every job. The unit keeps `PrivateNetwork=yes`, allows AF_UNIX/AF_INET/AF_INET6 and `IPAddressAllow=localhost` only, and answers denied system calls with EPERM instead of killing Chromium (`SystemCallErrorNumber=EPERM`; nothing more is allowed).
- **Task board drives local workers** (`board.request-local-worker` YELLOW passkey). The owner approves a fixed local identity `stynpilot-local-coder` (kind local, never able to assign). An assistant allowed to assign (ChatGPT) creates a `work` task for it with `path:` claims. The owner-side dispatcher claims it only when a coding job could start now, re-checks that the creator is still enrolled, active and sees the workspace, writes `stynpilot-tasks/<id>.md`, and starts the coding job under the creator's authority with the workspace read-only except exactly the claimed paths (owner-side `claimed_paths` check, re-checked under the workspace lock with no other job running; `BindReadOnlyPaths` for the workspace plus `BindPaths` per claim). Every model request needs the task still running under this lease and the creator still authorized. Progress renews the lease; withdraw/revoke cancels the job; timeouts and lost jobs get one bounded retry (`Board.release`, blocked after `MAX_ATTEMPTS`), failures finish with the job output tail. A restart cancels the old job and gives the task back. Direct file tools (`workspace_write/edit/move/delete`) refuse paths another identity's active task claims.
- Live Dev42 actions during development: containment request filed (`ebd72992…`, pending the owner's passkey); recovery drill passed for both sides (owner `owner-20261129-042009`, root `root-20261129-042008`, scratch only). `repository.mirror-plan` is DeckPlay-scoped and needs a client authorized for the `deckplay-hq` workspace (refused for Claude: `workspace_not_authorized`).
- **Post-install live acceptance (cannot run before install):** a real `deps.fetch-npm` + `npm-ci-offline`; `browser.request-install` + a desktop/mobile run in the real unit; `local-ai.request-opencode-install` + a real coding task (needs containment); local-worker enrollment and one delegated task end to end.

Dev42 (`0.1.0~dev42`), on live Dev41 `6bb7dd7a`, revised after the independent review of `d59245c3`:
- **Trusted live Ollama process evidence** (`local_ai_process_evidence`, installer GREEN, booleans only). The installer itself asks the owner's systemd user manager for the unit's MainPID and ExecStart path. The PID the owner service names must be that MainPID. Root then pins the process identity (start time from `/proc/<pid>/stat`, resolved executable equal to the ExecStart binary, all four uids, cgroup, comm). It reads that process's RUNNING environment and proves the only listener on 11435 (IPv4/IPv6, any address) is a 127.0.0.1 socket held by it. The full identity, the listener table and the process's own socket descriptors are re-read last and must be unchanged (PID replacement, another binary with the same comm, uid change and listener reassignment all fail). Any read failure fails closed. Readiness uses it only when the sandboxed owner service cannot see `/proc` environ; degraded evidence never passes.
- **npm dependency setup REMOVED from this revision** (review B1–B4). A correct version needs: dependency-file reads through the owner-uid helper (fd-relative, no symlinks or special files, deadline); per-plan caches published only after root verifies every expected sha512; offline-job admission re-validating the exact plan; byte quotas, disk preflight, retention, cancellation and an asynchronous job protocol; a fetch unit with no AF_UNIX, a private /run and only the resolver file; and live systemd acceptance. Planned as the first item of Dev43; the work is preserved at `d59245c3`.

Dev41 (`0.1.0~dev41`), on live Dev40 `abc0f989`, revised after the independent review of `b00a985b` (all six findings accepted):
- **Removed from this release:** the OpenCode coding worker (review B1/B3/S1) and the public-network `npm-ci` recipe (B2), as the review allows. The work is kept on GitHub branch `claude/dev42-opencode-wip`. Dev42 will bring them back only with an immutable root-held, digest-pinned OpenCode binary, proven config precedence, a private-loopback-only address family, a bounded relay lifecycle, and a fetch-only, registry-pinned dependency boundary. Standard jobs stay fully offline.
- **Local database tests** (`postgres-npm-test`, `postgres-pytest`, GREEN, no network): a throwaway socket-only PostgreSQL in the job's private /tmp. The unit has `PrivateNetwork=yes` and AF_UNIX only, and its /run is a private tmpfs, so the host's PostgreSQL socket is invisible. Everything is removed when the unit ends. Live acceptance (initdb/start/test/cleanup/cancel in the real unit) is the first post-install check.
- **Toolchain catalog** (batchable, one fingerprint): nodejs, postgresql, build-essential, python3-venv, sqlite3.
- **Readiness (review S2):** when the sandboxed owner service cannot read Ollama's process environment or socket owners, readiness still reports the unit's configured Environment and the single loopback listener, but marks `process_evidence` false. `resource_checks_passed` is then false and the error is `local_ai_process_evidence_unavailable`, so inference stays refused. Installer-side process evidence is planned for Dev42.

Dev40 #5 (historical), OpenCode worker: NOT in that candidate, deliberately. It needs (a) a way to install a pinned OpenCode binary, which is not an Ubuntu-archive package, and (b) a path from the network-less runner sandbox to local Ollama without opening host loopback (proposed: an owner-side relay on a bind-mounted unix socket that accepts only chat completions for the pinned model, live only during an approved job, plus a recipe whose OpenCode config denies shell and web tools). Both change trust boundaries and should be reviewed as a design first; see the private plan.

Dev40 batches catalog software installs. An AI can group its own pending catalog install requests (2–8) with `approvals.request-batch`; the owner approves once with the phone passkey. Each install keeps all of its single-request checks (exact catalog closure, signed-index downloads, simulation, verified backup, automatic restore) under its own request ID and rollback ledger entry, and the whole batch holds the installer's operation lock, as one install does. Installs never mix with runner steps in one batch. AI-named ("generic") packages stay single requests, because their approval page shows a download inspection a batch page would not repeat. A failed install that was restored from backup stops the batch and the same manifest can be re-approved to resume; an install whose state could not be proven back stops it for the owner and never replays.

Dev40 #4, Ollama containment: `local-ai.request-containment` v1 (YELLOW, passkey only) files ONE fixed change with no AI-chosen values. The installer, as the owner, asks the owner's own systemd user manager to `set-property` the fixed unit `stynpilot-local-ollama.service` to the readiness limits (MemoryHigh 7G, MemoryMax 9G, MemorySwapMax 0, CPUQuota 400%, TasksMax 128). This is applied live with no restart; the manager persists it in the owner's `user.control`, and root never writes in the home folder. The installer records the previous values first and then reads the unit's real cgroup controls. If any limit is not in force, it puts the old values back itself and reports `local_ai_containment_not_applied_restored`; if it cannot prove the put-back, it raises owner attention. The same operation with `rollback_request_id` restores exactly the values recorded by a completed containment run. It is refused while an inference or lab claim holds the computer. Live readiness before the change (2026-11-29): memory.max 9 GiB ok; memory.high unset, swap unlimited, CPU 600%, tasks 15841, and the probe stopped before the environment checks (`local_ai_containment_unverified`). Readiness now reports a fixed `unverified_stage` word, so the next live read shows which check could not be completed.

Dev40 stable capabilities: `dev-lab.status/prepare/start/jobs/job-status/cancel` (with the existing `dev-lab.evidence` and `dev-lab.request-enrollment`) and `local-ai.readiness/submit/status/cancel` are reachable through `stynpilot_invoke`, with the same permissions as the legacy tools, so ChatGPT can run and watch the offline KVM lab and local AI without reconnecting.

Dev39 (`0.1.0~dev39`, includes the reviewed Dev37 and Dev38 changes) adds batch approvals and integrates the four Codex prototypes unchanged (publisher guard, KVM launcher reuse, Ollama containment evidence, packaged task board; each cherry-picked with `-x` from its sanitized GitHub branch).

Batch approvals (`src/stynpilot/broker/batch.py`): an AI client groups 2–8 of its own pending runner requests with stable `approvals.request-batch` v1 (YELLOW). The owner then approves them all with ONE phone passkey on one consolidated page listing every step's own summary in order. The batch is an ordinary request whose payload lists each step's exact payload without its expiry, so its request ID fixes the manifest: steps, commits, destinations and limits cannot change afterwards, and nothing can be added later. Before the owner is asked, the installer validates every step exactly as if it had been filed alone (the MCP server files nothing if any step would be refused). It validates each step again just before it runs. Steps come from a fixed allowlist: pushes, repository grants, revocation, suspend and resume, archive shares, lab enrollment, workspace access and enrollment, runner setup. Credential entry and revocation, DeckPlay checkout, inference settlement, installs, upgrades, releases, passkey changes and nested batches are excluded. Only a passkey approves a batch, and one approval decides one batch request, once. Steps run in order and stop at the first failure. The root run database records each (manifest, step) before and after it runs. Filing the same manifest again (`resume_request_id`) and approving it once resumes without repeating finished steps; a step interrupted mid-run is never retried automatically and blocks the batch for the owner. Filing a batch atomically marks the requests it replaces `superseded`, so they can no longer be approved on their own. Archive-share and batch requests are now client-scoped: visible only to their filer, never merged across different shares.

Dev39 review fixes. Pushes, repository grant changes, lab enrollment, archive shares and batches are client-scoped requests: deduplicated per exact operation (four different pushes are four requests; the same push filed twice is one), never returning another client's receipt, and visible only to their filer and the owner. A started batch step counts as `failed` (may be approved again) only with proof that nothing changed: a well-formed result with `ok: false, changed_anything: false`, from the step itself; no action type or exception type is ever taken as proof (a repository revocation can persist before its share cleanup raises). Only refusals before a step is marked started, re-validation and the busy-computer check, keep a manifest resumable. Repository revocation saves the grant change before deleting the dead shares. Every other exception, ambiguous or malformed result, lost push reply (`git_push_outcome_unverified`) or crash leaves the step `unverified`. That stops the batch for the owner and permanently blocks that manifest from resuming; remaining work is filed as a new request after checking. A busy computer is detected before a push is marked started, so it stays resumable. Root restore merges archived batch-step evidence monotonically: missing rows are imported, an archived `running` becomes `unverified`, and live `done`/`unverified` rows are never weakened. A manifest with an earlier approval that started steps but left no run record never resumes. On a resume, the approval page says which steps already finished and how many remain. Grouping is limited in practice by the five-pending-request cap per assistant; the manifest schema allows eight.

Dev38 (`0.1.0~dev38`, includes Dev37) adds independently revocable, read-only sharing of one private archive with one other enrolled AI client. The capturing client files `repository.request-archive-share` (YELLOW: archive ID, recipient name, 1–30 days). The owner approves it with the phone passkey; Auth0-only approval is refused. The installer stores the share in `repository-authorization/archive-shares.json`, a separate root-private file that root backups never include, so a restored backup cannot revive a share. `archive_read` admits a recipient only for the exact manifest, sharer and repository, before expiry, and only while the sharer's own read grant is active: revoking, suspending or expiring the sharer's access ends every share of it. The recipient gets no grant, fetch or push of its own. It can list, inspect, read and compare the archive, each inspection rechecked through the installer, but checkout preview, snapshot export and further sharing stay with the capturing client. Either peer can end a share at once (`repository.archive-unshare`, GREEN); `repository.archive-shares` (GREEN) lists shares made or received. Builds without sharing ignore the file and keep the archive owner-only, so a downgrade fails closed. All three are stable v1 operations (no reconnect). Each share is bound to the exact request ID of the sharer's originating read grant, so a later fresh grant, re-authorization or credential rotation never revives it, and `repository_revoke` deletes the sharer's shares outright. Suspend and resume only pause shares. Globally revoking an AI client ends every share it made or received for good, and reinstatement ends them again first and stays refused if that cannot be confirmed. Every read re-checks the sharer's revocation before returning data and fails closed if the revocation list is unreadable. A damaged archive belonging to another client is skipped in listings, while its owner still sees the integrity refusal.

Dev37 (`0.1.0~dev37`) clears the remaining 112 DeckPlay content holds without weakening the scanner. Each of the 899 individual findings (558 random-string, 330 secret-assignment, 7 url-password, 4 bearer) in the pinned tree (`aaec79d0…`, 399 entries) was classified by hand. None is a credential. They are code expressions and environment lookups, synthetic fixtures and placeholder URLs, embedded PNG test images, a lockfile integrity hash, links and paths, environment-variable names, and Supabase publishable browser keys. `src/stynpilot/deckplay_reviewed_content.py` pins each blob by path, raw bytes and the scanner's exact finding counts, for that tree only; any byte, path, tree or scanner change refuses the file again. The snapshot policy is now `deckplay-clean-snapshot-v7`, so earlier preview plans no longer match. `STYNPILOT_DECKPLAY_SOURCE` (a Git directory holding the pinned commit) enables an acceptance test that reviews the real tree: 112 sensitive holds before, zero after.

Dev36 (`0.1.0~dev36`) fixes the credential approval page. GitLab.com now issues routable access tokens with dot-separated trailers (`glpat-<body>.01.<crc>`). The Dev35 page refused them before the passkey prompt and printed the refusal below the buttons, where an Android keyboard hides it, so the button appeared to do nothing. The installer's check had the same limit. One pattern in `broker/gitlab_service.py` (`TOKEN_PATTERN`, maximum 320 characters) now serves the installer and the page; the GitHub pattern is shared the same way from `broker/repo_push.py`. Redaction covers the whole routable token. The status line sits above the buttons and scrolls into view; empty, malformed, cancelled, insecure-context and refused attempts each say what happened and whether anything was sent; a page whose script never ran says so. The passkey still signs the SHA-256 of the exact token bound to the decision nonce, the token still travels only in the one same-origin POST, and Auth0-only approval is still refused for credential requests.

Dev36 also fixes `repository.deckplay-credential-status`, which sent an extra `client` argument that the installer refuses (`repository_grant_invalid`). It now sends exactly `{"purpose"}` and stays a write-scoped, audited call. `tests/test_runner_tools.py` passes the stable-dispatch arguments to the real installer handler for both slots.

`tests/test_approval_page_browser.py` drives the rendered page in headless Chrome (Pixel 7 emulation, taps) with a CDP virtual passkey against the real `build_app`, `ApprovalFlow` and request store, verifying signatures with the production WebAuthn and nonce code. It covers routable and classic tokens, empty and malformed input, cancellation and retry on the same page, a relay swapping the token after the fingerprint, a phone that skips user verification, provider failure with a redacted status, deny without a token, and a page whose script did not load. It is skipped without Playwright and a Chrome/Chromium binary (`STYNPILOT_TEST_BROWSER` selects one). Seven of its nine cases fail against the Dev35 page.

Dev35 adds passkey-bound setup, replacement and revocation for the separate DeckPlay GitLab intake and publisher slots. The installer checks the issued token's identity, exact scope, expiry and sole direct GitLab project association, then probes Git in the confined native transport. The phone form submits the exact secret bound to the passkey proof. MCP proposals and status contain no token. The service account scope cannot renew itself. Rotate in GitLab and independently approve the replacement. Local rotation and removal invalidate corresponding privileges before attempting the previous token's provider revocation. GitLab self-revocation failure is reported separately. The publisher slot has no push entry point in this stage.

After approval of an intake credential, approve a separate read/fetch access grant for the requesting assistant and alias `deckplay-gitlab`. Its existing private archive operations use the exact approved project. Legacy GitLab OAuth profiles remain available. Verify the NIC-free guest with `restore-media.sh PACKAGE --repository-auth-case` before release.

Dev34 consolidates the private repository and DeckPlay safeguards. The final checkout scan uses the approved tree and path with all existing blob, path and scanner checks. The owner sees the persistent package floor on the approval screen before a private checkout, a nonempty private workspace grant or private repository authorization. A root-owned installer drop-in outside package ownership checks the installed version before startup. Its first activation is separate from installing the candidate, preserving ordinary failed-upgrade recovery until the owner approves private access.

The owner service initializes a private archive revocation directory containing only revocation state. Global revocation and final archive publication hold the same directory lock. The owner-side receiver sees only this dedicated read-only bind and the existing job permit. When revocation wins, staged data cannot be published. When an authorized publication holds the lock, the revocation reports contention and can be retried. Managed restoration of the legacy owner file cannot revive an entry retained in the archive authority. The packaged guest reproduces the active GitLab capture checks with a synthetic provider.

Build the Dev34 candidate and use `restore-media.sh PACKAGE --deckplay-checkout-case` with `STYNPILOT_DEV30_BASELINE` pointing to the verified Dev30 package to exercise an actual older binary startup after checkout. Use `--repository-auth-case` for authenticated receipt, Git transport, global revocation, and renewal. A real GitLab account with direct read membership in the one approved project and its public device-flow application remain deployment prerequisites.

Dev32 is live at source `34f55d929109611ca86dd17d4f2a306a54c2302e`. The next candidate consolidates exact DeckPlay scanner admissions, private workspace authority, and offline ancestry-preserving publication staging. The checkout scanner classifies specific reviewed tracked-file references by source tree, path, blob SHA-256, and expected finding count. All other findings remain subject to the scanner. Offline Git fixtures cover a non-forced fast-forward without changing the main branch. Remote publishing still needs a repository-scoped credential and separate approval.

The installer stores private DeckPlay clients outside the backup members and the legacy runner database. It clears the old grant rows at startup and leaves existing files and workspace enrollment in place. Legacy access needs a new passkey approval. Each checkout or permission change is bound to the current policy revision. An explicit empty access list denies all assistants until the owner approves a replacement. Verify the exact installed candidate in the DeckPlay checkout guest, including a restart after replaying a legacy grant row.

Dev30 adds an owner-passkey-approved offline checkout from an existing DeckPlay archive to the fixed empty workspace. The approval binds source, checkout tree, scanner result and expiry. The approved worker publishes a one-commit Git history with the exact reviewed tree and returns the source and snapshot commit IDs. The original history remains private. The installer keeps recovery excluded until the helper's entire cgroup is quiescent and its private staging is cleaned. A refused or interrupted pre-publication checkout leaves the existing workspace intact. Run `restore-media.sh PACKAGE --deckplay-checkout-case` for packaged acceptance.

To ship reviewed work later, apply a reviewed delta from the local snapshot to a fresh branch based on the exact archived source commit or a separately approved successor. Verify the resulting tree, ancestry and tests, and use the separate repository-specific push authorization. Keep the one-commit snapshot and original archive as provenance.

| Milestone | Scope | Debian package |
| --- | --- | --- |
| Dev22 | Encrypted backup vaults, verification and drills | `0.1.0~dev22` |
| Dev23 Stage 1 | Retention policy and periodic verification | `0.1.0~dev23` |
| Dev23 Stage 2 | Secure key rotation | `0.1.0~dev24` released |
| Dev23 Stage 3 | Installer-side restoration and development lab | `0.1.0~dev25` released |
| Repository management | StyNpilot checkout, fetch and guarded native push | `0.1.0~dev26` released |
| GitHub credential setup | Phone entry and transport hardening | `0.1.0~dev27` released |
| Repository archives | Scoped archive inspection and adoption | `0.1.0~dev28` candidate |
| Private repository authorization | Phone passkey grant and guided GitLab read authorization | `0.1.0~dev29` candidate |
| DeckPlay checkout | Phone-approved history-isolated working snapshot | `0.1.0~dev30` candidate |
| Dev23 Stage 4 | Owner-side restoration | Following unused increment |

Dev24 off-machine backup and Dev25 repository management are milestone labels. Every separately published package consumes a version increment.

## Test evidence

The released Stage 2 baseline is 830 passed / 92 skipped in the unprivileged pytest profile and 915 passed / 95 skipped in the disposable release profile. The private review record ties each Stage 3 suite result to an exact Git commit.

Run `./scripts/check.sh` for the full offline unittest entry point. The normal pytest comparison uses the following command. Record the executing UID and environment. Root-only cases skip under an unprivileged user.

```sh
PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests --ignore=tests/test_g7.py --ignore=tests/test_compat_check.py
```

The disposable release profile runs the **entire** tests directory, including the two files excluded above. It uses the pinned wheel from `packaging/vendor.lock`, a nonprivileged fixture UID, the release syscall and address-family restrictions, private temporary storage and offline execution. The historical `tools/diagnostics/emulate_release_test_phase.sh` expects a prepared throwaway guest and replaces scratch directories. Use the private handoff for the exact candidate, commands, environment and counts. The release authority separately records its own reproducible builds, tests and package inspection.

## Continuity

[AGENTS.md](../AGENTS.md) contains the standing coding, review and release instructions. The authorized private master plan contains deployment evidence, operational constraints, the approved restoration architecture and the deferred tracker. Preserve all backup generations, recovery material and worktrees.

Open follow-ups include controlled key retirement after external recovery, safe automatic owner pruning, confinement-version reporting, fresh backup verification and independent published-asset verification. The restore stages retain owner/root separation, exact scoped approval, durable replay protection and a verified rollback path. Related design references are [backup vaults](DEV22_BACKUPS.md), [retention](DEV23_STAGE1_RETENTION_AND_VERIFICATION.md) and [release authority](DEV16_RELEASE_AUTHORITY.md).
