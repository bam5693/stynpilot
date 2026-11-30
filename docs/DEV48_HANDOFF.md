# Dev48 running handoff (any assistant can continue from here)

Read this file and `docs/HANDOFF.md` and the top of `MASTER_PLAN.md` (GitLab `knowledge/master`). No conversation history
is needed. Update the "Checkpoint log" at the bottom after every milestone, and add a MASTER_PLAN entry.

## Where things stand

| Item | Value |
| --- | --- |
| Installed on Ryzen | Dev47 `0.1.0~dev47`, tag `v0.1.0-dev47` = `31610b8` (branch `work/dev47-browser-report-fix`); 1409 passed, 0 failed; selftest 22/22 |
| Dev48 branch | GitHub `claude/dev48`, based on `31610b8` |
| Package version for the next release | `0.1.0~dev48` (not yet bumped in `pyproject.toml` / `src/stynpilot/__init__.py`; bump in the release commit) |
| Owner rules | GREEN automatic within scope; YELLOW = exact-action phone passkey with risks + safer alternative; BLACK never (no safeguard bypass, no unrestricted root/shell/sudo/Docker for workers, no credential exposure). $0, no paid CI, minimal owner interaction, no terminal for the owner |

## Most important dependency: recover the hardened Dev46 source (do not rebuild it)

ChatGPT's hardened Dev46 tree exists only as untracked files in the Ryzen workspace at
`review_inputs/dev46/reconstructed` (about 70 files: Claude's a776fcc + 692b107 + d7f8729 deltas plus ChatGPT's review
fixes). Claude's own originals are in GitLab `knowledge/master` `reference/dev46/` as split xz/base64 patches (reading them
through the connector costs ~60k tokens; the Ryzen copy is the better source).

**Next step (ChatGPT, GREEN, no owner action):** publish that tree to a shared repository, preferably as a git branch:
1. In the Ryzen workspace: `git switch -c work/dev46-reconstructed 31610b8`, copy the reconstructed files over the tree
   (keep `python_fetch_alternate.py` out of `src/`), commit in a few focused commits, then use the existing passkey-approved
   native branch push (new branch, no force). If a push approval is not wanted, commit a `git format-patch 31610b8..` series
   to GitLab `knowledge/master` under `reference/dev46/reconstructed/` with SHA-256 of every file.
2. Record: exact commit(s), files, which tests pass on Ryzen, and which Dev46 milestones each file belongs to.
3. Then merge `claude/dev48` (small) into it or rebase it on top; browser/harness files from Dev47/48 win over any older copy.

What that tree already contains (from the Dev46 handoffs; verify against the files):
M7 batch grants (several grants, one passkey), approvals inventory/withdraw (`approvals.pending`, `approvals.withdraw`),
M8 reusable command adapters (definition + program digest pinned, no shell), M9 Docker/Compose with escape validation,
M10 libvirt session VMs, M11 Wake-on-LAN + supervised auto-restoring fans/pumps, M12 screen view + keyboard/mouse in a
visible time-limited session, M13 toolchains (npm via verified plan cache; Python fetch worker, receiver, root-held cache,
offline recipe), M14 recurring tasks + `system.doctor` + `system.recover`, M15 universal installer (`software.assess`,
`software.request-install-any`, risks/undo/safer alternatives, foreign install journal and owner recovery acknowledgement).
Open review concerns on M15 are in MASTER_PLAN ("M15 preliminary review concerns") and must be closed, not removed.

## Dev48 Priority 1: autonomous AI workforce: what exists and what to build

Existing, working code (Dev43–Dev47):
- `src/stynpilot/board.py`: shared task board. Identities per verified OAuth client, exact claims (`path:`, `branch:`, ...),
  fenced leases, withdraw = cancel signal (`lease_lost`), review tasks (author cannot review own work, max 3 rounds,
  verdicts advisory only), audit events, per-identity rate/open-task caps. Persistent (SQLite) = restart-safe queue.
- `src/stynpilot/server/local_workers.py`: `Dispatcher` turns board tasks for `stynpilot-local-coder` into OpenCode jobs
  (claim + claim hold in one transaction, writable only the claimed paths, cancel retried until proven stopped, durable
  claim holds settled after restart). This covers progress tracking, cancellation and restart recovery for the coder.
- `src/stynpilot/opencode_worker.py`, `broker/ollama_runtime.py`, `local_ai*.py`, `inference_*.py`: confined Ollama
  (`MemoryHigh=7G MemoryMax=9G`, no swap, `CPUQuota=400%`, 1 model, 1 parallel request, 4096 context, no cloud), model
  pin `qwen2.5-coder:7b` (manifest SHA-256 in `local_ai.py`), boot-bound inference claims, reconciler restarts the
  approved runtime, owner settlement as last resort. Fits Ryzen 7900X + 16 GB, no GPU (7B Q4 about 5 GB resident).
- Browser, npm-offline, pytest, cargo, postgres recipes in `runner.py` for automatic testing.

To build, in order (each a separate commit + tests + MASTER_PLAN entry):
1. **Worker roles.** Add board task `role` (`code`, `debug`, `test`, `security-review`), validated enum, stored column with
   additive migration (default `code`). Map role → fixed prompt preamble file shipped in the package and → allowed recipes
   (test role: only runner test recipes, no writes; security-review: read-only workspace, output a report file in the
   claimed path). Same identity `stynpilot-local-coder`; nothing gets broader authority than today's coder.
2. **Automatic test + review chain.** When the dispatcher finishes a `code` task successfully, it creates (as the
   coordinator identity, not the worker) one `test` task (runs the project's declared test recipe from a new optional
   `.stynpilot/tests.json` with fixed recipe ids only) and one review task assigned to a different identity (ChatGPT or
   Claude, round-robin among enrolled reviewers). Verdicts stay advisory; the owner still approves merges/releases.
3. **Automatic delegation.** Tasks created without an assignee get routed by a pure function
   (`board.route(task, identities, load)`): local worker for bounded `path:` code/test tasks when local AI is ready and
   idle, otherwise the least-loaded enrolled cloud assistant allowed in that project. Record the routing reason in the
   task's audit event. Never route a task to its own author for review.
4. **Shared persistent memory.** Per-project notes on the board (`notes` table: project, key, text ≤ 4 KB, author,
   updated); GREEN read/write for enrolled identities in that project; untrusted text, never instructions; secret-name
   redaction reused from `redact.py`; size and count caps. Handoffs = a note with key `handoff`.
5. **Resource scheduling for 16 GB / no GPU.** Keep one local model loaded. Add an admission check that refuses a new
   local job when `MemAvailable` < 6 GiB or another heavy job (browser, KVM lab, postgres) holds the device; report the
   reason in `capabilities.readiness`. Do not raise the Ollama limits without owner discussion (MASTER_PLAN note: workload
   profiles are a future design, not authorization to weaken limits).
6. **Free model catalogue.** Owner YELLOW approval per model digest (existing runtime/model pin flow). Candidates that fit
   CPU-only 16 GB: `qwen2.5-coder:7b` (current), a 3B model for fast triage. Larger models wait for the GPU.

## Dev48 Priority 2: desktop and hardware automation

Most of this is in the reconstructed Dev46 tree (M8–M15 above). After it is published: requalify on Ryzen in this order,
each with a disposable or reversible check first: screen/keyboard/mouse (visible, time-limited session, owner-session lock
check), software install/update/rollback (M15 + existing APT profile and rollback), fans/temperatures (supervised,
auto-restore on failure), RGB via OpenRGB (GREEN, reversible), Bluetooth/USB inventory (read-only exists in
`hardware_inventory.py`; changes YELLOW), Docker/Compose and VMs (M9/M10), power + Wake-on-LAN (Dev45 R2 power-fence
design is preserved on branch `dev46/power-preserved` on Ryzen: durable schedule identity, admission fence, never cancel a
schedule StyNpilot did not create), health monitoring (`system.doctor`, readiness, inventory). New in Dev48 and not in
Dev46: KDE Connect (read-only device list first), Steam/Proton (discover via `software.discover-applications`, launch
needs the desktop-launch consent path from M12).

## Checkpoint log

| When (UTC-6) | Branch / commit | What | Tests | Next step |
| --- | --- | --- | --- | --- |
| 2026-11-30 | `claude/dev48` `123dc15` | Stale browser report fixed: every run replaces `stynpilot-browser-results/` first and always writes its own `report.json` (refused spec/config/filter/missing argument used to leave the previous `ok:true` report) | `tests/test_dev46_1_browser.py` + `tests/test_browser_testing.py` 25 passed (Claude workspace) | ChatGPT publishes the reconstructed Dev46 tree (see above); then workforce step 1 (worker roles) |
| 2026-11-30 | `claude/dev48` `5d6ffdf` | Workforce step 1 done: board task `role` (code/debug/test/security-review), additive migration, role validated (`bad_role`), shown in views, `commander_task_create(role=...)`; dispatcher puts fixed `ROLE_GUIDANCE` at the top of the task file, writable paths unchanged | Full suite (Claude workspace, root): 1412 passed, 47 failed, 92 skipped; the 47 are the same root/loopback environment failures as Dev47, no new failures | Workforce step 2: automatic test + cross-assistant review chain when a local `code` task finishes (see Priority 1 list) |
| 2026-11-30 | `claude/dev48` `f41d900` | Workforce step 5 done: `local_workers.host_memory_ok` / `read_host_memory_ok` (MemAvailable >= 4 GiB, fail closed) gate the production dispatcher's `can_start` in `runner_tools.py`; not yet reported in `capabilities.readiness` (follow-up: add a `local_worker_memory` reason) | `test_local_workers.py` + `test_board.py` 75 passed; `test_runner_tools.py` + `test_repo_mirror.py` 65 passed | Workforce step 2 (test + review chain), then steps 3, 4, 6 |
| 2026-11-30 | `claude/dev48` `7340f70` | Workforce step 4 done: board `notes` table (project, key, text, author, updated), `Board.note_put` / `Board.notes`, MCP `commander_note_write` / `commander_note_read` (read-only annotation), caps 4000 chars / 64 notes, redacted, untrusted, audited. Not yet exposed as `stynpilot_invoke` operations (follow-up: add to the dict returned by `board.register` and the capabilities operation list) | Full suite (Claude workspace, root): 1415 passed, 47 failed (same environment set as Dev47, zero new), 92 skipped | Workforce step 2 (test + review chain) |
| 2026-11-30 | `claude/dev48` `6451115` | Workforce step 3 done: `Board.create(assignee='auto')` -> `Board._route` (local worker for path-only tasks when `Board.local_ready()` is true, else least-loaded other assistant; never creator; skips full queues; `no_assistant_available`); production sets `task_board.local_ready = can_start` in `runner_tools.py`; reason in `routed` + audit event | `test_board.py` + `test_local_workers.py` + `test_runner_tools.py` 128 passed | Workforce step 2 (test + review chain after a finished local code task) |
| 2026-11-30 | `claude/dev48` `c8b4316` | RELEASE CANDIDATE 0.1.0~dev48 (version bump + HANDOFF.md). Contains stale-report fix, roles, routing, notes, memory admission | Full suite 1418 passed / 47 env failures (zero new) / 92 skipped; builds byte-identical, SHA-256 fd810e40...f45bc, 553856 bytes | ChatGPT: independent review + Ryzen authority build; then workforce step 2: in `Dispatcher` finish path, after a `code`-role task finishes done, create (as the coordinator identity) a `test`-role task for the local worker on the same paths and a `review` task for a different cloud assistant (`Board.create(kind='review', parent_task_id=..., ref='commit:<sha>')` once the change is committed); add tests in `tests/test_local_workers.py` |
