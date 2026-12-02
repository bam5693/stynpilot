# Dev54: a dependable shared development environment

Dev54 finishes the Priority 1 items that only a release can change. Every existing operation, permission and approval
is unchanged.

## 1. Task board enrollments apply when approved (bug fix)

The owner service created its approval flow with an after-approval step that applies approved `board_enroll`
requests. A few lines later the owner-vault step **replaced** that step (`flow.after_run = ...`). Approved enrollments
were therefore stored but only applied on the next service start, when `apply_board_enrollments` replays the request
store. Assistants kept getting `unknown_or_revoked` even though the receipt said `done`.

`_chain_after_run` now runs both steps in order. Each step sees the previous result, and a failed step stops the
chain. Enrollments approved while Dev53 was running are applied by the start-up replay when Dev54 installs, so nobody
has to approve again.

Regression: `tests/test_service.py::test_an_approved_board_enrollment_applies_right_away_not_only_after_a_restart`.
It fails on Dev53.

## 2. Live runner view: `runner.slots` (GREEN, read-only)

`stynpilot_read(operation="runner.slots")` shows every running job:

- the assistant that started it, the workspace (a private checkout is shown as `private checkout`) and the recipe;
- the start time, elapsed seconds and time limit;
- reserved memory and CPU quota, plus live memory and CPU seconds from the job's cgroup;
- the board task(s) that assistant is working on: title, project, progress and role.

It also shows:

- queued jobs from every assistant;
- assistants with a running board task but no job;
- current blockers: self-test gate or recovery hold, the admission blocker, paused delegated automation and a pending
  planned restart;
- machine capacity.

It never shows arguments, output or file paths. The installer now records the starting client in `jobs.client`
(additive column; older rows are NULL and show as "started before Dev54").

## 3. Structured test results: `job.results` (GREEN, read-only)

This reads a finished job's state, exit code and the last 64 KiB of its redacted output. It returns one record: tool
(pytest, unittest, node test/TAP, cargo), passed, failed, skipped, errors, subtests, duration and up to 50 failing test
ids.

The record is **never** `ok` when:

- the exit code is non-zero;
- the job timed out, was cancelled, is lost or is still running;
- no tests ran;
- the output is unrecognized.

## 4. Five tools for assistants that verified the front door

`COMPACT_KINDS` in `server/app.py` lists the client kinds that see only `stynpilot_capabilities`, `stynpilot_read`,
`stynpilot_invoke`, `computer_health` and `stynpilot_readiness` in `tools/list`. Dev54 ships it as `{"claude"}`.
Claude verified a read, a diagnostics read, a GREEN write/read/delete and a YELLOW request through
`stynpilot_invoke` on the live Dev53.

ChatGPT and Codex keep the full list until each confirms the same checks. Adding them is then a one-line change.
Hidden tools stay registered and callable by name, so cached tool lists keep working, and every one stays an
operation.

## 5. Private checkout prerequisites (no code change)

`workspace_checkout_stynpilot independent=true` needs both of these, each one owner passkey tap per assistant:

- the assistant's own approved folder (`commander_request_workspace_authorization name=stynpilot-dev-self`);
- lab enrollment (`commander_request_dev_lab_enrollment`).

The bundle is the verified release build's `checkout_bundle_sha256` from `stynpilot_release_status`.
