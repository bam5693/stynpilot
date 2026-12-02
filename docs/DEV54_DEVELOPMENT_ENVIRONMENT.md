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

`stynpilot_read(operation="runner.slots")` shows the running jobs. **Who sees what** (changed after ChatGPT's review):

- An active, enrolled board identity sees full detail only for jobs and queue entries in workspaces it is authorized
  for (the same rule as `workspace.list`), and board tasks only in its own board projects. Everything else is counted
  in `other_running` (jobs, reserved memory, CPU quota) and `other_waiting`, with no names.
- Any other caller (health-only, unenrolled or revoked) gets `detail="counts_only"`: slot counts, waiting count,
  blockers and capacity. No assistants, workspaces, recipes or task titles.
- The installer filters too (`runner_slots` checks each job's workspace for the asking client); the server filters
  again as a second check.

For an authorized reader, each job shows:

- the assistant that started it, the workspace (a private checkout is shown as `private checkout`) and the recipe;
- the start time, elapsed seconds and time limit;
- reserved memory and CPU quota, plus live memory and CPU seconds from the job's cgroup;
- the board task(s) that assistant is working on: title, project, progress and role.

It also shows:

- queued jobs in its authorized workspaces (the view never runs queue expiry; expired entries are simply left out);
- assistants with a running board task but no job;
- current blockers: self-test gate or recovery hold, the admission blocker, paused delegated automation and a pending
  planned restart;
- machine capacity.

It never shows arguments, output or file paths. The installer now records the starting client in `jobs.client`
(additive column; older rows are NULL and show as "started before Dev54").

## 3. Structured test results: `job.results` (GREEN, read-only)

This reads a finished job's state, exit code and its whole redacted output (page by page, up to 4 MiB; anything not
read is reported as partial). It returns one record: tool
(pytest, unittest, node test/TAP, cargo), passed, failed, skipped, errors, subtests, duration and up to 50 failing test
ids.

The record is **never** `ok` when:

- the exit code is non-zero;
- the job timed out, was cancelled, is lost or is still running;
- no tests ran;
- the output is unrecognized.
- the job state is not `done` (a `failed` state with exit 0 is `inconsistent`);
- any failure, error or **failed subtest** is counted, or the counts disagree with the exit code (`inconsistent`);
- the output was truncated when recorded or not fully read (`output_incomplete`);
- there is more than one final summary, or two parsers recognize the output (`ambiguous_output`);
- the counts are malformed or contradict the OK/FAILED line (`malformed_output`);
- the recipe is not a test recipe (`not_a_test_recipe`; `job_succeeded` says separately whether it exited 0).

`ok` therefore means: state `done`, exit 0, complete output, exactly one consistent summary, at least one test passed
and nothing failed. Every record carries `evidence="log_summary"`: it summarizes untrusted log text and is
information for an assistant, never an approval by itself.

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
