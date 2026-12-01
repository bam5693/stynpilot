# Dev53: one front door for every StyNpilot tool

## Why

The AI-facing endpoint had grown to 97 MCP tools, one or more per feature. Every assistant chat loads all of their
descriptions, which costs usage. Near-duplicate tools also make the wrong choice easier. The versioned operation
interface (`stynpilot_capabilities` + `stynpilot_invoke`) already existed, but it covered only about half of the
features.

## What Dev53 changes

- **Full coverage.** Every registered MCP tool, apart from the front door itself, is also published as an operation
  with **exactly the tool's name**. Any old tool `x(device_id, **args)` can be called as
  `stynpilot_invoke(device_id, operation="x", version=1, arguments=args)`. The arguments are the same, minus
  `device_id`, which comes only from the call. This applies to tools registered conditionally too (diagnostics, task
  board, archives). New tools are covered automatically.
- **Same code path.** The bridge validates with the tool's own MCP SDK argument model and calls the tool's own
  registered function. Authorization before and after, client enrollment, rate limits, audit lines, workspace and
  board guards, and owner phone approvals are therefore unchanged. The front door also checks the device first. It
  refuses unknown argument keys, which the old tools silently ignored.
- **`stynpilot_read` (new, read-only annotation).** It runs only operations marked `read_only` and refuses everything
  else with `capability_not_read_only_use_stynpilot_invoke`. Clients do not ask for a confirmation on every read.
  Screenshots (`browser_screenshot`, `browser.screenshot`) come back as images.
- **Labels.** Bridged operations are `YELLOW` exactly for `commander_request_*` (owner approval requests). Their scope
  is `workspace.propose` exactly for the tools the HTTP step-up challenge guards. They are `read_only` exactly when the
  tool is annotated `readOnlyHint`. Dotted operations that only read are listed in `READ_OPERATIONS`.
- **Same step-up challenge.** A health-only token calling a guarded tool through `stynpilot_invoke` or
  `stynpilot_read` gets the same HTTP 403 `insufficient_scope` challenge as calling the tool directly.
- **Smaller discovery.** `stynpilot_capabilities` takes optional `prefix` (e.g. `workspace_`) and
  `names_only=true` (an index of name, permission, read_only and required arguments, about 24 KB instead of about
  104 KB). The default output is unchanged apart from the new `read_only` key.

## The five tools

| Tool | Use |
|---|---|
| `stynpilot_capabilities` | what exists (index or full schemas) |
| `stynpilot_read` | any read-only operation |
| `stynpilot_invoke` | any operation, including approval requests |
| `computer_health` | quick check (kept unchanged; ChatGPT's working route) |
| `stynpilot_readiness` | what is ready or blocked, and the next step |

The task board (`board.*`, `commander_task_*`, `commander_note_*`) and approval status (`approvals.pending`, the
`*_status` operations) are operations, so they do not need their own tools.

## Compatibility and the next step

Dev53 removes and hides nothing. All legacy tools stay listed and callable, so existing connectors and cached tool
lists keep working. After Dev53 is installed:

1. ChatGPT, Claude and Codex each confirm live that they can work through the front door (`names_only` index, a
   read, a GREEN write in a workspace and a YELLOW request).
2. Dev54 then lists only the five tools. Legacy names stay callable for clients with cached lists, and the bridge
   test keeps proving coverage.

## Evidence

`tests/test_dev53_front_door.py` checks the following on a production-shaped server (diagnostics, runner, task board,
archives):

- every tool is an operation;
- for each of the 89 bridged tools, the bridge calls the same function with exactly the arguments the SDK passes;
- every bridged tool refuses a stranger without an installer call;
- reads give identical results through the old tool, `stynpilot_invoke` and `stynpilot_read` for four token kinds;
- writes keep their refusals;
- YELLOW requests stay pending for the owner;
- labels match the legacy tools;
- the read door refuses writes and returns images.

`tests/test_startup.py` covers the HTTP step-up challenge through both doors.
