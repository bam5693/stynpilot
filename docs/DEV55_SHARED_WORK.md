# Dev55: review, read-all and promotion between private workspaces

Dev54 gave each assistant a private StyNpilot checkout. Dev55 lets the others review that work and lets reviewed work
reach the shared checkout without anyone switching the shared checkout or copying files by hand.

## 1. Promote an independently reviewed commit (`workspace_promote_stynpilot`, GREEN with a review receipt)

The author copies ONE exact commit from its own private checkout into the shared `stynpilot` checkout as a `work/` or
`test/` branch: created (`expected` = 40 zeros) or fast-forwarded (`expected` = the branch's current commit).

- **Receipt (owner service):** `review_task_id` must be a finished board review task in project `stynpilot` with
  `ref = commit:<the commit>`, verdict `approve`, reviewing a work task assigned to the author, by a different and
  still-active identity. `approve-with-changes`, `object`, another commit, another project, a revoked reviewer or a
  receipt held by someone other than the author are refused before the installer is asked.
- **Installer (`lab_promote`):** lab enrollment re-checked; the source is always the caller's own private checkout
  (`checkout_name(client)`), the target always the shared checkout; no other pair is accepted.
- **Git:** `git-promote-export` (private checkout only, read-only) bundles `basis..commit` of the source branch; the
  commit must be the branch tip and `basis` an ancestor. `git-promote-import` (shared checkout only) checks the
  bundle digest, that the shared repository already has `basis`, that the one bundled head is the commit, that the
  target branch is not checked out, that it is still at `expected`, and that the move is a fast-forward; then it
  updates that one ref. HEAD, the index and the working tree are never touched, so whoever is working in the shared
  checkout is not disturbed. An exact retry changes nothing.
- Publishing still uses `commander_request_stynpilot_push` (owner tap): `git-approved-export` bundles a branch by its
  ref and never needs it checked out.

## 2. Read-all, write-own

An enrolled StyNpilot developer (lab-enrolled for `bam5693/stynpilot` and an active board identity in project
`stynpilot`) may READ another assistant's private checkout:

- `workspace_read`, `workspace_files`; `workspace_list` adds `readable_private_checkouts`;
- read-only Git views through `job_run`: `git-status`, `git-diff`, `git-log`, `git-show-base`, `git-merge-preview`;
- `job_status`, `job_output`, `job.results` of jobs in that folder.

Everything else stays with the owning client: writes, edits, moves, deletes, commits, branch switches, tests and other
recipes, queueing and cancelling jobs. The installer is the authority (`peer_workspaces`, peer checks in `run` and the
job calls); the owner service checks the board identity and re-checks every peer read after its I/O, so a revocation
during a call still refuses the result.

## 3. ChatGPT's Dev54 r2 follow-ups

- unittest summaries with duplicate or unknown count keys and TAP output whose `# tests` total disagrees with its
  parts are `malformed_output`.
- `runner.slots` re-checks the reader's board identity, projects and workspace list at the moment of answering; any
  change returns `counts_only`.

## Not in Dev55 (next)

Private copies of DeckPlay HQ and future projects (`<project>-dev-<hash>`): DeckPlay checkouts come from reviewed
archive snapshots with their own floor checks, so this is its own release (Dev56) rather than a rename.
