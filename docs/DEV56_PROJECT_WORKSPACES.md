# Dev56: independent workspaces for every authorized project

Workspace separation keeps assistants from interfering with each other's work. It must not stop them from developing.
Dev56 gives ChatGPT, Claude and Codex (and later the local AI) each its own folder for every project the owner
authorizes, lets them read each other's work, and lets them build on it, with one owner approval per project.

## Built-in projects (ChatGPT)

- StyNpilot: `stynpilot-dev-<id>` private checkouts (Dev54/55), promotion to the shared checkout with a review receipt.
- DeckPlay HQ: `deckplay-hq-dev-<id>` private checkouts from a reviewed archive snapshot (passkey approval, private
  floor), project-scoped peer reading, owner-only writing, `workspace.promote-deckplay` with a review receipt and
  snapshot provenance. Production DeckPlay is never touched.

## Owner-granted generic projects

### One approval per project (YELLOW)

`commander_request_project_access` / operation `workspace.request-project-access` with `name` (lowercase letters,
digits, `-`, `_`, up to 11 characters; not a built-in project) and `client_ids` (up to 8 enrolled assistants). The
owner approves once with his passkey. The request is bound to the current grant revision; a changed grant refuses it.

The full list replaces the current one:
- an assistant added gets an EMPTY private folder `<project>-dev-<id>` (an occupied folder is refused; existing files
  are never copied, overwritten or deleted) and a root-held completion marker;
- an assistant left out loses access at once (running jobs in its folder are stopped first); its files stay;
- an empty list revokes everyone. Granting installs the private-project downgrade floor (Dev56 or newer required).

The grant book (`project-grant-<project>.json`, 0600, root-held, revisioned) is the only source of authorization.
Folder names, job rows and markers alone never grant anything; a tampered marker stops the grant.

### After that, routine work is GREEN

- In your own folder: edit files, run builds and tests, and use Git:
  - `git-work-init [branch]` starts a LOCAL-ONLY repository in your empty folder: one empty first commit and the origin
    marker `stynpilot-local:<project>`. That is not a URL. There is no remote, every Git recipe runs with
    `protocol.allow=never`, and no export or push accepts it;
  - then `git-work-branch`, `git-work-commit`, `git-work-switch` and `git-work-fast-forward` as usual.
- Read teammates' folders of the same project: files, read-only Git views, and job status and output. You can never
  write to them, run tests there or cancel their jobs.
- `workspace_pull_project` / `workspace.pull-project`: copy ONE exact commit (the tip of the teammate's
  `source_branch`) into YOUR OWN folder as a `work/` or `test/` branch. It creates the branch (`expected` = zeros) or
  fast-forwards it (`expected` = its commit). `basis` = a commit you already have, so only the difference travels, or
  zeros to receive the whole history, for example to start from a teammate's work. Your HEAD, index and files are not
  touched, and the teammate's folder is only read. The installer re-checks that both of you are still granted, that
  the target is the caller's own folder, and that the source is a teammate's folder of the same project.

### Still needs the owner

- Changing who has access to a project (another passkey approval).
- Anything outside the folders: network access, credentials, publishing, deployment and pushing. A generic project has
  no external repository unless the owner sets one up later through the existing repository flows.

## Tests

`tests/test_dev56_project_workspaces.py` (ChatGPT) and `tests/test_dev56_generic_projects.py` (Claude): the grant book;
grant, revoke and regrant end to end (folders, markers, write-own, files kept); a tampered marker; installer re-check of
the approved request (revision, names, client list, passkey) and apply (floor only when granting); real-Git init,
commit, a whole-history copy, then a fast-forward copy without touching the target's HEAD or files; refusals for
built-in projects, the caller's own folder, revoked callers and revoked source owners; and the server request and pull
tools.
