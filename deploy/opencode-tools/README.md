# opencode-tools workspace (Dev41 local AI coding worker)

The OpenCode binary the `opencode-run` recipe uses comes from ONE enrolled workspace named `opencode-tools`.

1. Owner (one approval): authorize a workspace named `opencode-tools`.
2. An AI copies `package.json` and `package-lock.json` from this folder into it (workspace file write, GREEN).
3. An AI runs the `npm-ci` recipe there (GREEN): lockfile-exact, integrity-checked, no install scripts, public internet
   only. The binary lands at `node_modules/opencode-linux-x64/bin/opencode`.
4. `local-ai.code` (GREEN) then runs OpenCode on the pinned local model for a task file in any enrolled workspace.

Pinned: `opencode-ai` 1.19.6 (registry integrity hashes in the lockfile). Upgrading = a reviewed lockfile change.
