# Dev49+ plan: direct computer management first (owner priority 2026-11-30)

Source of truth for priorities: private GitLab knowledge project 88825825, `knowledge/master`,
`reference/OWNER_PRIORITY_DEV49_20261130.md`. Local AI / Ollama / OpenCode / board workforce work is ON HOLD (Dev48 code
stays as is; do not activate the local model or enroll board workers for this). Base for all work: Dev48 `bdb3458`
(installed, 1419 passed, 22/22 live checks). Branch per milestone, e.g. `work/dev49-<topic>`.

## Rules that apply to every milestone
- Recover, don't rebuild: the hardened Dev46 code is the 70-file tree on the Ryzen at
  `stynpilot/review_inputs/dev46/reconstructed` (M1–M15, see that tree's HANDOFF.md). Port one milestone at a time onto
  Dev48, never overwriting Dev47/Dev48 code (browser harness, board roles/notes/routing, memory admission, fchown
  exception). It is not release-ready: each ported piece needs its own tests and Ryzen run.
- Never publish the private reconstruction to public GitHub, and never move redacted text as if it were the original.
  `workspace_read` returns the original file's `sha256` and a `redactions` count: a file read with `redactions: 0` is
  byte-exact (verify the hash); a file with redactions is not and must travel by the native push below.
- GREEN only inside explicit grants; YELLOW = exact-action phone passkey with risks + safer alternative; BLACK never
  (no unrestricted root/shell/sudo/Docker socket for assistants, no credential reading, no safeguard bypass, never weaken
  cooling). $0, no paid CI, owner never needs a terminal.
- Checkpoint after each milestone: commit, Ryzen focused test job id + counts, MASTER_PLAN entry with next step.

## Release split (smallest useful releases first)

### Dev49: software, services, diagnostics, private transfer
1. **Private source transfer (item 10, do first).** Generalize `broker/gitlab_service.py` from the single DeckPlay
   project to a fixed table of targets. Add target `stynpilot-knowledge` = project 88825825 (private) with its own
   dedicated publisher identity (write_repository, ≤ 90 days, membership of exactly that one project, verified exactly as
   the DeckPlay publisher is: `/personal_access_tokens/self` + `/associations`). Push rules: only branches
   `transfer/stynpilot-[a-z0-9-]+`, never `knowledge/master`, no force, `ci.skip`, exact commit and expected remote
   head bound to a phone passkey approval that shows commit, tree, file count and total bytes. Reuse `repo_push.push_bundle`
   (add the remote, keep DeckPlay's provenance binding only for DeckPlay), the credential setup page from Dev27/Dev29
   (masked field, value bound to the WebAuthn challenge) and `repository_auth` revocation. Owner actions (YELLOW, one
   time): create the dedicated GitLab identity/token for project 88825825 (check what GitLab.com Free allows; if project
   access tokens are unavailable, use a dedicated account added only to that project, as was done for DeckPlay), enter it
   on the phone page, approve each push. Tests: target table validation, refusal of other projects/branches/force, token
   shape, membership mismatch, exact-head refusal, credential never in args/logs/records. Then: commit the reconstructed
   tree on the Ryzen as `transfer/stynpilot-dev46-reconstructed` and push it.
2. **Software (item 1).** Grant the already implemented signed-Ubuntu routine profile (`software.request-profile`) to
   ChatGPT/Claude/Codex clients (owner passkey once). Port M15 `software.assess` / `software.request-install-any`,
   foreign-install journal and owner recovery acknowledgement; close the M15 review concerns recorded in MASTER_PLAN
   (privileged third-party code, Snap policy, revision/dependency binding, undo authorization) before GREEN for anything
   beyond strict Snaps and signed Ubuntu packages. Updates/rollback: existing APT rollback snapshot + `software.rollback`.
3. **Services (item 5).** User services exist (Dev44 `services.request-profile` / `services.change`). Add system service
   changes through a typed installer adapter with a protected deny set (networking, ssh, tailscale, cloudflared,
   firewall, display manager, polkit, StyNpilot units) and exact-unit grants; read-only inventory exists (Dev45 M5).
4. **Diagnostics and recovery (item 9).** Port M14 `system.doctor` / `system.recover` and the Dev46 typed read-only
   admin adapters (SMART, ethtool, rfkill); add proactive checks to readiness (disk space, failed units, temperatures
   from `hardware.inventory`, pending security updates) as GREEN reads.

### Dev50: desktop, screen and hardware
5. **Desktop apps (item 2).** Discovery exists (Dev45 M4). Port M12 launch/close with exact app grants and an active,
   unlocked owner-session check.
6. **Screen and input (item 3).** Port M12 screen view + keyboard/mouse: visible, expiring session, owner consent on the
   phone, on-screen indicator, emergency stop; never hidden capture or input; refuse while locked.
7. **Hardware (item 4).** Port M11 supervised fans/pumps (watchdog restores firmware/auto control on any failure, never
   lower than safe minimum). Static RGB via OpenRGB (GREEN, reversible), audio via wpctl (volume/default device),
   already-paired Bluetooth connect/disconnect, USB inventory (read-only exists). KDE Connect: read-only device list
   first, then exact actions (ping, send file to phone) as YELLOW grants.

### Dev51: containers, VMs, power, games
8. **Containers, VMs, dev environments (item 6).** Port M9 rootless Docker/Podman + safe Compose (escape validation,
   no host socket, no privileged, no host network or sensitive binds) and M10 libvirt session VMs; M13 toolchains.
9. **Power (item 7).** Use the preserved `dev46/power-preserved` design (Ryzen): durable exact schedule identity,
   admission fence at every workload entry, cancel only StyNpilot's own schedule, fail-closed status, reconciliation after
   restart; Wake-on-LAN from M11 (sender on the Pi or another LAN host).
10. **Steam/Proton (item 8).** Install via the verified software path (signed Ubuntu `steam-installer` or Flathub
    `com.valvesoftware.Steam` with risk disclosure), launch via the desktop-app grant path, Proton settings as per-game
    user config edits inside an approved folder; no account credentials handled by assistants.

## Who does what now
- ChatGPT / Codex (have the Ryzen tree): Dev49 step 1, then steps 2–4, porting from the reconstruction with Ryzen tests.
- Claude (cloud, no Ryzen access): reviews exact commits and implements pieces that do not need the private tree.
