# StyNpilot development handoff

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
