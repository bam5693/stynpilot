# Dev49 capability and bottleneck audit
Status: candidate, not installed. Owner approved this scope on 2026-11-30.
## Release requirements
Treat arbitrary development ceilings as defects; retain all security boundaries.
Never grant network, root shell, secret access or cross-client authority to an ordinary runner.
Every changed operation needs positive and negative tests, actual package/guest qualification,
and passkey-authorized release activation. No paid CI.

## Evidence and findings
- Clean pre-capacity full regression: 1,568 passed, 135 skipped, 593 subtests.
- A simultaneous full run failed five tests because source replacement during a running job
  caused EACCES on a newly replaced file. Not a product regression until reproduced against
  a frozen tree, but a real development coordination defect. Do not edit a running checkout.
- Git history and three-way merge preview: 30 passed, 17 subtests. Read-only, exact commits,
  no external commands beyond the fixed Git executable; no checkout mutation.
- Runner pool formerly hardcoded two UIDs; per-job quota was 200% CPU, RAM usually 2 GiB.
  Disk reserve calculation must cover every possible writer, not only the first two.
- Initial resource-policy focus: 32 passed, 2 skipped (before expanded live-gate changes).

## Implemented candidate changes requiring release qualification
- Six distinct bounded runner identities, RAM/CPU/load/pressure admission, 3 GiB desktop
  reserve, recalculated disk safety margins, aggregate capacity diagnostics.
- Require fresh full confinement probes for every added identity before opening the gate;
  verify identity binding on admission. Do not claim six simultaneous jobs on 16 GiB.
- No automatic privilege expansion, no change to existing per-job isolation. Test small
  memory/CPU hosts and ACL migration/rollback before activation.

## Latest candidate evidence
- Workspace job exclusion: 28 passed, 21 skipped, 3 subtests. Same checkout admission
  serialized; separately authorized checkouts remain independent.
- Owner edit/admission fence: 115 passed, 2 skipped, 17 subtests. Actual installed
  root-owned lock, mount visibility and restart/restore behavior still require guest proof.
- Archive extraction: 36 passed, 35 subtests. Bounded TAR/ZIP, exclusive destination,
  no links or protected names. Failed extraction retains explicitly reported partial output.
- Batch editing: 69 passed, 19 subtests. Up to 32 existing files, expected SHA-256,
  all-file preflight, board and edit guard, individually atomic writes, explicit partial
  results. No automatic rollback that could overwrite unrelated owner changes. This is
  not a transaction across multiple files; crash recovery and external non-cooperating
  owner edits remain qualification considerations.
- Dev48 is still live. No installation, publication or privileged change performed.

## Scope freeze and latest qualification evidence (2026-11-30)
- Frozen regression before queue: 1,595 passed, 135 documented environment skips,
  629 subtests, exit 0. Skips are not counted as passes.
- Persistent queue and authenticated MCP integration: 109 passed, 18 subtests.
- Unattended dispatch while original session remains valid: 112 passed, 18 subtests.
  No persisted bearer; restart requires fresh authorization. Unknown dispatch held.
- Adaptive CPU admission: 32 passed, 23 environment skips. New jobs receive a
  bounded 100–400 percent quota; installed systemd enforcement not yet qualified.
- Workspace exclusion and authorization changes: 65 passed, 23 environment skips,
  15 subtests. Durable job and ACL-repair tracking: 63 passed, 26 environment skips,
  15 subtests. Must prove the actual installed systemd lifecycle before release.
- Installer-managed KVM guest lab preflight: image verified, tools installed, RAM
  and disk headroom available, launch_ready=true for guest_claimed_paths.
  This does not prove any Dev49 guest scenario has run.
- Live Dev48 gate open, 22 reported confinement checks passed; Dev49 is not installed.
- Source remains an uncommitted, private working tree on work/dev49-claude-desktop-hw,
  based on b96729a0732fb99e2bb1bddaec14985a807ae81b. Preserve review_inputs separately.
- Dev48 release authority fetches an exact commit from its configured GitHub origin.
  No permission to publish the private reconstructed source there. A private
  source qualification/installation route or separately authorized sanitized public
  candidate is necessary. Never circumvent that boundary with a broad token.
- Feature freeze: complete only remaining checkout isolation, verified runner
  lifecycle, release qualification and necessary defect corrections.

## Remaining work, in priority order
1. Validate six-slot account provisioning, ACL revocation and rollback, all-slot
   confinement, full package build, resource contention, memory pressure and disk reserves.
2. Freeze per-job source inputs or enforce a broker-coordinated edit lease; isolate assistant
   checkouts and avoid concurrent writes to one tree. Prove race-free admission, lost-job
   reconciliation and cross-workspace isolation. No shared mutable source while testing.
3. Durable bounded job queue with request ownership, cancellation, expiry, authority
   revalidation at dispatch and restart reconciliation. Never dispatch a revoked grant.
4. Per-recipe CPU/RAM profiles and safe adaptive concurrency; report reasons when blocked.
   Memory upgrade must be recognized without manually changing configuration.
5. Bounded bulk file edits with expected hashes, preflight, deterministic rollback and
   clear partial outcomes; never touch protected paths or follow links.
6. Typed safe workspace archive extraction: new exclusive destination; path, link, size,
   count and type checks. No broad syscall permission relaxation.
7. Inspect all tool schemas/transport limits, redaction, cache dependencies, Git operations,
   output sizes, timeouts, retry semantics, release build and local CI. Record each ceiling,
   rationale, safe alternative, observed performance and validation evidence.
8. Verify the existing recovered desktop, browser, hardware, power and VM features through
   owner-controlled approval and real guest/hardware tests, not just source presence.
9. Independently review the complete candidate and publish only through the authorized private route.
