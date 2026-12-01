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
- Owner-approved public review branch now exists; 1,808 reachable named blobs
  scanned for common credential patterns before publication. The three matched
  fixture blobs exactly matched earlier public releases. Heuristic scan only.
  The private checkpoint and untracked review inputs remain preserved.
- Verified candidate 0dd76bce78e6ede9b4db177f05d9b48ef61fe023:
  1,615 passed, 132 skipped, 0 failed; reproducible package SHA-256
  e94d25e85e0452f8a119e33aeb26a790112e4717f6c9f931ac6cea80fe581049.
- Earlier installed guest self-test failed because the public MCP report
  intentionally omits native pool identities. Corrected fixture verifies the
  root-held report and actual guest OS accounts without widening MCP exposure.
- Earlier claimed-paths guest passed 14/15 checks; the newer restart exclusion
  code was not recognized by the fixture. Updated assertion requires a safe
  refusal, no new job row and an unquiesced previous job. The expanded six-slot
  test then failed on old two-slot disk defaults; now uses production floors.
- Dec 1: live Dev48 responds after a reboot, but repeated lab starts terminate
  at approximately 45 seconds with an empty guest log and a start_failed row.
  Owner journal confirms broker TimeoutError. The 45-second caller budget
  overlaps a 45-second ACL archive download and two 60-second ISO builds.
  The precise failing preparation stage in Dev48 remains unconfirmed.
- Candidate recovery correction: bounded 300-second lab-start reply budget,
  other lab read budgets unchanged; signed-index-verified private ACL archive
  reuse; typed preparation/launch errors, durable failure reason, and removal
  of media staging only after native quiescence. Focused run:
  51 passed, 3 subtests, exit 0. This is source-only, not live repair.
- Dev48 still owns the root lab launcher. The candidate fix cannot replace it
  merely by uploading source. Retain the signed/owner-approved activation
  boundary; qualify the package in a disposable guest or separately qualify a
  minimal installer maintenance release. Do not treat a source test as
  installed-service qualification.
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
