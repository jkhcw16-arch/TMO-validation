# TMO integrated authenticated audit performance benchmark

Pinned target: PR #65 head, `416dd25f5d87bee017aa8e4a40fb0d4549038bac`. PR merged as `7528d11765e9d0267983d835658770eeddab8cda`. At inspection, main was `b51f420cd5dc21fa1b927d41ed8cb8a5dba9bfb5`; `git diff HEAD origin/main -- src/validation` was empty. The benchmark-only branch adds this harness without modifying validation sources, deployment configuration, or signed releases.

## Reproduce

Requirements: Git, Node 24.24.0 (native SQLite 3.54.1, native TypeScript transform and module resolution hooks), Bash, local writable disk with ample spare space. No third-party npm dependencies required for this direct source execution. Do not use on real audit chains.

```sh
# From a checkout containing benchmarks/audit-runtime:
git worktree add --detach /tmp/tmo-audit-baseline 416dd25f5d87bee017aa8e4a40fb0d4549038bac
bash benchmarks/audit-runtime/run.sh /tmp/tmo-audit-baseline
git worktree remove /tmp/tmo-audit-baseline

# To explicitly benchmark the currently checked-out revision:
TMO_EXPECTED_REVISION="$(git rev-parse HEAD)" bash benchmarks/audit-runtime/run.sh .
```

`benchmark.mjs` refuses a different checked-out HEAD unless explicitly pinned using `TMO_EXPECTED_REVISION` (a full 40-character SHA). Both entry points require clean validation sources; the output records the exact tested revision. `load.mjs` resolves relative emitted .js specifiers to the original .ts files; Node transforms TypeScript natively. No TS source is modified. It does not substitute or mock verification. The runner prints its temporary output directory by default; set `TMO_RESULTS=/path/results.json` and optionally `TMO_LOG=/path/run.log` to override. A scenario failure makes the runner exit nonzero after recording details. The suite uses temporary databases; no keys or audit histories are uploaded. The intentionally deterministic Ed25519 keys are public test keys, **never production credentials**.

## Design

- Sequential: 40 records generated and then written through the real integrated writer (genesis plus 39 appends), with full post-close replay.
- Scaling: 1/10/100/500/999/1,000 existing records; 7 repeats for smaller histories, 3 for large. Each append uses an independent copy of the same starting database. 1,000 existing records is a deliberate rejection under the default cap, not a committed append.
- Payload variation: 100 existing records at 4 KiB and 64 KiB synthetic ASCII padding (signed envelope bytes are separately measured; these are not total record sizes).
- Replay: real AuditRuntime.reconstruct with independently known expected head and public lineage/snapshot keys. Every replay compares sequence, record digest, nested snapshot digest and value against signed manifests. Reopen each trial DB and verify final persistence.
- Concurrency: separate workers and SQLite connections, synchronized with an Atomics barrier. Same-head competing candidates on one chain vs. noncompeting chains in one SQLite file; 2/4 contenders, 3 independent trials each. No blind retries. Check exactly one record advanced each expected chain; use candidate digest independent of DB as the expected head.
- Boundaries: exact default record bytes and full history bytes (minus one, equal, plus one); default count cap; configured shape limits for chain ID bytes, string bytes, depth, array length, object keys and node count. Shape tests locate the usable nested snapshot boundary under the *configured* cap, not a claim about all default shape caps. Refused writes must leave existing checkpoint/replay unchanged (or no genesis).
- Historical record-digest corruption: replay must be UNVERIFIED, append REJECTED. This intentionally corrupts a throwaway database.
- Scan count: separate non-timed instrumentation wraps existing readRecords, restore, verifyStoredState and reconstruct methods; no return values changed.

Fixture creation for large fixed-length points inserts valid signed records and checkpoints directly into a freshly initialized database, outside timed work. This avoids O(n²) setup and **does not measure the cost of building 1,000 records through the writer**. All such fixtures are authenticated before measured append; sequential workload exercises actual initialization and every append. No direct SQL insertion is proposed for production.

Wall latency covers the public writer append or reconstruct call only, excluding data signing, DB opening, setup, file cloning, forced GC, correctness assertions and reopening. The trust digest is computed inside the timed call expression (small hash overhead). SQLite defaults in source remain intact (FULL synchronous, 5 s busy timeout, BEGIN IMMEDIATE). File sizes include any SQLite sidecars present at measurement; database is closed before final size measurement. No claim of physical device wear or actual fsync duration. Page cache is not flushed.

Memory measurements are process RSS, V8 heap-used and external memory immediately before/after calls, plus process lifetime max RSS (Linux ru_maxrss in KiB converted to MiB). Max RSS can include prior replay, JS manifest decoding, validation or earlier repetitions: not per-call peak or per-tenant memory. Each scaling point runs in a separate process, but repeated samples within the point share process and JIT state. Explicit GC before each timed call is for reproducible snapshots and excluded from latency. Neither CPU nor memory isolation is guaranteed. Concurrency process RSS includes multiple workers.

Raw measurements/errors are preserved in results.json. run.log records each point as completed. A failed scenario is explicitly recorded and does not silently become a success. The corrected runner exits nonzero if any scenario fails. Quantiles for small n are descriptive, not population estimates. Results apply only to synthetic fixtures and this host; not a production SLA, physical durability proof, or external trust-anchor verification.

## Review and reproducibility notes

This harness is the corrected benchmark-only implementation. The earlier experimental run passed the core performance, replay, concurrency, default count/byte and tamper scenarios, but its first custom structural-boundary run supplied tighter limits only to storage. The harness now supplies identical limit profiles to storage, writer and replay. The original failure and the separately corrected subset were retained in the original benchmark review artifacts. No historical integrity requirement was relaxed.

Run this on a dedicated staging host for production-representative resource and tail-latency measurements. Do not treat its performance results as a production SLA or automated timing threshold. No benchmark runs are automatically added to the CI or release pipelines by this change.
