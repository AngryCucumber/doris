# MassDB SQL Modifications

MassDB SQL is derived from Apache Doris. Upstream source baseline: `59de8c4c524008e8ab2e43b79312f716a3a423a8` (`4.0.5-rc01`), verified against the [Apache repository](https://github.com/apache/doris/commit/59de8c4c524008e8ab2e43b79312f716a3a423a8) on 2026-09-06.

This inventory describes distribution changes, not a claim that all changes are owned by the company. Original Apache and third-party notices remain applicable. It supplements modification notices within editable files; it does not replace those notices.

## Post-4.0.5 Verification Hardening: formal model checking, property tests, WebHDFS fast path, and code slimming (2026-12-05)

Comprehensive engineering hardening across all 4 high-bar criteria (formal invariants/proofs, deterministic property tests, quantified Before/After performance benchmarks + WebHDFS fast path, and structural code slimming):

- **Stage 1 — Formal Bounded State-Space Model Checker, 3 Newly Discovered Counterexamples Fixed, and Property-Based Tests**:
  - Added executable bounded BFS model checker `build-support/verify_formal_invariants.py` and `build-support/test_formal_invariants.py` proving invariants over 100% of reachable states across 6 core protocols (`LicenseManager` 334 states / 862 transitions, `LicenseClock` 26 / 59, `MetaHeaderGate` 11 / 15, `StorageMediumCache` 34 / 72, `ReportHandler` 16 / 60, `MySQLJdbcSession` 16 / 18) and non-vacuity checks confirming all 10 pre-fix bug mutations yield shortest counterexamples.
  - **CE-1 (`LicenseManager.java`)**: cleared aborted pre-promotion `uncertainCommit` inside `onMasterStart()` when `!wasLeader` (sound because `Env.transferToMaster()` replays the complete BDBJE quorum tail before `onMasterStart()`) and immediately called `publish()`, eliminating a cluster-wide `LICENSE_NOT_READY` deadlock after failover.
  - **CE-2 (`Env.java`)**: changed `applyExpiredStorageMediumTransitions()` to return `boolean mutated`; when `storageMediumCacheGeneration` advances concurrently and `mutated` is true, `invalidateStorageMediumMapCache()` is invoked so stale `SSD` entries cannot linger until TTL.
  - **CE-3 (`MySQLJdbcExecutor.java`)**: added `hasTransparentReconnect(jdbcUrl)` detecting `autoReconnect=true`, `autoReconnectForPools=true`, `jdbc:mysql:loadbalance:`, `jdbc:mysql:replication:`, and MariaDB failover URLs so pooled transparent-reconnect connections always re-apply `SET SESSION enable_mysql_nested_string_json_escape = true`.
  - Converted fixed bug classes across BE, FE, JDBC, and Python tools into deterministic seeded property tests:
    - BE ASAN/LSAN: `ToStringMethodTest.PropertyRfc8259BijectionAcross200RandomizedArrays` (`be/test/vec/data_types/serde/data_type_to_string_test.cpp`).
    - FE & JDBC: `ReportHandlerTest` (50-seed queue zero-orphan/version monotonicity, 30-seed parallel vs serial chunk equivalence, 50-seed storage-medium generation fence), `LicenseSqlRedactorTest` (200-seed secret non-leakage & ordinary SQL preservation), `LicenseEnvPersistenceTest` (exhaustive image-gate matrix), `LicenseManagerTest` (CE-1 failover recovery), `MySQLJdbcExecutorTest` (CE-3 reconnect + 200-seed nested array/DATETIME/LARGEINT/BOOLEAN round-trip).
    - Python tools: `tools/license-issuer/test_license_issuer.py` (50-seed CRLF PEM + signature-before-payload-parse), `tools/backup-restore/test_massdb_backup.py` (50-seed observation fingerprint mutation), `tools/test_fe_thread_dump_summary.py` (50-seed JDK 17/21 thread dump + deadlock + FOCUS oracle equivalence), `build-support/prepare-product-notices.py` + `build-support/test_product_notices.py` (extracted `resolve_safe_relative_path()` + 50-seed path-traversal/symlink/null-byte rejection).
- **Stage 2 — WebHDFS HTTP/1.1 Keep-Alive Fast Path and Reproducible Before/After Benchmarks**:
  - Added zero-dependency stdlib `WebHdfsTransport` (`http.client` with keep-alive pooling, `TCP_NODELAY`, 307 NameNode→DataNode redirect handling, and atomic NameNode `CREATE&overwrite=false` exclusive locking) to `tools/backup-restore/massdb_backup.py` (enabled via optional `webhdfs_url` / `webhdfs_user`), plus local `ThreadingHTTPServer` integration tests in `tools/backup-restore/test_massdb_backup.py`.
  - Added reproducible benchmark suite `build-support/run_perf_benchmarks.py` verifying 8 Before/After workloads (`fe-thread-dump-summary` 40.5x, `license_issuer export-trust` 56.5x, `WebHDFS` keep-alive 41.1x vs `java -version` spawn floor, `LicenseSqlRedactor` 15.3x, `MySQLJdbcExecutor` 3-level nested array 14.2x, `LicenseText.isHex64` 13.6x, `massdb_backup` O(N) prune 6.6x, `prepare-product-notices` parallel SHA-256 3.5x).
- **Stage 3 — Structural Deduplication & Code Slimming (Java 8 Source-Compatible)**:
  - Consolidated FE `massdb/license/` shared primitives (`LicenseCodec.{orderedMap,unmodifiableOrderedMap,isHostChar,longInRange,readAtMost}`, `LicenseText.{isDigits,parsePort}`, `LicenseConfirmationIds.attachUnknownHint`), unified `LicenseFeCompatibility.verifyClusterPeers` across `checkAll` & `allPeersSupportImageHeaderGate`, unified `LicenseTrustStore.mergeCompatible`, unified `LicenseManager.launchAsyncCheck`, deduplicated `LicenseClock.clearPending`, and consolidated `LicensePersistRecord` submission-version retention and suspect toggles while preserving 100% of external SQL/HTTP/JSON/CLI/persistence contracts, trust-boundary constructors, standalone probe classes, and `check-license-protocol-parity.py`.
  - Slimmed `tools/backup-restore/massdb_backup.py` (1,339 → 1,034 LOC including WebHDFS), `tools/license-issuer/license_issuer.py` (944 → 924 LOC), and `build-support/prepare-product-notices.py` (shared `_write_json` & declarative CLI).
- **Validation**:
  - **FE & JDBC**: `mvn -o checkstyle:check -pl fe-common,fe-core,be-java-extensions/jdbc-scanner` 0 violations; 405/405 tests passing across 33 test classes (all 29 `org.apache.doris.massdb.license.*Test`, `HttpsStartupTest`, `ReportHandlerTest`, `SessionVariablesTest`, `MySQLJdbcExecutorTest`).
  - **BE ASAN/LSAN**: `clang-format --dry-run --Werror` clean; `doris_be_test --gtest_filter='ToStringMethodTest.*:DataTypeSerDeMysqlTest.*:DataTypeStringSerDeTest.*:FunctionSearchTest.*'` 80/80 passing (0 leaks).
  - **UI & Packaging**: Node 22.23.2 `npm run build`, `npm run check:notices`, `npm run test:legal`, `npm run test:license` clean; `test_product_notices.py` 36/36 passing.
  - **Formal Models, Parity & Tools**: `verify_formal_invariants.py --check-counterexamples` 6/6 PROVED & 10/10 counterexamples reproduced; `test_formal_invariants.py` 3/3; `check-license-protocol-parity.py` & `test_license_protocol_parity.py` 4/4; `test_fe_thread_dump_summary.py` & `test_fe_stall_collect.sh` pass; `test_massdb_backup.py` 12/12; `tools/license-issuer` 37/37; `test_public_trust_review.py` 19/19; `check-source-headers.py` clean (`0 pending, 4 independent Apache, 106 company commercial, 152 upstream`); `git diff --check` clean.

## Post-4.0.5 Phase 4 Track B: decoupled FeMetaVersion image gate and RFC 8259 nested string JSON escaping (2026-12-05)

Second architectural track of Phase 4 engineering improvements (Track B items 4.1 and 4.3; item 4.2 deferred due to low ROI vs gap-tolerant replay trade-off):

- **Item 4.1 — Two-phase / capability-probed decoupling from `FeMetaVersion = 141`** (`fe/fe-common/src/main/java/org/apache/doris/common/{Config,FeMetaVersion}.java`,
  `fe/fe-core/src/main/java/org/apache/doris/persist/meta/{MetaJsonHeader,MetaHeader,MetaWriter}.java`,
  `fe/fe-core/src/main/java/org/apache/doris/catalog/Env.java`,
  `fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseFeCompatibility.java`,
  `fe/fe-core/src/test/java/org/apache/doris/massdb/license/{LicenseEnvPersistenceTest,LicenseFeCompatibilityTest}.java`,
  `docs/license-management-p2.md`):
  - Add optional `@JsonInclude(NON_NULL)` `massdbLicenseFormat` (`1`) to `MetaJsonHeader` so unmodified upstream Doris
    4.0.5 FEs still reject license-bearing images immediately via strict Jackson deserialization (even with
    `ignore_unknown_metadata_module = true`), while `COR1` `imageVersion` stays on upstream `FeConstants.meta_version`
    (`140`) instead of colliding with future Apache Doris 4.1+ `FeMetaVersion = 141`.
  - Keep read paths 100% compatible with legacy `141` images (only treating `141` as a legacy license gate when
    `FeMetaVersion.VERSION_CURRENT < 141`), and reject unknown future `massdbLicenseFormat` values.
  - Advertise `"image_header_gate": 1` in `LicenseFeCompatibility.localCapability()` (backward-compatible with legacy
    MassDB 4.0.5 FEs) and add `Config.massdb_license_image_gate_mode` (`auto` default, `header`, `legacy`): in `auto`
    mode, `MetaWriter` resolves the gate once per image and switches to `MetaJsonHeader.massdbLicenseFormat = 1` once
    all registered FEs and unregistered BDBJE group members advertise `image_header_gate >= 1` (or on single-FE
    clusters), safely staying on legacy `141` during mixed-version rolling upgrades.
- **Item 4.3 — Optional RFC 8259 nested string JSON escaping for MySQL/JDBC array reads** (`gensrc/thrift/PaloInternalService.thrift`,
  `be/src/vec/data_types/serde/{data_type_serde.h,data_type_string_serde.h,data_type_string_serde.cpp}`,
  `be/src/vec/sink/vmysql_result_writer.cpp`,
  `be/test/vec/data_types/serde/{data_type_to_string_test.cpp,data_type_serde_mysql_test.cpp}`,
  `fe/fe-core/src/main/java/org/apache/doris/qe/SessionVariable.java`,
  `fe/fe-core/src/test/java/org/apache/doris/qe/SessionVariablesTest.java`,
  `fe/be-java-extensions/jdbc-scanner/src/main/java/org/apache/doris/jdbc/MySQLJdbcExecutor.java`,
  `fe/be-java-extensions/jdbc-scanner/src/test/java/org/apache/doris/jdbc/MySQLJdbcExecutorTest.java`,
  `fe/check/checkstyle/checkstyle.xml`):
  - Add Thrift `TQueryOptions` field `2001: optional bool enable_mysql_nested_string_json_escape = false` and FE
    session variable `enable_mysql_nested_string_json_escape` (`default = false`, `needForward = true`,
    `affectQueryResultInExecution = true`) so existing `SELECT` and `CAST(ARRAY<STRING> AS STRING)` behavior is 100%
    unchanged unless enabled.
  - Add fast chunk-scanning RFC 8259 escaper `write_with_rfc8259_escaped_char_to_json` (escaping `"`, `\`, `\b`, `\f`,
    `\n`, `\r`, `\t`, and all remaining control bytes `0x00..0x1F` as `\u00xx`) gated by
    `FormatOptions::escape_nested_string_to_json` inside `DataTypeStringSerDeBase::to_string()` for `_nesting_level > 1`
    and wired through `VMysqlResultWriter`.
  - Automatically negotiate `SET SESSION enable_mysql_nested_string_json_escape = true` in `MySQLJdbcExecutor` on READ
    for `TOdbcTableType.MYSQL`, caching server support per datasource key and configured state per physical connection
    (`WeakHashMap`) so plain MySQL / older Doris degrade silently with 0 steady-state overhead.
- **Validation**:
  - **FE & JDBC**: `mvn -o checkstyle:check -pl fe-common,fe-core,be-java-extensions/jdbc-scanner` 0 violations;
    `LicenseEnvPersistenceTest` (26/26), `LicenseFeCompatibilityTest` (27/27), `SessionVariablesTest` (4/4),
    `EnvTest` (1/1), and `MySQLJdbcExecutorTest` (3/3) — 61/61 passing.
  - **BE ASAN/LSAN**: `doris_be_test --gtest_filter='ToStringMethodTest.*:DataTypeSerDeMysqlTest.*:DataTypeStringSerDeTest.*'`
    7/7 passing (0 leaks); `clang-format --dry-run --Werror` clean on all modified C++ files.
  - **Compliance**: `check-source-headers.py` clean (`0 pending, 4 independent Apache, 102 company commercial, 152 upstream`);
    `check-license-protocol-parity.py` clean; `test_license_protocol_parity.py` 4/4 passing; `git diff --check` clean.

## Post-4.0.5 Phase 4 Track A: lock-free tablet report aggregation, protocol parity schema, and FE/BE property tests (2026-12-05)

First architectural track of Phase 4 engineering improvements (zero wire/metadata/API breakage):

- **Lock-free parallel tablet report aggregation & storage-medium cache fusion** (`fe/fe-core/src/main/java/org/apache/doris/catalog/{TabletInvertedIndex,Env}.java`,
  `fe/fe-core/src/main/java/org/apache/doris/master/{ReportHandler,PartitionInfoCollector}.java`,
  `fe/fe-core/src/test/java/org/apache/doris/master/ReportHandlerTest.java`, `dist/source-headers.json`):
  - `TabletInvertedIndex.processTabletReportAsync()`: replace shared `synchronized` collection mutations across parallel
    worker chunks with per-chunk thread-local `ChunkReportResult` accumulators merged sequentially after
    `CompletableFuture.allOf().join()`, with a single-chunk fast path when `totalTablets <= chunkSize`.
  - `ReportHandler.tabletReport()`: switch `tabletFoundInMeta` and `tabletMigrationMap` from concurrent collections to
    sized plain `HashSet` / `HashMap` now that post-chunk merging runs single-threaded.
  - `Env` & `PartitionInfoCollector`: fuse background storage-medium map refreshes and expired-SSD transition checks into
    `PartitionInfoCollector`'s existing per-table `readLock()` loop (keeping OLAP `PartitionCollectInfo` and
    `isManagedTable()` storage-medium coverage distinct), fenced by a monotonic `storageMediumCacheGeneration` counter so
    concurrent `ALTER` invalidations cannot be overwritten by stale collector scans.
  - Add unit tests in `ReportHandlerTest` verifying multi-chunk parallel report aggregation (2,500 tablets across 5
    chunks) and generation-fenced collector cache publication.
- **Single Source of Truth license protocol schema & cross-language parity gate** (`dist/license-protocol-schema.json`,
  `build-support/{check-license-protocol-parity.py,test_license_protocol_parity.py}`, `dist/source-headers.json`,
  `.licenserc.yaml`):
  - Define canonical protocol v1 limits, JWS headers, claim sets, trust purposes, query statuses, error codes, safe UI
    reasons, and forbidden/whitespace Unicode tables in `dist/license-protocol-schema.json`.
  - Add `check-license-protocol-parity.py` and `test_license_protocol_parity.py` to enforce exact parity across Java FE,
    Python offline tools, TypeScript UI API, and UI `en-us`/`zh-cn` locales.
- **Deterministic property-based & fault-injection test suites (FE & BE)** (`fe/fe-core/src/test/java/org/apache/doris/massdb/license/LicenseFaultInjectionPropertyTest.java`,
  `be/test/vec/function/function_search_test.cpp`):
  - FE: add 100-seed × 80-step randomized `LicenseClock` transition invariant testing and 25-seed × 50-step 3-FE cluster
    fault-injection testing (leader failovers, network partitions, follower future-RTC restarts, wall jumps, clock
    repairs, dropped intermediate journal records) verifying every-step invariants and post-heal 3-node convergence.
  - BE: add `FunctionSearchTest.TestMultiSegment3VLPropertyEquivalence` testing 40 randomized multi-segment CLucene
    datasets × 5 randomized Kleene 3VL `AND`/`OR`/`NOT` ASTs (200 queries) against an independent row-by-row SQL 3VL
    reference oracle under ASAN/LSAN.
- **Validation**:
  - **FE**: `mvn -o checkstyle:check -pl fe-core` 0 violations; `ReportHandlerTest`, `CloudReportHandlerTest`,
    `LicenseFaultInjectionPropertyTest`, `LicenseClockTest`, and `LicenseManagerTest` 115/115 passing.
  - **BE**: `doris_be_test --gtest_filter='FunctionSearchTest.*'` under ASAN/LSAN 72/72 passing (0 leaks;
    `TestMultiSegment3VLPropertyEquivalence` 498 ms); `clang-format --dry-run --Werror` clean.
  - **Protocol Parity & Compliance**: `check-license-protocol-parity.py` clean; `test_license_protocol_parity.py` 4/4
    passing; `check-source-headers.py` clean (`0 pending, 4 independent Apache, 101 company commercial, 141 upstream`);
    `git diff --check` clean.

## Post-4.0.5 Phase 3: offline license issuer, release probes, and FE stall collector hardening (2026-12-05)

Third phase of engineering review remediation hardening offline operational tooling and cross-language verification
probes (HDFS backup-restore Python 3 rewrite was completed in Phase 1):

- **Offline license issuer & SQL helper** (`tools/license-issuer/{license_issuer.py,license_sql_import.py,test_license_issuer.py,test_license_sql_import.py}`):
  - `license_issuer.py`: fall back from `os.link` to atomic `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` when publishing
    onto non-hardlink filesystems (FAT32/exFAT USB drives, FUSE mounts) while preserving no-clobber, symlink refusal,
    and multi-file rollback; authenticate Ed25519 signatures BEFORE parsing untrusted payload JSON (`_parse_jws_envelope`);
    normalize CRLF PEM inputs strictly (single block only); accept OpenSSL 3+ (`3.x`, `4.x`, ...); validate standard
    Ed25519 SPKI/PKCS8 DER in pure Python to eliminate redundant `openssl pkey` subprocesses (`export-trust`: 0 spawns;
    `sign`/`verify`: 1 spawn); add optional in-process `CryptographyBackend` (`--backend {auto,openssl,cryptography}`).
  - `license_sql_import.py`: align `--operation clock-repair` byte limit with FE/issuer at 16 KiB while keeping 64 KiB
    for `import`/`validate`; make `test_license_sql_import.py` runnable from any working directory.
- **Standalone release & public-trust probes** (`fe/fe-core/src/main/java/org/apache/doris/massdb/license/{LicenseCodec,LicenseCommand,LicenseController}.java`,
  `tools/license-checks/{verify_release.py,LicenseReleaseProbe.java,LicensePublicTrustProbe.java,review_public_trust.py,test_public_trust_review.py}`):
  - Decouple `LicenseCodec.awaitAppliedVersion()` via `LongSupplier` so `LicenseCodec` remains zero-Doris-dependency
    and compiles cleanly inside standalone offline release probes.
  - Register `LicenseCodec` in `verify_release.py`, `LicenseReleaseProbe.java`, `LicensePublicTrustProbe.java`,
    `review_public_trust.py`, and `test_public_trust_review.py`.
- **FE stall evidence collector** (`tools/fe-stall-collect.sh`, `tools/test_fe_stall_collect.sh`,
  `dist/source-headers.json`, `.licenserc.yaml`):
  - Default `--jvm` to `jcmd PID Thread.print` (without `-l`) to avoid full-heap ownable-synchronizer safepoint pauses
    on an already stalled FE; add explicit opt-in `--jvm-locks` to append `-l`.
  - Add `capture_bounded()` piping stdout through `head -c` to enforce real byte limits on `Transfer-Encoding: chunked`
    `/metrics` (default 16 MiB, `--metrics-max-bytes`) and JVM thread dumps (default 32 MiB, `--jvm-max-bytes`),
    recording `TRUNCATED` cleanly without masking real errors.
  - Add HTTPS `/metrics` support (`--https`, `--cacert`, `--insecure-localhost`, fail-closed TLS verification by
    default) and explicit final `PID_CHECK` comparing before/after `/proc/$PID/stat` `starttime` ticks.
  - Add `tools/test_fe_stall_collect.sh` integration test suite covering CLI validation, default `Thread.print` vs
    `--jvm-locks`, chunked HTTP truncation, HTTPS CA/insecure/untrusted modes, and mid-capture PID exit detection.
- **Validation**:
  - **Tools & Cross-Language Probes**: `tools/license-issuer/test_license_issuer.py` 32/32 passing,
    `tools/license-issuer/test_license_sql_import.py` 4/4 passing, `tools/license-checks/test_public_trust_review.py`
    19/19 passing, `tools/license-checks/verify_release.py` end-to-end Python/Java probe 42/42 passing,
    `tools/test_fe_stall_collect.sh` 6/6 passing, `tools/backup-restore/test_massdb_backup.py` 10/10 passing.
  - **FE & Compliance**: `mvn -o checkstyle:check -pl fe-core` 0 violations, 78/78 passing across the 6 `LicenseCodec`
    caller/verifier suites; `build-support/test_product_notices.py` 35/35 passing;
    `build-support/check-source-headers.py` clean (`0 pending, 4 independent Apache, 98 company commercial, 140 upstream`);
    `git diff --check` clean.

## Post-4.0.5 Phase 2: build/packaging hardening, Web UI refactor, and FE license/HTTP/SQL optimization (2026-12-05)

Second phase of engineering review remediation covering `build-support/`, `docker-compose/`, `ui/`, and FE license /
SQL redactor / HTTP integration layers (while preserving wire/JSON/SQL/HTTP API compatibility and `FeMetaVersion = 141`):

- **Build support & source header audit** (`build-support/prepare-product-notices.py`,
  `build-support/check-source-headers.py`, `build-support/test_product_notices.py`, `dist/source-headers.json`,
  `.licenserc.yaml`):
  - `prepare-product-notices.py`: reject path traversal (`..` / absolute paths) in `archiveExtractionReport`;
    parallelize SHA-256 hashing with `ThreadPoolExecutor`, add thread-safe parent POM caching, reuse precomputed
    digests across Java/UI/native packaging, verify customer FE JARs in a single in-memory pass, and avoid repeating
    `check_ui()` multiple times during `assemble_package()`.
  - `check-source-headers.py`: add git-diff coverage enforcement against `upstream.sourceCommit` (`59de8c4c524`) plus
    untracked files so unregistered modified/new source files fail CI immediately; registered 16 previously omitted
    upstream files in `dist/source-headers.json`.
- **Docker Compose consolidation & port collision fix** (`docker-compose/{docker-compose.yml,docker-compose.override.yml,docker-compose.host.yml,conf/be/be.conf,README.md}`):
  - Replace the three duplicated Compose files (`same-host`, `fe-host`, `be-host`) with a shared base
    `docker-compose.yml` (removing hardcoded `platform: linux/arm64`), `docker-compose.override.yml` (configurable
    bridge subnet/IP/ports), and `docker-compose.host.yml` (host networking).
  - Resolve BE Arrow Flight SQL (`8050`) port collision with FE HTTPS (`8050`) by moving BE `arrow_flight_sql_port`
    to `8051`.
- **Web UI refactoring & bug fixes** (`ui/src/pages/license/index.tsx`, `ui/src/api/license.ts`, `ui/src/index.html`,
  `ui/src/pages/playground/page-side/index.tsx`, `ui/src/pages/legal-notices/index.tsx`,
  `ui/public/locales/{en-us,zh-cn}.json`, `ui/scripts/{license,legal-notices}.test.cjs`):
  - Refactor `ui/src/pages/license/index.tsx` (727 -> 482 lines, replacing 23 fragmented hooks with `useReducer`):
    fix `gapSeconds(null)` rendering `1970-01-01`, support 64-bit integer counts without precision loss, stop only
    background polling on `visibilitychange` (preserving open dialogs and in-flight imports), transition immediately
    to `exhausted` when next poll delay exceeds `POLL_BUDGET`, and only clear admin session on `403 ACCESS_DENIED`
    (not `CSRF_REJECTED` or `HTTPS_REQUIRED`).
  - `ui/src/api/license.ts` & locales: add `HTTPS_REQUIRED` and `LICENSE_STORE_UNAVAILABLE` safe reasons and i18n
    messages.
  - `ui/src/index.html`: move bootstrap script inside `<head>` and fix `massdbAppRoot()` for subpaths like `/doris/`
    and nested playground routes.
  - `ui/src/pages/playground/page-side/index.tsx` & `ui/src/pages/legal-notices/index.tsx`: guard `parseFloat` padding
    and clamp resize width; cache successful notice responses with `AbortController` cancellation.
- **FE License core deduplication, performance & HTTP/SQL hardening** (`LicenseCodec.java`, `LicenseVerifier.java`,
  `LicenseClockRepairVerifier.java`, `LicenseTrustStore.java`, `LicenseConfirmationIds.java`,
  `LicensePersistRecord.java`, `LicenseFeCompatibility.java`, `LicenseController.java`, `LicenseCommand.java`,
  `LicenseClock.java`, `LicenseManager.java`, `LicenseSnapshot.java`, `ConnectProcessor.java`, `SqlDialectHelper.java`,
  `NereidsParser.java`, `TableQueryPlanAction.java`, `CopyIntoAction.java`, `ESCatalogAction.java`,
  `AgentTaskCleanupDaemon.java`):
  - Extract shared `LicenseCodec` (strict Jackson `ObjectMapper`, strict UTF-8/ASCII decoding, canonical Base64URL,
    compact JWS splitting, Ed25519 verification, SHA-256 hex encoding, canonical UUID parsing, bounded reads, and
    overflow-safe `awaitAppliedVersion`), eliminating duplicated verification/parsing boilerplate across 8 classes.
  - `LicenseTrustStore.requireSafeReplacement`: enforce cross-purpose key/ID reuse protection across all
    `Purpose.values()` including `Purpose.TRUST`.
  - `LicenseFeCompatibility`: probe distinct peer FE endpoints concurrently via bounded daemon `PROBE_EXECUTOR`
    (with overflow-safe `System.nanoTime()` deadline arithmetic), preventing slow/unreachable peers from starving fast
    peers.
  - `LicenseManager`: switch background 1 Hz membership refreshes to event-driven (`membershipDirty` + 30 s fallback
    reconciliation) and skip `prepareBaseActivation` membership reads when no pending certificate exists; deduplicate
    `cancelIfQueued()`.
  - `LicenseController.checkWriteOrigin`: support reverse-proxy `X-Forwarded-Proto` / `X-Forwarded-Host` /
    `X-Forwarded-Port` (including IPv6 literals) with strict scheme/host/port validation while retaining exact
    same-origin and CSRF header checks.
  - `LicenseClock`: remove dead write-only fields `Anchor.wallMillis` and `Anchor.wallSampleStartNanos`.
  - SQL redactor hot path (`ConnectProcessor`, `SqlDialectHelper`, `NereidsParser`): skip `requiresNativeParser` on
    default Doris dialect (and outside PL/SQL procedures) and defer `isSensitive()` in `parseAllTokens()` to a lazy
    ANTLR lexer error listener so valid Doris SQL performs zero redactor scans.
  - HTTP integration (`TableQueryPlanAction`, `CopyIntoAction`, `ESCatalogAction`, `AgentTaskCleanupDaemon`): redact
    SQL and request bodies in `TableQueryPlanAction` and `CopyIntoAction` logs/error responses; defer `ESCatalogAction`
    body reads until after auth, HTTPS redirect, and `LicenseQueryGuard.checkProtectedRead()` with a 16 MiB size cap
    (HTTP 413); remove the unreachable `PublishVersionTask.getSuccTablets() == null` defensive block from
    `AgentTaskCleanupDaemon` (restoring exact upstream parity).
- **Validation**:
  - **FE**: Checkstyle 0 violations (`fe-core`); 409/409 passing across 35 unit/admission suites + 3/3 passing in
    `LicenseRealAdmissionTest` (412/412 total, including 6 new Phase 2 regression tests).
  - **Web UI**: `npm run build` clean, `npm run check:notices` clean, `npm run test:legal` 4/4 passing,
    `npm run test:license` 58/58 passing.
  - **Build support & Headers**: `build-support/test_product_notices.py` 35/35 passing;
    `build-support/check-source-headers.py` clean (`0 pending, 4 independent Apache, 97 company commercial, 140 upstream`);
    `git diff --check` clean.

## Post-4.0.5 review remediation, benchmark cleanup, and Python HDFS backup rewrite (2026-12-05)

Follow-up engineering review remediation across the post-4.0.5 additions:

- **FE License P0/concurrency/security fixes** (`LicenseClock.java`, `LicenseManager.java`, `LicenseController.java`,
  `LicenseText.java`, `LicensePersistRecord.java`, `LicenseImportState.java`, `LicenseClockRepair.java`,
  `LicenseSqlRedactor.java`, `BackupCommand.java`, `HttpToHttpsJettyConfig.java`):
  - `LicenseClock.freshAnchor`: a clock repair on a follower (or with an unpaired sample) now anchors strictly on
    `facts.highWaterMillis` so a follower's broken local wall clock never enters confirmed time; add `readConfirmed()`
    and `pendingGeneration` fencing (`setPeerVerdictIfCurrent`) so stale async peer `AGREE` verdicts cannot confirm
    a newer lone wall-clock jump.
  - `LicenseManager`: `context()` uses `clock.readConfirmed()` so an unconfirmed startup boot-clock jump cannot
    prematurely activate a future pending renewal; `apply()` clears `uncertainCommit` / `committedPendingApply` when
    superseded by a same-or-higher committed version or deployment reset; `persist()` only sets `committedPendingApply`
    when local `replay()` fails (eliminating transient 503 readiness flicker on healthy commits/watermarks);
    synchronize `onMasterStart()` / `onNonMaster()`, reset `suspectSinceNanos` on role/deployment changes, and publish
    `snapshot` + `clock` atomically via `PublishedState`.
  - `LicenseText.isHex64`: allocation-free SHA-256 hex check replacing repeated `String.matches("[0-9a-f]{64}")`
    regex compilations in `LicensePersistRecord`, `LicenseImportState` and `LicenseClockRepair`.
  - `LicenseSqlRedactor`: recognize `ADMIN CONFIRM LICENSE CLOCK` in `managementPrefix()`.
  - `BackupCommand`: enforce `LicenseQueryGuard.checkProtectedRead()` before dispatching `BACKUP SNAPSHOT`.
  - `HttpToHttpsJettyConfig` & `LicenseController`: enforce `Transport.SECURE` on `POST /api/*` and `PUT /api/*` when
    `enable_https = true`, and reject plaintext HTTP requests inside `LicenseController` with `403 HTTPS_REQUIRED`.
- **FE ReportHandler, StorageMediumMapCache, Cloud & JDBC fixes** (`ReportHandler.java`, `Env.java`,
  `TabletInvertedIndex.java`, `TabletMeta.java`, `Alter.java`, `CloudSystemInfoService.java`,
  `MySQLJdbcExecutor.java`, `JdbcMySQLClient.java`):
  - `ReportHandler`: enqueue via non-interruptible `offer()` before writing `reportTasks` (preventing permanent
    `(beId, reportType)` starvation on interrupted Thrift threads), use `Math.floorMod`, use O(1)
    `getAllClusterBackendsNoException().size()`, and prevent stale out-of-order `TABLET` reports from overwriting newer
    queued report versions.
  - `Env.StorageMediumMapCache`, `TabletInvertedIndex`, `TabletMeta`, `Alter`: switch TTL tracking from wall-clock
    `System.currentTimeMillis()` to monotonic `System.nanoTime()`, return unmodifiable `Map`, preserve SSD medium on
    write-lock timeout instead of caching holes, invalidate cache on `Alter` partition data-property updates, avoid
    caching when disabled, and mark `TabletMeta.storageMedium` `volatile`.
  - `CloudSystemInfoService`: fix `int` subtraction overflow in backend sorting using `Comparator.comparingLong`.
  - `MySQLJdbcExecutor` & `JdbcMySQLClient`: switch `ARRAY_DATETIME_FORMATTER` from `yyyy` to proleptic `uuuu` so
    valid Doris `MIN_DATETIME_V2` (`0000-01-01 00:00:00`) parses cleanly; replace O(depth) `fromJson -> toJson` nested
    array re-serialization and per-row `TypeToken` allocation with a single-pass streaming `JsonReader` decoder (adding
    `VARBINARY` support); harden `dorisTypeToDoris()` for bare `ARRAY`, unsupported array element types, single-arg
    `DECIMAL(p)`, wildcard `DECIMAL(*,*)` and parenthesis slicing.
- **BE horizontal compaction & multi-segment `search()` 3VL fixes** (`be/src/olap/compaction.cpp`,
  `be/src/vec/functions/function_search.cpp`, `be/src/olap/rowset/segment_v2/inverted_index/query_v2/{scorer.h,null_bitmap_fetcher.h,collect/multi_segment_util.h,collect/doc_set_collector.{h,cpp}}`):
  - Restrict `CloudCompactionMixin::construct_output_rowset_writer` inverted-index compaction to `_is_vertical`,
    matching `CompactionMixin`.
  - Slice and shift global NULL bitmaps into each sub-segment's `[0, maxDoc)` coordinate space via
    `SubSegmentNullBitmapResolver` and `FieldNullBitmapFetcher`, collect 3VL NULL bitmaps in the same pass after
    iterating scorers to completion in `collect_multi_segment_doc_set` (and after advancing scorers in the `top_k` path),
    shift local NULL docs back by `+ seg_base`, fix `find_segmented_reader` early `nullptr` return, and enforce
    runtime topology validation instead of `DCHECK`-only checks.
- **FE thread dump summary & obsolete benchmark cleanup** (`tools/fe-thread-dump-summary.py`, `tools/license-checks/`):
  - `tools/fe-thread-dump-summary.py`: preserve and highlight `Found .*Java-level deadlock` sections instead of
    discarding them after `JNI global ref`, support JDK 19+/21 decimal `nid`, run `FOCUS` regexes once per unique
    stack group, and restrict `--lock` matching to lock/monitor addresses instead of `tid`/`nid`/stack pointers.
  - Delete 143 obsolete one-off P0–P4 benchmark files from `tools/license-checks/` (keeping the 5 reusable release and
    public-trust verification scripts and updating `review_public_trust.py`, `README.md`, `dist/source-headers.json`,
    and `.licenserc.yaml`).
- **HDFS backup-restore tool rewritten in Python 3 stdlib** (`tools/backup-restore/{massdb_backup.py,massdb_backup.sh,test_massdb_backup.py,test_massdb_backup.sh,README.md}`):
  - Replace the Bash/`jq` implementation with `massdb_backup.py` (keeping `massdb_backup.sh` as a thin compatibility
    wrapper), eliminating Linux 128 KiB `ARG_MAX` crashes, `O(N^2)` `jq` loops, and unbatched HDFS/MySQL subprocess
    storms; add lock fencing tokens and `-skipTrash` lock cleanup, lock-free read-only `list`, partition-property and
    `BUILD INDEX` change detection for `--reuse-unchanged --quiesced`, batched deletions with `--force-stale` and
    `--gc-orphans`, `--no-reserve-replica`, and post-swap handoff SQL (dynamic partition, colocate, stats, Routine Load
    guidance).
- **Validation**:
  - **FE**: Checkstyle 0 violations (`fe-core`, `jdbc-scanner`); unit tests 409/409 passing across `License*Test`,
    `HttpsStartupTest`, and `ReportHandlerTest`, plus `LicenseRealAdmissionTest` 3/3 passing including the new
    `backupSnapshotIsDeniedWhenLicenseExpired` test; direct runtime probe of compiled `MySQLJdbcExecutor` &
    `JdbcMySQLClient` fixes passing.
  - **BE**: full `ASAN_UT` build (`clang++ 20.1.7`, `/var/local/thirdparty` Thrift 0.16.0) compiled and linked cleanly;
    304/304 GTests passing across 19 suites with zero ASAN/LSAN leaks: `FunctionSearchTest` 71/71 (including new
    `TestMultiSegment3VLNullSemantics` and `TestMultiSegmentIncompatibleTopologyRejected`), 12 `query_v2` suites +
    4 compaction suites (`CloudCompactionTest`, `VerticalCompactionTest`, `TestBaseCompaction`,
    `CumulativeCompactionTest`) (278/278 combined with `FunctionSearchTest`), plus `CloudIndexChangeCompactionTest` 3/3
    and `IndexCompactionTest` 23/23; `clang-format --dry-run --Werror` clean across all 8 modified C++ files.
  - **Tools & Headers**: `tools/license-checks` 19/19 passing, `tools/backup-restore` 10/10 passing,
    `tools/fe-thread-dump-summary.py` deadlock/JDK-21/lock self-check passing, and
    `build-support/check-source-headers.py` clean (`0 pending`).

## License page: plain wording for the deployment, clock, certificate check and import result cards (2026-11-11)

Requested on 2026-11-11: the cards spoke in implementation terms (部署标识, 时钟代次, 同伴墙钟判定, 本机执行拒绝,
公钥集合摘要, 回放缺口, 导入回执 …). The deployment and clock cards were changed first, the other two after a
separate proposal; nothing was hidden.

- `ui/src/pages/license/index.tsx`: the deployment card ("集群授权信息" / "Cluster license details") shows the
  cluster license ID with a copy control, the highest imported certificate number, the number of time repairs and the
  expansion limit (base FE/BE capacity), each with a one-line note; the applied journal version is no longer shown
  there. The clock card ("授权时间" / "License time") opens with one sentence for the state, derived like the server's
  rejection rule (`LicenseClock.isSuspect`): normal, being verified (an in-process jump, not yet used, or a startup
  jump, already used by this FE for admission), a warning (behind, not rejecting: a follower, or a master within its
  settling period), rejecting (master after settling, or a committed suspicion on every FE) or not ready. The facts
  below it are reworded with notes; the startup suspicion flag and the pending age and startup flags are folded into
  the "behind" and "ahead" rows. Durations are shown as hours, minutes and seconds.
- The diagnostics card ("本节点证书检查" / "Certificate check on this FE") opens with normal, a notice (skipped or
  not adopted records) or action needed (isolated slots); the signing key fingerprint shows its first 12 characters
  with a copy control; slot reasons, slot names and gap kinds are translated with the code kept beside them; a gap
  without a journal names none. The receipt card ("导入结果查询" / "Check an import result") states the result of the
  checked import in one sentence (in effect, committed, not in effect with the reason's text, not confirmed yet) and
  keeps status, reason, versions and HTTP status on one "technical details" line; the polling line is hidden when
  nothing is being checked or the result is already shown.
- `ui/public/locales/zh-cn.json`, `en-us.json`: the texts; unused field labels removed.
- `ui/scripts/license.test.cjs`: `U07-plain-deployment-and-clock-cards-en` / `-zh-CN` (wording, copy control, all
  clock states) and `U08-plain-certificate-check-and-import-result-en` / `-zh-CN` (three check states, translated
  slots and gaps, the four receipt results); `U04` follows the new verdict, duration and digest display. All five fail
  on the HEAD bundle.
- `docs/license-management-p2.md`, section 2: which `SHOW LICENSE` field each page label shows.
- Validation (`.build-records/license-ui-plain-cards-20261111/`): build, `check:notices`, `test:legal` 4/4,
  `test:license` 57/57. Real cluster, master and follower, same FE jar with only `static/` swapped: on HEAD the cards
  show the old terms (`run-4-before`); with the change the master's clock reads "正常", the follower, whose clock was
  ahead at startup, "待核实：启动时发现服务器时间比授权时间快 …", both certificate checks "正常", and checking C1's
  fingerprint on the follower "已生效：这次导入已在本节点生效。" (`run-5-after`).

## License review 2026-11-10: L11, FE-to-FE HTTPS trust and FE startup with enable_https (2026-11-11)

The rest of L11, done on 2026-11-11 ("L11 先解决"). It needed the FE to start with `enable_https = true` first.

- `httpv2/config/WebServerFactoryCustomizerConfig.java` (upstream): the HTTPS customizer adds its
  `HttpToHttpsJettyConfig` with `addConfigurations` instead of replacing the list with `setConfigurations`. The
  replacement dropped the WebSocket configuration that Spring Boot's customizer had added, so since the Spring Boot 3 /
  Jetty 12 port (`ff742c44eb1`) every FE with `enable_https = true` exited at startup with
  `WebSocketComponents has not been created`. The extra HTTP connector on `http_port` is kept: FEs fetch metadata
  images from each other over it. Upstream fixed the startup differently (#60369, not picked) and also dropped that
  connector.
- New `massdb/license/LicenseFeTls.java`: the TLS settings of the license module's calls to other FEs. A peer is
  trusted through PKIX over the certificates of this FE's key store (`key_store_path`: key entry chains and trusted
  certificate entries) plus the JVM default trust store, and its certificate must name the registered host or IP
  (Apache `DefaultHostnameVerifier`). The key store is read again when its file changes. Failures are reported as
  `TLS_UNTRUSTED_CERTIFICATE`, `TLS_HOSTNAME_MISMATCH`, `TLS_HANDSHAKE_FAILED` or `TLS_TRUST_UNAVAILABLE`, never with
  the provider's message. Before, only the JVM default trust store was used, so with the usual self-signed or
  private-CA FE certificates every probe and forward failed.
- `LicenseFeCompatibility.probe` (capability proof before initialization, peer clock check, trust digest check) and
  `LicenseController.forward` (follower to master) use it. A probe's TLS failure is diagnosed with one of those
  reasons instead of `PROBE_UNAVAILABLE`. A forward that fails in TLS is still "not connected" (503
  `LICENSE_NOT_READY` / `NOT_SUBMITTED`, retryable) and is now logged at most once a minute with its reason.
- Not done: trusting a peer that presents exactly this FE's own certificate without the name check, for the
  `keytool -genkey` key store of the Doris HTTPS guide copied to every FE. Jetty 12 answers `400 Invalid SNI` to every
  HTTPS request whose host the server certificate does not name, so such a certificate cannot serve the web UI or these
  calls anyway, and Jetty's check was left on.
- `docs/license-management-p2.md`: section 1 gives the certificate requirements with HTTPS; section 3 says a follower
  that does not trust the master's certificate cannot connect.
- Tests: new `massdb/httpv2/HttpsStartupTest` (the real `HttpServer` with HTTPS: HTTPS answers, `http_port` still
  redirects `GET /api/*`), `LicenseFeCompatibilityTest` +3 (key store CA trusted, JVM default alone not, unreadable
  key store, wrong name, untrusted self-signed peer, peer clock over HTTPS), `LicenseControllerTest` +1 (forward to an
  HTTPS master: answered, untrusted, wrong name, one warning). Key stores are made at test time with keytool
  (`LicenseTlsTestKeyStores`). All 5 fail on the unfixed code.
- Validation (`.build-records/license-l11-https-20261111/`): `License*Test` 35 classes and `HttpsStartupTest`, 401
  tests, 0 failures; Checkstyle 0; source headers and `git diff --check` clean. Full FE unit tests: the failing set is
  exactly the 36 cases of the batch 2 baseline (fe-core 5855 tests). Real cluster, three FEs with HTTPS and
  certificates signed by a private CA: with the startup fix alone (`run-2-before`) imports through a follower fail with
  `LICENSE_NOT_READY`, in the API and in the browser, and three 4.0.5-rc01 FEs upgraded to HTTPS never initialize
  License (`PROBE_UNAVAILABLE`); with both fixes (`run-3-after`) both imports are applied on every FE and the upgraded
  cluster initializes in 17 seconds. Controls in both runs: the master's HTTPS port rejecting connections gives
  `NOT_SUBMITTED`; an FE whose key store lacks the CA gives `NOT_SUBMITTED`, and with the fix logs
  `TLS_UNTRUSTED_CERTIFICATE`. On the HEAD jar the FE exits at startup with HTTPS on (`run-0-startup-head`).

## License review 2026-11-10: recheck F2 to F5, the four low-severity leftovers (2026-11-11)

The remaining findings of the recheck at b73dcff7ab2 (`.build-records/license-ui-recheck-20261111/`).

- F3, `LicenseManager.ClockStore.compareAndSet`, `LicenseClockRepair`: the L4 fix did not reach the clock paths. A
  clock challenge, clock repair or watermark whose write was refused before the journal (not the master, an earlier
  commit pending, the host refused) was still reported as `LICENSE_COMMIT_UNCERTAIN` / `UNKNOWN`. `StoreException` now
  says when nothing was committed, and `LicenseClockRepair.commit` answers `STORE_UNAVAILABLE`, that is 503
  `LICENSE_STORE_UNAVAILABLE` / `NOT_SUBMITTED`; the challenge stays current, so the same ticket can be sent again.
  An attempted write that failed is still uncertain.
- F4, `ui/src/pages/license/index.tsx`: the manual receipt query cleared the receipt before asking, so the U2 fix had
  nothing to keep. A receipt on screen for the queried fingerprint now stays until the answer replaces it; a receipt
  for another fingerprint is still cleared.
- F5, `ui/src/pages/playground/page-side/index.tsx`: the sidebar keeps the width the user chose and draws it capped by
  the current limit, so a window narrowed for a while gives the width back when it widens; a drag still starts from
  the drawn width.
- F2, `docs/license-management-p2.md` section 4: since the L1 fix only a watermark ahead of this process's confirmed
  time is compared with the startup tolerance. The manual said every watermark a follower replays is; it now says
  that a running follower's wall-clock rollback is judged by the in-process tolerance. No code change.
- Tests: `LicenseManagerTest.clockChallengeAndRepairRefusedBeforeTheJournalWriteAreNotSubmitted`;
  `ui/scripts/license.test.cjs` (the three U2 cases expect the receipt kept after the manual query);
  `ui/scripts/legal-notices.test.cjs` (the sidebar case widens the window again).
- Validation (`.build-records/license-recheck-lows-20261111/`): on the unfixed code the Java case fails (`UNKNOWN`
  where `NOT_SUBMITTED` is expected) and the UI cases fail (receipt status empty; sidebar 387 px where 480 px is
  expected). Fixed: `License*Test` 35 classes, 396 tests, 0 failures; Checkstyle 0; source headers and
  `git diff --check` clean; UI build, `check:notices`, `test:legal` 4/4, `test:license` 53/53. Real cluster (three
  FEs, one BE, browser): the batch 3 UI drill passes 7/7 on the fixed jar, and the manual receipt query through a
  follower without a master now keeps the `APPLIED` receipt (empty on b73dcff7ab2). F3 and F5 on a real FE
  (`f3_f5_drill.py`): F3 by fault injection, because the refusal needs the master role to be lost between the
  leadership check and the journal write and a master that loses its role exits the process; a drill agent makes
  `EnvLicenseHost.commit` refuse while a switch file exists. The refused clock challenge is answered 503
  `LICENSE_COMMIT_UNCERTAIN` / `UNKNOWN` on f603a482048 and 503 `LICENSE_STORE_UNAVAILABLE` / `NOT_SUBMITTED` on the
  fixed jar; in both nothing is applied, the license stays valid and the challenge is issued once the switch is
  off. A real repair ticket for that challenge (issuer `repair-sign`, self-use time-repair key) gets the same two
  answers on the API and as `ADMIN REPAIR LICENSE CLOCK` (6203 / HY000), the clock epoch stays 0 while refused,
  and the same ticket repairs the clock (epoch 1, receipt confirmed) once the switch is off. F5 in the browser: dragged to 480 px at 1920 px, narrowed to 1000 px (387 px), widened again: 387 px before,
  480 px after.

## License review 2026-11-10: recheck F1, a new master's startup clock candidate (2026-11-11)

Found by the recheck of the review fixes at b73dcff7ab2 (`.build-records/license-ui-recheck-20261111/`).

- `LicenseClock.setEnforced`: when an FE becomes the master, the settling period of its startup candidate (a boot wall
  clock ahead of the watermark) starts again. Its age used to count from the boot, so a follower that had run longer
  than the settling period confirmed the candidate on its first observation as the master, before any peer was asked,
  and the next watermark carried that clock to every FE. Now the peer check runs first: an outlier is never confirmed
  automatically, agreeing peers confirm at once, and without a verdict the candidate is confirmed one settling period
  after the role change. Admission on that FE still follows the candidate, as before.
- `LicenseClockTest`: `followerStartupCandidateWaitsForASettlingPeriodAsMasterBeforeItIsConfirmed` fails on the
  unfixed code (`FORWARD_CONFIRMED` where `NONE` is expected).
- `docs/license-management-p2.md`, section 4: the startup settling paragraph describes the role change.
- Validation (`.build-records/license-f1-20261111/`): `License*Test` 35 classes, 395 tests, 0 failures; Checkstyle 0;
  source headers and `git diff --check` clean. Real cluster, four FEs, the follower fe3 booted 2 days ahead and made
  the master after the settling period: on b73dcff7ab2 every FE reports the license expired 3 seconds after the
  failover (`run-3-before`); on the fixed jar fe3 stays pending with an OUTLIER verdict for 5 minutes, the other FEs
  keep real time and a valid license, and correcting fe3's clock discards the candidate (`run-4-after`). The
  2026-11-10 clock drill (L1, L2, D1 to D3) passes all 35 checks on the fixed jar (`run-5-clock`).

## License review 2026-11-10: manual for L10, trust manifest rollback (2026-11-11)

- `docs/license-management-p2.md`: the rest of L10 is documented instead of changed, as decided on 2026-11-11. Section 1
  says that signed trust manifests only add keys and that a key can be withdrawn only by a new program version that
  drops it together with the trust key that signed any manifest containing it, because the FE keeps no manifest
  sequence and an operator can restore an older manifest. The residual-risk paragraph records that a leaked key added
  by a manifest stays usable until the site runs such a version, and why no manifest sequence check is made. The
  `schema_version` part of L10 was fixed in 9bc59616f6e. No code changes.

## License review 2026-11-10: manual for L3, L7 and L11 (2026-11-11)

- `docs/license-management-p2.md`: L3 (an image dump on the master holds the license commit queue) is kept as designed
  and documented instead: section 5.1 now says that during a dump on the master, certificate commits, member changes
  and base-capacity switches are turned away with `LICENSE_MANAGEMENT_BUSY` after 5 seconds and must be redone after
  the dump, that watermarks are only postponed, and that dumps should not run on the master. Section 3 describes the
  5-second queue bound of L7 and the `NOT_SUBMITTED` answer of a follower that cannot reach the master (L11), both
  committed in 9bc59616f6e, which had left the manual describing the earlier behaviour. No code changes.

## License review 2026-11-10: superseded certificates, L9 (2026-11-11)

L9 of the 2026-11-10 License/UI review, decided on 2026-11-11: an older certificate is rejected outright.

- `LicenseImportPolicy`, `LicenseImportState`, `LicenseErrorCode`, `LicenseManager`: a valid certificate whose sequence
  is not above the highest accepted one and that matches no receipt or slot was answered 503
  `LICENSE_IMPORT_HISTORY_UNAVAILABLE` / `UNKNOWN` (SQL 6204), because its receipt might have been evicted. Every
  acceptance appends a receipt and is the only way the highest sequence rises, and receipts are evicted only above
  1,024, after which there are always 1,024; so with fewer receipts, the newest holding the highest sequence
  (`LicenseImportState.isReceiptHistoryComplete`), the certificate provably was never accepted. Validation and import
  now answer 409 `LICENSE_IMPORT_SUPERSEDED` / `NOT_SUBMITTED`, not retryable (SQL 6202 / 45000). With an incomplete
  history the answer is unchanged, and so is the receipt query by fingerprint. The persisted format is unchanged.
- `ui/src/api/license.ts`, `ui/public/locales/{en-us,zh-cn}.json`: the reason is accepted and explained ("superseded,
  will not be accepted, do not retry; import a certificate with a higher sequence").
- `docs/license-management-p2.md`: the error table and the list of non-retryable reasons include the new reason.
- Tests: `LicenseImportPolicyTest` (new case; the maximum-sequence case now expects the new reason),
  `LicenseManagerTest` (the validate and import matrix expects 409 / NOT_SUBMITTED / SQL 6202 for a never accepted
  lower sequence), `LicenseSqlCommandTest`, `ui/scripts/license.test.cjs` (rejection at validation and at import).
- Validation (`.build-records/license-l9-20261111/`): the three Java and two browser cases fail on the unfixed code and
  pass on the fixed one; `License*Test` 35 classes, 394 tests; `test:license` 53/53, `test:legal` 4/4,
  `check:notices`; the full FE unit test run fails exactly the 36 baseline cases; Checkstyle and the source-header
  check pass. On a real FE that had imported sequence 5, a never imported sequence 3 was answered 503 `UNKNOWN`
  (SQL 6204, "history cannot confirm") before the fix and 409 `LICENSE_IMPORT_SUPERSEDED` (SQL 6202, "superseded, do
  not retry") after it, through the API, SQL and the License page, with screenshots.

## License review 2026-11-10: hardening L5, L6, L7, L8, L10 and L11 (2026-11-11)

The part of batch 4 of the 2026-11-10 License/UI review that needs no product decision. L3, L9 and the manifest
freshness part of L10 are not changed.

- `LicenseManager` (L5): the all-FE initialization probe caught only `RuntimeException`, so an `Error` left
  `maintenancePending` set and that master never queued maintenance again, nor initialized the deployment. The probe
  now resets the flag in `finally`. An unchecked exception in the maintenance body escaped to the executor and was
  printed through `System.err` every round; it now gets the rate-limited maintenance warning, which names the throwing
  frame (`Class.method:line`, never the message). An `Error` is logged and rethrown.
- `LicenseManager` (L6): replaying another deployment's `INITIALIZE` cleared the clock, the clock repair state and
  the verified state before applying the record. If the apply failed and the operation was skipped on replay, the FE
  ran without a clock (queries `LICENSE_NOT_READY`, a null pointer per maintenance round on a master). The new state
  is now built first and replaces the current one only after everything fallible has succeeded.
- `LicenseManager` (L7): member changes, the image dump and management calls waited without a bound for the single
  license commit thread. A caller whose work is still queued after 5 seconds now has it removed, so it never runs,
  and gets `LICENSE_MANAGEMENT_BUSY` (`NOT_SUBMITTED`, retryable; HTTP 429, the image dump an I/O error). Work that has
  started is waited for, since the journal bounds it, so no new `UNKNOWN` outcome is introduced.
- `LicenseFeCompatibility` (L8): the master's peer clock check added half a round trip to each peer's reading but
  compared it with its own clock read before all probes, so every peer looked ahead by the time spent on earlier
  probes, up to the 10 second probe budget. Each reading is now compared at the midpoint of its own round trip;
  readings beyond `LicenseClock.MAX_MILLIS` are ignored. The wall-clock reads of the check and of the capability
  response go through `LicenseClock.SYSTEM`, which outside the clock drills is the OS clock.
- `LicenseTrustStore` (L10): the `schema_version` of a signed trust manifest was compared with `intValue()`, so
  4294967297 read as 1; it is compared as a long.
- `LicenseController` (L11): a follower answered every failed forward with `LICENSE_SUBMISSION_UNKNOWN` / `UNKNOWN`,
  also when the connection to the master was refused or timed out and nothing was sent. The forward now records when
  the connection (including the TLS handshake) is up; a failure before that is 503 `LICENSE_NOT_READY` /
  `NOT_SUBMITTED` (retryable). The import and repair receipt queries keep `UNKNOWN`, because their
  `submission_status` describes the queried submission. The trust store used for HTTPS between FEs is unchanged.
- Tests: `LicenseManagerTest`, `LicenseFeCompatibilityTest`, `LicenseTrustStoreTest` and `LicenseControllerTest` add one
  case per change (two for L5); an existing queue-slot case keeps its queued calls queued with a longer wait.
- Validation (`.build-records/license-batch4a-20261111/`): the seven new cases fail on the unfixed product code and
  pass on the fixed one; `License*Test` 35 classes, 393 tests pass; the full FE unit test run fails exactly the 36
  cases of the batch 2 baseline (fe-core: the three that also fail on upstream 4.0.5); Checkstyle and the source-header
  check pass. On a real four-FE cluster the unfixed jar called a healthy master the outlier for a cluster-wide clock
  correction while one peer's HTTP port dropped connections, and answered `UNKNOWN` to an import that never left the
  follower; the fixed jar confirmed the correction within 4 seconds and answered `NOT_SUBMITTED`, with screenshots. The
  2026-10-23 clock drills D1 to D3 pass again on the fixed jar (35 checks).

## License review 2026-11-10: Web UI fixes U1 to U3 (2026-11-10)

Batch 3 of the 2026-11-10 License/UI review.

- `ui/src/index.html` (U1): the inline script that sets `<base>` took the last path segment equal to a route name as
  the application root, so refreshing `/Playground/structure/<database>` for a database named `home`, `login`,
  `legal-notices`, `Playground`, `System`, `QueryProfile`, `Session`, `Configuration` or `License` loaded the
  entry script from `/Playground/structure/` and left a blank page. `massdbAppRoot()` now takes the shortest prefix
  after which the rest of the path is one application route (`Playground` takes up to two further segments,
  `QueryProfile` one, the other pages none), so such databases stay below the root while proxy prefixes that contain
  route names (`/System/home/team/`) keep working; other paths keep the previous rules. A proxy prefix ending in
  `Playground`, `QueryProfile` or `Playground/<one segment>` is ambiguous and not supported.
- `ui/src/pages/license/index.tsx` (U2): a receipt query (automatic polling or the manual query) that fails with an
  HTTP error carrying no fingerprint, such as the 503 `LICENSE_NOT_READY` / `NOT_SUBMITTED` of a follower without a
  reachable master, no longer replaces the receipt shown for the submission; the error is shown with the new notice
  `license.receiptUnconfirmed` (en-us and zh-cn) and polling stops as before. The import response itself is still
  shown as returned.
- `ui/src/pages/playground/page-side/index.tsx`, `index.less` (U3): the sidebar's upper limit was 480 px in the
  resize state but `max-width: 40%` in the stylesheet, so in a window where 40% is narrower the state grew past the
  drawn width and the next drag back did nothing until it caught up. The limit is now computed once, as the smaller
  of 480 px and 40% of the Playground row, follows the row's size and also clamps the current width; the stylesheet
  sets no maximum.
- Tests: `ui/scripts/legal-notices.test.cjs` evaluates the inline script of `src/index.html` and of the built
  `index.html` for route-named databases under every deployment prefix, loads and reloads those Playground pages in a
  browser, and drags the sidebar at 1000 and 1920 px and after narrowing the window; `ui/scripts/license.test.cjs`
  adds the receipt cases for a committed, an unknown and an applied submission.
- Validation with Node 22.23.2 after `npm ci`: the six new cases fail on a build of the unfixed sources and pass on the
  fixed one; `test:legal` 4/4, `test:license` 51/51, `check:notices`, the source-header check pass. A real three-FE
  cluster served the unfixed and then the fixed UI from the same FE jar (`.build-records/license-ui-batch3-20261110/`):
  all three defects reproduced (blank refresh directly and behind `/proxy/` and `/System/home/team/`, a 387 px
  sidebar that did not move back, an applied certificate shown as `NOT_SUBMITTED` by a follower without a master) and
  were gone after the fix, with screenshots.

## License review 2026-11-10: L14 test gaps, clock role fixes, refused commits and licensed unit tests (2026-11-10)

Fixes for L1, L2, L4 and L12 of the 2026-11-10 License/UI review, and the L14 tests that reproduce them.

- `LicenseClock` (L1, option A): `applyCommitted` judges a watermark by the 5-minute startup tolerance only when it is
  ahead of this process's confirmed time. The master applying its own watermark after an in-process wall-clock
  rollback stays under the 12-hour rollback tolerance instead of denying every query with `CLOCK_SUSPECT`; a replayed
  or replicated watermark ahead of the wall clock is still suspect beyond 5 minutes. The startup anchor is unchanged.
- `LicenseClock` (L2): only an enforced clock (the serving master) confirms a forward wall-clock correction. On a
  follower `observe()` no longer tracks an in-process forward jump, and the startup candidate only follows the wall
  clock for admission. `setEnforced` drops an in-process candidate and the peer verdict on every role change, so a
  promoted follower starts the peer check from scratch; the startup candidate is kept (restarting never buys time).
- `LicenseManager`, `EnvLicenseHost`, `EditLog.logLicense` (L4): a journal write refused before anything is written
  (lost leadership, invalid operation) throws `LicenseManager.NotCommittedException`. `persist()` reports it as
  `NOT_SUBMITTED` (`LICENSE_NOT_LEADER` or `LICENSE_MANAGEMENT_UNAVAILABLE`) and no longer records an uncertain
  commit, so queries keep running and the next maintenance round retries. Any other commit failure stays uncertain.
- `TestWithFeService`, `DorisHttpTestCase` (L12): upstream tests run as a licensed cluster through a
  `LicenseManager.queryStatus()` mock-up installed by the base class; `validLicenseFixture()` returns false in the
  license tests that keep the real unit-test status or set it themselves. `OldCoordinatorTest` is back to the
  upstream text because its fixture moved to the base class. `FederationBackendPolicyTest` gives its `@Mocked Env`
  a license manager that runs the dropped backend's membership change.
- `ExpressionParserTest`: the expected-token list of the `3 += 2` syntax error now starts with the seven license
  keywords that `DorisLexer.g4` defines before `LEFT_PAREN`; parsing is unchanged. `CloudGlobalTransactionMgrTest`:
  the test part of upstream #61881 (from the branch-4.1 backport `291f6869f78`), which the backport `5abf4fdd0d5`
  had omitted, so the abort tests mock the transaction state the fix reads first.
- Tests (L14 rows 1–5): `LicenseClockTest` and `LicenseManagerTest` gain the L1, L2 and L4 reproductions, unequal
  tolerances, a configurable master role in the fake host and a pre-write refusal; `LicenseClockRepairTest` drops
  tautological assertions in favour of `LicenseManagerTest.clockRepairNeverMakesAnExpiredLicenseValid`; new
  `LicenseRealAdmissionTest` and `http/LicenseQueryPlanHttpAdmissionTest` run the real guard on real plans.
- Validation on JDK 17: the five L1, L2 and L4 reproductions fail before the fixes and pass after them; `License*Test`
  (35 classes, 386 tests) and the 10 upstream classes L12 had broken pass; the full FE run leaves only the three fe-core
  failures that upstream 4.0.5 also has (5840 tests); Checkstyle and the source-header check pass. A real-cluster drill
  of the L1 and L2 steps and the 2026-10-23 clock drills D1 to D3 passed all 35 checks in one run
  (`.build-records/license-review-fix-drill-20261110/`).

## License key rotation order, hourly digest check and latency comparison recorded (2026-10-24)

Documentation only; no code change. `docs/license-management-p2.md` section 1 gains the order for rotating the signing
and trust keys and retiring the old ones (manifest signed by the built-in trust key first, new certificate second,
package with the new constants third, manifest line removed last; an FE upgraded too early is INVALID until the new
certificate arrives by replay; a manifest-added trust key cannot sign the next manifest). `docs/license-review-20261022.md`
records the real-cluster drills behind it (`.build-records/license-trust-rotation-drill-20261024/`), the observation of
the master's hourly trust-digest comparison, and the FE latency comparison between the 2026-10-21 package jars and the
current ones (`.build-records/license-perf-comparison-20261024/`: no measurable difference on SELECT 1, a one-BE point
count and SHOW FRONTENDS).

## License page clock and diagnostics cards, residual-risk statement (2026-10-24)

Follow-up of review batches 1 and 2 (`docs/license-review-20261022.md`): the status fields added on 2026-10-23 become
visible, and the one anti-cloning decision still open is recorded. No FE Java change.

- `ui/src/api/license.ts`: the response whitelist accepts `confirmed_utc`, the `clock_*` flags and counters,
  `clock_peer_verdict` (enum), `trust_sha256` (64 hex digits), `invalid_slots` (`{slot, key_id, reason}` with a code-shaped
  reason, otherwise `UNKNOWN`), `replay_gaps`, `ignored_records` and `recent_replay_gaps` (`{journal_id, op_code, kind,
  wall_millis}`); nothing outside these shapes reaches the page.
- `ui/src/pages/license/index.tsx`, `index.less`, `ui/public/locales/*.json`: a "Clock" card (confirmed time, peer
  verdict, local/startup/committed suspicion, enforcement, settling, pending forward correction) next to the deployment
  card, and a "Diagnostics of this FE" card (trust digest, replay gap counts, isolated slots with a warning and one row per
  slot, recent replay gaps). Booleans and the peer verdict are translated. `ui/scripts/license.test.cjs` adds a browser
  contract case for both cards and for the shape filtering (48 cases).
- `docs/license-management-p2.md` section 1 states the security boundary and the accepted residual risk: a cluster cloned
  through its metadata keeps using the certificate for its validity, renewals can be copied the same way; the first
  certificate is issued for the contract term and no lineage check is done at renewal. `docs/license-review-20261022.md`
  records the decision and the 2026-10-24 real-cluster drill of R1, M2 and M3 (`.build-records/license-batch2-drill-20261024/`).

## License review batch 2: signed trust manifests, trust diagnostics and retry hints (2026-10-23)

Batch 2 of `docs/license-review-20261022.md`: R1 (signed trust manifests, decided for the commercial setting), M2
and M3, without R5: the pre-assigned deployment id was implemented and then withdrawn on the maintainer's decision,
because it would make a certificate reusable on another cluster by copying one configuration line; the deployment
id stays generated by the cluster at initialization and cloning a cluster through its metadata is recorded as out
of scope for now. The persisted record shape is unchanged.

- `LicenseTrustStore`, `LicenseManager`, `EnvLicenseHost`, `fe-common` `Config`, `tools/license-issuer`: a third key
  purpose `trust` with a pinned built-in key (`self-use-trust-20261023`, kept out of the shipped plain manifest that
  earlier FEs parse); `verifySigned` accepts a compact JWS manifest (`massdb-trust+jws`, payload `schema_version`,
  `issued_at`, `sequence`, `keys`) signed by a built-in trust key and `extraKeys` lists what a plain manifest would
  add. `loadTrust` merges only the signed manifest from `massdb_license_trust_manifest_signed`; the plain
  `massdb_license_trust_store_file` is compared with the built-in keys and anything else is ignored with one warning,
  so an operator can no longer make the FE trust a self-generated signing key. The issuer gains `trust-sign` and
  `trust-verify`, `export-trust` accepts the `trust` purpose, and `Host.builtInTrust()` lets tests substitute their
  own root (R1).
- `LicensePersistRecord`, `LicenseConfirmationIds`, `LicenseManager`, `MetricRepo`, `LicenseFeCompatibility`,
  `EnvLicenseHost`: an isolated slot is recorded as `{slot, key_id, reason}` using the key id named in the JWS
  header (`keyIdHint`, diagnostics only) and the verification or consistency reason; the manager logs it once per
  change with the local `trust_sha256`, the status view adds `trust_sha256` and `invalid_slots`, and the gauge
  `license_invalid_slots` counts isolated slots. Once an hour the master compares every FE's `trust_sha256` through
  the capability probe (`trustDigestMismatches`) and only warns (M2).
- `LicenseManagementException`, `LicenseQueryGuard`, `LicenseController`: `LICENSE_NOT_READY` carries
  `retry_after_seconds = 30` (HTTP `Retry-After` included) on management failures and protected-read denials; the new
  unauthenticated `GET /api/license/health` answers 200 `READY` or 503 `NOT_READY` with `Retry-After` and no license
  detail, for load balancers (M3). The UI client whitelists `retry_after_seconds` and `trust_sha256`.
- Management manual sections 1, 3 and 5, `conf/fe.conf` and the issuer README describe the signed manifest, the
  retry hint, the health route and the trust diagnostics.

## License gap-tolerant replay, self-healing clock and pinned trust keys (2026-10-23)

Batch 1 of the remediation design in `docs/license-review-20261022.md` (R2, R3 items 1 to 6 and 8 to 11, R4, the
minor items and the M1 manual constraint). The persisted record shape is unchanged; every earlier licensed FE replays
the new records.

- `LicenseTrustStore`: the two self-use public keys (kid, purpose, SPKI) are Java constants and `builtIn()` is built
  from them; a same-named file placed ahead of `doris-fe.jar` on the classpath can no longer replace the built-in
  trust. The classpath resource stays only as the source of the packaged `conf/massdb-license-trust.json`; a test pins
  the resource bytes to the constants.
- `LicenseManager`, `LicensePersistRecord`, `LicenseClock`, `Env`, `EditLog`: gap-tolerant replay. Every license
  record is a full snapshot, so replay accepts any newer record of the same deployment (bootstrap unchanged,
  activation never regressing) without requiring contiguous versions; older or equal versions and other deployments'
  later records are ignored and counted, and another deployment's INITIALIZE is adopted as a master
  re-initialization. `clock.version` equals the record version (`alignClockVersion`); replicated clock facts apply
  leniently and never throw into replay, a same-epoch lower watermark only aligns the version, an older epoch or
  authorization is ignored. Skipped journals (`force_skip_journal_id`, `skip_operation_types_on_replay_exception`)
  and a 141 image without the module are recorded as replay gaps (`recordLicenseReplayGap`, shown by `SHOW LICENSE`
  as `replay_gaps`, `recent_replay_gaps`, `ignored_records`) instead of the persistent incomplete flag, which is
  removed together with `markLicenseRecoveryIncomplete`; the image boolean is always written `false` and a legacy
  `true` is only reported. `LicenseFeCompatibility.unregisteredGroupMembers` probes BDBJE replication group members
  that the frontends map does not list before initialization.
- `LicenseClock`: rewritten around a confirmed trusted time. Forward wall-clock corrections are pending until they
  have held (5 minutes within the rollback tolerance, otherwise 1 hour), the other FEs agree or an administrator
  confirms, and are discarded when taken back; admission, imports and watermarks use the confirmed time. Rollback
  suspicion is re-evaluated on every read and clears by itself; the in-process check uses
  `massdb_license_clock_rollback_tolerance_seconds` (12 hours) and the startup anchor and replayed watermarks use
  `massdb_license_clock_startup_tolerance_seconds` (5 minutes, capped at 1 hour). A wall clock ahead of the restored
  watermark counts for admission at once but enters watermarks only after `massdb_license_clock_settling_seconds`
  (10 minutes, capped at 1 hour), during which a rollback suspicion only warns. Suspicion denies queries only on the
  serving master (`setEnforced`); a replicated master suspicion (`setCommittedSuspect`) denies everywhere.
  `prepareCheckpoint` always returns the confirmed time, so watermarks flow in every state. A wall clock ahead by
  less than one second (`MIN_FORWARD_MILLIS`, the jitter left when a wall clock returns from a rollback) is never a
  pending correction; the first real-cluster drill showed such a candidate blocking a real jump behind it.
- `LicenseManager`: `clockSettings()` from `Config`; the master persists a settled suspicion only after it has held
  five minutes and the peers do not call it an outlier, and writes `withClockCleared` (INTEGRITY, same shape) once
  its wall clock is back; `observeClock` tracks pending corrections and runs the peer clock check on the verification
  executor at most once a minute; new action `CLOCK_CONFIRM` (`ADMIN CONFIRM LICENSE CLOCK`,
  `POST /api/license/clock/confirm`); status gains `clock_*`, `confirmed_utc` diagnostics; watermark interval from
  `massdb_license_watermark_interval_seconds` (600 s, 60 to 3600); failed initialization probes back off up to
  60 seconds.
- `LicenseFeCompatibility`: the capability response adds `wall_time_millis`; `peerClockVerdict` compares the master
  with the other registered FEs (AGREE, OUTLIER or UNKNOWN with fewer than three voters or without a majority).
  `EnvLicenseHost` implements `Host.peerClockVerdict`.
- `LicenseController`, `DorisLexer.g4`, `DorisParser.g4`, `LogicalPlanBuilder`: the confirm route and SQL command;
  `CONFIRM` is a new non-reserved keyword.
- `AuditLogHelper`: reuse the statement's cached redaction (`OriginStatement.getSafeSql`) instead of scanning the
  SQL text again.
- `fe-common` `Config`, `conf/fe.conf`: the four clock knobs. Management manual: rewritten clock section (tolerances,
  pending corrections, settling period, peer check, confirm command, when a ticket is still needed), replay gaps
  instead of the incomplete flag, mixed-version note, dump constraints for Observers and the FE role replay reason
  for keeping the Env monitor.
- Tests: `LicenseClockTest` rewritten for the confirmed-time model; manager, persistence, repair, snapshot, parser,
  controller and compatibility tests updated or extended (gap tolerance, deployment reset, suspicion persistence and
  clearing, follower reporting, pending confirmation, peer verdicts, replication group probe).

## License downgrade safety, built-in public keys and no import-time FE check (2026-10-16)

- `LicenseImportPolicy`: reject a candidate that starts in the future with a lower FE or BE limit than the retained
  active or base certificate (`RENEWAL_REDUCTION`). Licensed FEs released before 2026-10-15 stop when they recover
  such a pending state, so new metadata stays readable by every earlier licensed version and a whole-cluster
  downgrade is not affected by license data. Lower limits must start immediately. Recovery still accepts such a
  pending if an earlier version wrote it, and the persisted record shape is unchanged (pinned by a test).
- `LicenseTrustStore`, `LicenseManager`: ship the self-use public-key manifest inside `doris-fe.jar`
  (`massdb/license/builtin-trust.json`, the same bytes as the packaged `conf/massdb-license-trust.json`). The external
  manifest becomes optional and only adds keys; a missing, malformed or conflicting file is logged and ignored instead
  of leaving licensing unready. Packages keep shipping the file and the `fe.conf` line because earlier FE versions read
  only that file.
- `LicenseManager`, `LicenseFeCompatibility`, `LicensePersistRecord`: imports no longer probe other FEs, no longer
  compare `doris-fe.jar` or trust-file digests and no longer hash the JAR; offline FEs and different JAR bytes do not
  block imports. New import records store a null `rollout`. Only the one-time deployment initialization still probes
  every registered FE, and only for the license module, so an upgrade from a version without it cannot leave an old FE
  unable to replay. The capability endpoint reports `package_sha256` as null and `trust_sha256` as the effective key
  set digest.
- `fe-common` `Config`, `conf/fe.conf`: describe the trust file as optional and the management port map as used only
  for initialization. UI: add Chinese and English text for the future-reduction rejection.
- Update the P0 contract, import core, management manual, earlier plans, the issuer README (lower limits must start
  immediately; key rotation keeps old keys) and add `docs/license-downgrade-trust-compat-plan-20261015.md`.
- Management manual: add the operator procedure for a lower future pending that an earlier FE already wrote (detect
  it, replace it with an immediate certificate, roll the journal, confirm a covering image on every FE, then
  downgrade), with the affected downgrade targets, and record the real single-FE and three-FE drill in the plan.

## License replacement renewal (2026-10-15)

- `LicenseImportPolicy`: a valid certificate with a higher sequence now replaces every accepted active and
  pending promise. Remove the coverage, feature and quota preservation checks (`preserveCoverage`,
  `requireCoverage`), the unexpired-quota floor in `requireCapacity` and the quota comparison in
  `promotedBase`; admission keeps every other check and requires only registered plus reserved members to fit.
  `Prepared` now carries fixed `changes` (`EXPIRY_SHORTENED`, `COVERAGE_GAP`, `FE_LIMIT_REDUCED`,
  `BE_LIMIT_REDUCED`, `PENDING_DISCARDED`, `FEATURES_REMOVED`) that report reductions without rejecting them.
- `LicenseImportState`: recovery no longer compares quotas across slots; per-slot verification, sequence order,
  base marker and receipt identity checks are unchanged. `RENEWAL_REDUCTION` is no longer produced but stays in
  `LicenseErrorCode` and the UI reason list for older clients and historical logs.
- `LicenseManager`: validate and fresh import responses include `changes` (SQL shows it as one JSON value row,
  HTTP and forwarding pass it through); import also reports `coverage_gap_seconds`. Receipts, persisted record
  format, query admission, ADD capacity and the FE package gate are unchanged.
- `tools/license-issuer`: `check_renewal` keeps identity, sequence and `license_id` checks and returns the same
  change codes relative to `--previous`; `sign` prints them in its JSON result and a stderr notice.
- UI License page: the response whitelist accepts a validated `changes` list; the import dialog and the receipt
  card show it with Chinese and English texts. Browser contract cases cover shortened, reduced and discarded
  pending hints and malformed change shapes.
- Rewrite the policy, manager and issuer tests that asserted the old preservation rules, add M17 cases, and
  update the P0 contract, import-core and management documents, the execution plan, the issuer README and the
  2026-09-30 record (kept as history). The execution plan and acceptance record is
  `docs/license-renewal-replacement-plan-20261015.md`.
- Validation on JDK 17.0.4: Checkstyle, FE package and 352 tests in 33 `License*Test` classes pass; issuer
  tests (32) pass; the UI build, notice check, legal test and 45 License browser cases pass. A real single-FE run
  covered SQL, HTTP and the real License page, restarts from journal and a checkpoint image, and replay by the
  previous package (accepted for an immediate shortened replacement, refused with process exit for an overlapping
  lower pending). Live BE migration, multi-FE failover, mixed packages and performance were not run.

## HDFS table backup tooling (2026-10-12)

- Add a Bash tool using mysql, HDFS CLI and jq under `tools/backup-restore/` for
  per-table native HDFS backups, complete daily recovery-point manifests, and
  reference-aware retention. Default to full backups; permit reuse of verified
  unchanged tables only inside an explicitly maintained quiescent window.
- Restore historical data and schema into a new table, wait for completion, and
  generate a separate atomic swap statement that retains the previous table.
  Add repository identity checks, an HDFS lock, pinned recovery points, and
  failure-path tests. Register the independent tool and tests under the existing
  company commercial source-header policy; preserve upstream database behavior.
- Document deployment, credentials, scheduling, HDFS capacity, cleanup and real
  restore-drill requirements. Offline checks do not establish production backup
  throughput, live HDFS interoperability, or the requested recovery time.

## License code relocation (2026-10-10)

- Move `LicenseCommand` and `LicenseController` from the upstream `nereids...commands` and
  `httpv2.rest` packages into `org.apache.doris.massdb.license`, together with the four license
  tests that only use public API (`LicenseControllerTest`, `LicenseTableQueryPlanAdmissionTest`,
  `LicenseExternalHttpAdmissionTest`, `LicenseOverwriteAdmissionTest`). Behaviour, SQL grammar,
  HTTP routes and persisted formats are unchanged.
- `fe/fe-core/src/main/java/org/apache/doris/httpv2/HttpServer.java`: declare
  `scanBasePackages = {"org.apache.doris.httpv2", "org.apache.doris.massdb.license"}` so the
  relocated controller is still registered; the original package stays in the scan.
- `fe/fe-core/src/main/java/org/apache/doris/catalog/Env.java`: replace the anonymous
  `LicenseManager.Host` with `org.apache.doris.massdb.license.EnvLicenseHost` and expose
  `isLicenseLeadership()`; the host delegates to the same Env state as before.
- `fe/check/checkstyle/checkstyle.xml`: the commercial-header allow list now names only the seven
  tests that must stay in upstream packages for package-private or protected access
  (`LicenseCtasAdmissionTest`, `LicenseExportAdmissionTest`, `LicenseExportSchedulerTest`,
  `LicenseInsertAdmissionTest`, `LicenseQueryExecutionTest`, `LicenseQueryRetryTest`, and
  `http/LicenseQueryPlanHttpAdmissionTest`, added 2026-11-10 because `DorisHttpTestCase` is
  package-private).

## License operating-limit clarification (2026-10-05)

- Document that manual image dumps occupy the management queue while waiting
  for metadata locks and writing the image, and pause local follower/observer
  replay while holding the Env monitor. Explain maintenance scheduling and why
  an HTTP timeout does not prove cancellation or completion.
- Clarify bounded read-only receipt polling, conditional initialization before
  certificate import, journal-based rollback boundaries, and recovery choices
  after failed master promotion. Distinguish the tested explicit Manager close
  API from the production shutdown hook, which does not invoke it.
- This follow-up changes documentation only. Retain the previously tested
  product artifacts and behavior; validate documentation paths, source headers
  and whitespace without claiming another product-test or performance run.

## License follow-up recovery corrections (2026-10-05)

- Freeze the journal boundary before master promotion and retry short replay
  within a bounded attempt count. Abort incomplete promotion without persisting
  a false license-recovery flag; retain actual skipped/invalid fact protection.
- Serialize serving image dumps with license/member mutations and replay. Pass
  their explicit journal boundary to `MetaWriter`; give each image write its own
  delegate to prevent concurrent checkpoint/dump index corruption. Refuse dumps
  while a license commit is uncertain or unapplied, and cancel queued management
  futures when closing the manager.
- Compare persisted integer values independently of Jackson IntNode/LongNode
  representation, retaining structural equality and strict version continuity.
  Cache each fully validated immutable clock state within its own record;
  cold reads and new records continue complete validation.
- Add safe trust-loading, compatibility-field and clock-transition diagnostics
  on management/background paths. Bound warnings and exclude signed material,
  tokens, remote values and exception messages. Keep query paths, BE, protocols,
  persisted formats, clock thresholds, admission and quota policy unchanged.
- Record audit corrections, known recovery/upgrade limits and qualified
  performance evidence in `docs/license-followup-review-20261005.md`.
- Pass 350 tests across 34 FE suites on JDK 17.0.4, FE Maven packaging,
  Checkstyle, source-header release checks and whitespace validation. Verify
  SQL/HTTP, an actual image dump and same-image startup recovery with the tested
  artifacts in one owned FE, then stop every task and remove the test install.
  Preserve failed fixtures and distinguish these results from multi-FE failures
  or performance equivalence. Package the five FE class changes with unchanged
  common JAR, BE, public trust and UI contents.

## License review corrections (2026-10-04)

- Publish recovery completion once instead of rebuilding membership on every
  idle replay poll. Keep actual replay and membership publication intact.
  Run initialization HTTP probes outside the durable mutation queue and reject
  proofs invalidated by leadership or FE membership changes. Rate-limit safe
  maintenance warnings without logging certificate or provider messages.
- Correct wall/monotonic sampling around scheduler pauses and concurrent clock
  corrections. Bound initial/repair anchor pairing and fail closed if no tight
  sample is available. Preserve cumulative skew tolerances and repair epochs.
- Recognize license command prefixes without hiding ordinary license-named
  tables, preserve upstream hint recovery, and retain complete sensitive SQL
  packets to prevent independent statement splitting from leaking credentials.
  Restore ordinary forwarded errors, retain typed external-insert denials and
  rollback, and use SQLSTATE 45000 for 6202 with explicit retry semantics.
- Keep forced journal skipping free of faulty-record reads by default. Add an
  opt-in committed-header probe for physically readable application failures;
  known operations unrelated to licensing or membership need not set a new
  incomplete-license flag. Unknown, license and membership skips stay fail
  closed, including member replay exceptions that are explicitly skipped.
  Preserve registered-member counts and FE compatibility coverage; no arbitrary
  recovery reset is added.
- Preserve BE, protocols, persisted formats, admission scope and quota policy.
  Record focused validation and the remaining upgrade, trust-reload and metadata
  recovery limits in `docs/license-review-remediation-20261004.md`.
- Pass 319 tests across 32 FE suites on JDK 17.0.4, FE Maven packaging,
  Checkstyle, source-header release checks and whitespace validation. Preserve
  failed preparation runs and distinguish controlled tests from runtime checks.
  Verify the final JARs in one isolated FE over SQL/HTTP, including diagnostic
  visibility, quota SQLSTATE, receipt retry flags and restart recovery; stop all
  owned tasks and remove test metadata. No BE process or new performance
  equivalence result is claimed.

## License diagnostic and recovery cost reduction (2026-09-30)

- Cache the safe diagnostic representation of an immutable `OriginStatement`
  lazily without serializing or accepting the cache through Gson. Preserve
  the original SQL for execution and full-packet certificate redaction.
- Let the existing Profile builder redact raw SQL once, and determine SQL
  sensitivity once when the parser encounters its first hint. Queries without
  hints do not gain another sensitivity scan; all hint error listeners retain
  their existing redaction behavior.
- Reuse at most three successfully restored certificate slots from the most
  recently applied state, only for the same immutable verifier, exact compact
  bytes and original committed version. Deduplicate identical valid slots
  within a record. Cold recovery and changed certificates or trust still
  verify signatures; malformed slots are not cached. Recheck envelope,
  deployment, sequence, receipt and cross-slot invariants on every application,
  and publish reuse state only after the entire application succeeds.
- Keep clock thresholds, query admission, member accounting, journal/image
  formats, BE code and transport protocols unchanged. Record focused tests,
  actual before/after measurements and their limitations in
  `docs/license-performance-optimization-20260930.md`; historical P4 results
  remain bound to their original artifacts.
- Validate with 287 passing FE license tests, Checkstyle, source-header checks
  and JDK 17.0.4 packaging. Record eight short ABBA windows with 36,720 correct
  measured requests, mixed CPU/latency differences, unmet P99 sample floors,
  and no claim of fine-precision equivalence. Retain preparation failures.

## License renewal after quota reduction (2026-09-30)

- Revise the execution plan, P0 contract, management instructions, current
  progress, and import-core contract for renewal after expired coverage: allow
  lower FE/BE limits after safe, committed node removal brings full registered/reserved usage within
  the new limits. An expired historical base quota is no longer a permanent
  renewal floor; unexpired active/pending/base commitments remain protected.
- Preserve offline-member accounting, existing DROP safety checks, sequence
  and deployment binding, failure atomicity, and the existing
  `LICENSE_NODE_LIMIT_TOO_SMALL` error mapping. Expiry alone does not remove
  the last committed ADD limit or create unlimited node capacity.
- Set future-pending ADD limits to the per-role minimum of committed base and
  accepted pending limits. Recheck usage before persistent activation; higher
  pending quotas do not grant capacity early. Apply immediate renewal quotas
  in the certificate commit. Preserve the existing wire/storage format and
  strict FE package-digest gate; all registered FEs must use the same updated
  package before quota reduction. Recovery permits only nonoverlapping
  active/base-to-pending reductions and retains base-to-active validation.
- Limit FE product changes to `LicenseImportPolicy`, `LicenseImportState`, and
  the member ADD path in `LicenseManager`; preserve query admission and BE
  behavior. Add regression coverage for expiry boundaries, lower immediate and
  future renewals, actual/reserved usage, failed commits, recovery, and renewal
  idempotence; update the independent Python issuer to match the renewed rules.
- Pass all 279 tests in 31 FE suites on Temurin 17.0.4+8, with zero failures,
  errors, or skips, plus FE Maven packaging, Checkstyle, and 28 Python issuer
  tests. Verify the updated JAR in one real FE over JDBC/HTTP: expiry, removal
  of offline registered test identities, lower-quota import, ADD denials,
  original-receipt idempotence, and restart recovery. Extra identities have no
  FE/BE process or tablet; this does not validate live BE migration, real
  multi-FE failover, or new performance. Keep controlled pending/recovery and
  package-gate results distinct from that runtime scope.
- Preserve all earlier fixture failures and the original P1/P2/P3/P4 and HTTP
  supplement evidence. Record this change's source/package bindings, actual
  results, and limits in `docs/license-expired-renewal-20260930.md`.

## License external HTTP read admission (2026-09-29)

- Add the existing protected-read license guard to
  `fe/fe-core/src/main/java/org/apache/doris/httpv2/restv2/ESCatalogAction.java`
  for `POST /rest/v2/api/es_catalog/search`, before catalog initialization and
  search. Preserve metadata access through `get_mapping` for ordinary indices,
  aliases, comma-separated selectors, and `*`. Reject empty selectors, path
  separators, query/fragment/percent characters, whitespace, and controls before
  catalog initialization, preventing inputs such as `_search#` from changing
  the mapping URL into a data-search request.
- Add the same guard to
  `fe/fe-core/src/main/java/org/apache/doris/httpv2/restv2/ImportAction.java`
  for `POST /rest/v2/api/import/file_review`, before file listing and preview
  readers. Preserve existing authentication and redirect ordering, and keep
  license enforcement independent of `enable_all_http_auth`.
- Return actual HTTP 403 responses with structured `reason`, `message`, and
  `retryable` fields for license denials. Preserve ingestion writes and the
  existing behavior of valid requests; do not change BE or internal protocols.
- Add
  `fe/fe-core/src/test/java/org/apache/doris/httpv2/restv2/LicenseExternalHttpAdmissionTest.java`
  for controller admission, authentication/redirect precedence, side-effect
  ordering, metadata compatibility, and mapping-selector validation. On
  Temurin 17.0.4+8, v3 passed all 42 tests (12 new controller tests and 30 existing
  guard/snapshot/query-plan tests), FE Maven packaging, and Checkstyle, with
  zero failures, errors, or skips and no source changes during verification.
  Preserve the v1 header-registration Checkstyle failure and the v2 40-test
  success separately. These tests use the real guard with mocked external
  dependencies; no live HTTP/ES/broker integration or new performance result is
  claimed. See `docs/license-http-read-admission-20260929.md` for evidence.
- Update the execution plan, P0 contract, and implementation progress for this
  two-endpoint supplement. Preserve the original P4 package identity and its
  acceptance evidence, historical failures, and the remaining excluded
  SET/dictionary, procedure file/process, and UDF outbound paths. The historical
  Parquet reader cleanup failure is not fixed by these admission checks.

## License P4 measurement tooling (2026-09-29, historical tooling stage)

The following notes preserve the tooling-stage state. The original five-outlet
P4 quick acceptance and package verification were subsequently completed as
recorded in `docs/license-p4-acceptance-20260929.md`; that accepted package does
not include the later two-endpoint HTTP admission supplement above.

- Update the execution documents for the user's quick-acceptance scope and add
  `docs/license-p4-acceptance-20260929.md` with actual six-case JDBC A/B and
  valid-state functional results. Retain measured CPU and latency increases,
  the long-lived-A/newly-started-B limitation, and pending expiry, page and
  independent-package runtime checks. The historical capacity, long-window
  and fine-precision gates below no longer block this quick acceptance;
  previous failures and qualification records remain unchanged. Preserve the
  commercial HTML-comment header used by the existing Markdown documents;
  these documentation changes do not change FE/BE product behavior.
- Bind current G1-G7 measurements to the reduced execution contract while
  preserving historical LP records. Add complete static result oracles and
  actual JDBC statement lifecycle receipts to the existing query runner.
- Add an A-only freeze and paired A/B statistics layer with fixed CPU/throughput
  and latency precision ceilings. Require independent windows, raw evidence and
  capacity bindings; missing evidence or precision cannot establish a pass.
- Add an independent certificate-page performance driver for the retained
  detail and import concurrency levels, bounded requests, explicit controller
  barriers and cleanup. Keep browser samples separate from business metrics.
- Add an explicit current write/metadata background profile while preserving
  the original point-read profile. Retain sixteen reused workers, independent
  full-result checks, disjoint writes and post-window verification for expired
  certificates. Bind real JDBC execution records through a separate evidence
  adapter; missing lifecycle or clock-mapping records remain unqualified.
- Add an opt-in clock handshake to that background helper and a G5/G6/G7
  participant with actual reused-connection evidence, explicit state barriers
  and independently checked per-stream metrics. Keep legacy defaults and
  measured request timing unchanged; state, management and UI qualification
  remain the responsibility of the outer controller.
- Recheck the original million-row point fixture and short-circuit path, and
  retain new short-window diagnostics separately from formal acceptance.
- Add an opt-in bounded JDBC clock handshake and waited lifecycle evidence;
  historical windows remain unqualified when these records are missing. Add
  an HTTP Query driver with a complete payload oracle and absolute request
  deadlines, explicitly separating HTTP connection reuse from FE SQL sessions.
- Add current G4 single-window DML and Stream Load adapters. Use distinct
  operation domains, original transaction acknowledgements, complete final
  data checks and owned cleanup. Reuse one bounded Stream Load input file
  instead of copying every batch; require external certificate-state and
  resource-observer evidence before formal normalization. Preserve diagnostic
  failures and distinguish tool verification from performance qualification.
- Add a Flight single-window wrapper around the unchanged full-result fixture,
  with fresh FE tickets, reused channels, bounded scheduling and raw lifecycle
  evidence. Preserve the original 65535-batch failure and require separate real
  integration and paired performance acceptance.
- Add a fresh-plan scanner window with per-worker handle ownership, actual HTTP
  connection evidence, full million-row validation and acknowledged cleanup.
  Preserve unknown opens and failed closes; keep the original BE unchanged.
- Add a complex-planning window that reuses the independent 33-column oracle,
  retains cold per-request connections and hot reused connections with the
  fixed 180-second view change, and binds actual reader preflight evidence,
  process clocks, raw requests and waited cleanup to the measured launch.
  Original fixture defaults and historical evidence remain distinct.
- Add a catalog/S3 read window with streaming JDBC results and complete
  million-row, four-column validation. Bind the actual reader, private query
  digest, source identity and CPU observation interval; timeout cleanup closes
  only the owned socket and does not open a cancellation connection.
- Add an external JDBC INSERT SELECT window with disjoint 100-row operations,
  complete native PostgreSQL verification and transaction-locked owned-table
  cleanup. Retain unknown write outcomes, actual FE acknowledgements and
  separately frozen Java arrival schedules; offline tool checks do not qualify
  real capacity or paired performance.
- Add an explicit bounded long-window mode to the existing resource observer,
  preserving default limits and metrics. Enforce sample, log and disk bounds
  so low-rate workloads cannot silently lose observation coverage.
- Add an A-only Flight/scanner capacity controller with independently warmed
  windows, actual observer/client lifecycle and immutable predeclared SLOs.
  Separate short diagnostic pilots from full confirmation; retain the complete
  sample, pair, capacity-bracket and later A/A/A/B precision requirements.
  Extend the same loop to catalog/S3 reads with predeclared actual Java arrival
  files and complete source-container cgroup observations. Preserve native
  PostgreSQL address and FE session-autocommit semantics in external-write
  diagnostics without changing product protocol behavior.
  At this historical tooling stage, P4 acceptance remained incomplete; the tooling
  changes do not modify FE/BE product behavior or transport protocols.

## License P2U management page (2026-09-29)

- Add a lazy License tab after Configuration with server-authoritative status,
  active and pending certificate details, UTC/local expiry display and registered
  FE/BE usage. Preserve existing Web login eligibility and administrator checks.
- Support bounded file/text input, validation and explicit import confirmation.
  Keep certificate text in transient form memory and clear it on lifecycle or
  identity changes. Use a dedicated adapter that preserves management HTTP and
  receipt semantics without exposing submitted certificate text in errors.
- Query the original receipt after an uncertain submission instead of retrying
  imports. Bound serial polling with backoff and a monotonic deadline; stop on
  hidden pages, navigation, logout or network failure and allow manual recovery.
- Clear completion state when changing receipt targets or starting another
  operation, and preserve exact 64-bit versions without JavaScript rounding.
- Complete 40 browser feature groups plus independent model oracles on the final
  UI bundle. Record build, notices/legal and final-JAR two-FE integration by
  evidence layer, including natural renewal/expiry, response-loss recovery,
  permissions and cleanup. Retain initial failures, the existing TypeScript
  dependency parse failure and the original account-audit password issue.
  P4 performance acceptance remains separate; no BE or protocol changes are made.

## License P3 admission integration (2026-09-25)

- Add controlled tests of the actual statement RPC and replan retry loops with
  the real coordinator dispatch boundary. Verify expiry before and after first
  dispatch, new executions, cancellation, timeout, retry exhaustion and cleanup;
  parsing, planning and remote execution remain test doubles.
- Exercise queued EXPORT expiry through the real transient scheduler and export
  state machine, including cancellation, task removal and worker termination;
  the environment, storage deletion and license clock remain controlled fixtures.

- Add one FE read guard and retain small source/probe/empty-result facts through
  existing analysis and SQL cache dependencies. Cover ordinary results, reused
  prepared point queries, protected reads into external tables, EXPORT and new
  connector plans without changing BE code or transport protocols.
- Recheck admission after query queueing and before first execution dispatch.
  Scope an admitted execution to its existing retries; new statements and
  prepared executions must obtain fresh admission. Preserve internal writes,
  metadata and existing server maintenance entry points.
- Serialize FE/BE membership mutations with certificate commits, check an ADD
  batch against committed base quotas before mutation and release capacity only
  after successful DROP. Retain original membership and decommission checks.
- Preserve reserved license errors from membership DDL through SQL planner
  wrappers, including structured reasons and uncertain-commit retry limits.
- Keep procedure license denials as one typed error. Skip result finalization
  when that denial produced no query processor, avoiding an extra null-pointer
  error while retaining the original handling of other procedure failures.
- Add focused classification, execution, side-effect and membership tests.
  Give existing coordinator and cluster member tests explicit license fixtures
  while preserving their original fragment, membership and journal assertions.
  Complete the agreed P3 functional acceptance with layered unit, controlled
  execution and real protocol evidence. Preserve artifact identities, original
  failures and owned-fixture cleanup. The final JDK 17.0.4 FE package passes 22
  targeted tests and a real expiry regression for procedures and SQL permissions.
  Retain the original CREATE USER audit-password finding separately from clean
  certificate-material scans. The UI and full performance acceptance remain
  later work; this change does not claim zero performance regression.

## License P2 management integration (2026-09-25)

- Add FE-owned bounded certificate metadata, journal/image recovery, deployment
  initialization, import and repair receipts, dedicated management queues and
  public-key configuration. Preserve committed identity and activation after
  incomplete recovery; gate new formats on actual registered FE capabilities.
- Add SQL and HTTP license management with ADMIN checks, bounded request parsing,
  original-user forwarding, exact HTTP status and local application receipts.
  Redact license literals before parser failures, audit and profile output.
- Preserve a known durable commit when local publication fails: keep a
  confirmable 202 receipt, retry the exact record before further mutations and
  make concurrent retries idempotent. Prepare fallible restoration before
  publishing facts, keep receipt reason/message/retryable consistent and reject
  oversized certificate/repair fields with the precise input-limit reason.
- Complete P2 management acceptance with 183 passing license tests on JDK
  17.0.4, four text-SQL helper tests, Checkstyle and source-header checks.
  Exercise real multi-FE imports, natural expiry/renewal, image/journal restart,
  Master failover, original-user forwarding, response loss, delayed application,
  old-FE rejection and fresh Observer recovery. Record test-double fault cases
  separately from live FE evidence and retain historical failures.
- Add operator and acceptance documentation, scan real logs/decoded Profiles
  for certificate disclosure and verify owned fixture cleanup without changing
  the original FE/BE services. Keep test credentials and raw evidence untracked.
- Keep BE protocols and query/node admission enforcement outside this change;
  those guards remain P3, and the UI remains P2U.

## Commit message guidance (2026-09-22)

- `AGENTS.md`: require commit messages to follow recent Git history, with an
  English `[type](scope) summary` subject and a non-empty description explaining
  motivation, changes, and validation results or why tests were not run.

## Current license P0/P1 completion audit (2026-09-25)

- Freeze the reduced P0 contract in the existing document: 28 query, 14
  management/quota and four UI test groups with real source hooks, plus seven
  performance groups and explicit applicability of the historical LP001–026.
  Keep all future runtime cases unexecuted and retain the original numerical
  precision criteria and historical failures without adding an audit framework.
- Cover both Coordinator and NereidsCoordinator queue exits, preserve the original
  narrow probe shape through optimization, and align renewal gaps with the
  implemented protection of previously accepted coverage.
- Recompile the current 14 license sources offline and match all 39 classes to
  the actual FE JAR. Recompile the eight test classes and pass all 104 tests on
  that JAR with JDK 17.0.4+8; revalidate existing issuer/interoperability evidence.
  Record missing historical Maven XML honestly instead of treating it as current
  proof. Runtime integration and end-to-end performance remain later phases.

## License scope reduction (2026-09-24)

- Limit the current delivery to the user's own deployment. Defer the Kylin,
  openEuler and CPU-architecture release matrix instead of counting it as
  remaining work or a P1/development/delivery prerequisite. Retain JDK 17.0.4
  compatibility, explicit trust configuration and functional/performance checks
  in the actual deployment environment; preserve historical platform evidence.
- Replace the broad FE governance plan with five data-output boundaries, a shared
  guard and the necessary fast-path, queue and external-write hooks. Allow the
  user-approved narrow table-existence probe and proven empty results; retain
  certificate import, persistence, registered-node quotas and the FE license tab.
- Mark previous coverage, protocol and machine-contract definitions as historical
  expanded-scope inputs pending applicability mapping. Retain their exact JSON
  and failure evidence, numerical performance criteria and unchanged BE protocol.
  Disclose additional FE and expression channels outside the reduced proposal.
- Record the existing terminal receipt for the original UI matrix: client RSS
  exceeded its limit during preparation of 50 contexts; the full matrix remains
  unpassed. This documentation change does not implement runtime licensing or
  rerun database benchmarks.

## License P0 contract and P1 core implementation (2026-09-22)

- Bind background helper startup identities to the requested executable and argv
  before freezing a process pin. Require two complete matching observations within
  the original phase deadline; preserve strict later identity checks, real early
  exit waits and ownership before evidence writes. Validate 48 Python checks and
  four exact-JDK lifecycle cases without upgrading prior UI runtime failures.
- Add a pure GC log record-time parser and half-open window mapper with complete
  FE/log/clock bindings, confirmed-prefix checks and separate terminal-drain
  classification. Reject missing legacy timestamps and incomplete rotation
  evidence; do not infer STW boundaries or modify a running FE's logging.
- Account for architected counter quantization in primitive latency precision,
  binding actual clock capability and raw output to the current boot, time
  namespace and clocksource. Unknown clock resolution cannot qualify latency;
  increasing window counts cannot remove systematic timer uncertainty. Preserve
  historical reports and the original numerical precision targets.
- Add owned private namespaces for three original FE voters and four original
  BEs, with frozen resources, actual membership/replay oracles and pinned-process
  cleanup. Bootstrap with local FE metadata before registering any BE. Add full
  ten-million-row fanout fixtures for 64/256/1024 buckets, bounded full-coverage
  integrity checks and actual four-BE runtime profiles. Add pinned Kafka package
  and Routine Load fixtures; retain download and query failures separately from
  completed functional prerequisites and formal performance acceptance.
- Specify source-backed original-browser and background/HTTP fixture inputs,
  including real cookie authentication, deployment prefixes, automatic task
  provenance, ES exchanges and registered-broker preview requirements. Add
  bounded controllers, an existing-protocol read-only broker and real-browser
  helpers, with offline test sources. Keep unexecuted implementations and the
  remaining full matrices distinct from actual functional evidence.
- Add an independent full-column complex-query oracle bound to the frozen SQL,
  conservative same-clock DDL overlap classification and unique profile/SQL
  correlation. Preserve unavailable original planning timings and reject mixed
  snapshots or substituted fixtures. Add a same-JVM concurrent query/event
  adapter, frozen open-loop arrivals, raw per-request receipts and independent
  Profile/EXPLAIN audits. Bound overlap sampling and ownership-based cleanup;
  retain actual runtime matrices as separate requirements from offline checks.
- Extend background fixtures with lifecycle resource observations, bounded
  output capture and cancellation cleanup. Add explicitly selected continuous
  read/write browser background load, complete million-row content verification
  and independent write-visibility receipts. Keep each source version and its
  actual tests separate from frozen performance measurements.
- Add an explicit fixed browser refresh cadence with original API/DOM checks,
  serial timing and background-window correlation. Revalidate prepared Kafka
  files against the pinned official archive before executing its broker.
  Add a sustained original Stream Load window with complete immutable inputs,
  open-loop arrivals and independent visibility checks; sample and resource
  gaps remain explicit rather than becoming full performance passes.
- Add a read-only public trust review probe against actual delivered FE/Jackson
  classes and a declared JDK 17.0.4 build. Compare public purpose/fingerprints and
  explicit rotation dependencies, bind initial input bytes to both runtimes,
  and bound child processes. Do not install trust or imply that unprovided
  production keys, dependency completeness or target platforms are qualified.
- Execute focused tool tests and exact JDK 17.0.4 helper checks after confirming
  the interrupted primitive measurement has no surviving clients. Preserve its
  incomplete windows and unknown exit cause. Bound Stream Load batch reads and
  reject changed input content before upload. Select the installed Parquet
  format classes ahead of the older copy needed alongside generated broker
  types; retain failed helper runs and corrected input-validation evidence.
- Bind background helper registration to stable executable and command identities,
  validate the original timestamped dictionary success/version format, and set
  table auto-analysis policy through its supported ALTER workflow. Preserve real
  partial successes, cancellation and helper-exit sampling failures separately.
  Recover original packaged UI provenance without substituting a newer local
  UI build or promoting an unexecuted browser plan to runtime evidence.
- Separate sparse browser-action observations from the unchanged business-load
  sample and precision gates as explicitly approved by the user. Preserve UI
  concurrency, cadence and resource checks without claiming qualified browser
  P99 from insufficient samples. Persist primitive-run window checkpoints and
  confirmed counts without treating saved RUNNING state as proof of liveness.
- Add separate concurrent-browser and sustained Kafka fixture tools. Preserve
  actual browser contexts and per-window shared business background, and retain
  complete ten-million-row Kafka input, distinct producer/consumer concurrency,
  physical offset verification and bounded evidence. Keep development, offline
  checks and unexecuted runtime matrices explicit rather than claiming coverage
  from the earlier navigation or 100,000-row Kafka subsets.
- Validate original UI navigation with actual packaged assets, isolated accounts,
  real browser requests and explicit logout. Fix fixture selectors and asynchronous
  waits without changing the product, and preserve the original result-page
  history-state limitation. Bind shared background overlap receipts, bound larger
  concurrent-browser reports and stop subsequent windows after incomplete cleanup.
  Extend workload exclusion to owned Python, Java and Node entrypoints, including
  orphaned clients, and preserve every failed run under its original source hashes.
- Use the original parser's complete EXPLAIN ALL PLAN syntax in the complex-query
  fixture; retain the failed preparation and its confirmed view/process cleanup.
  Accept the original healthy OK/EOF profile states while preserving the actual
  state, query/SQL identity and cold-planning timing requirements. Validate with
  captured profiles and full-column receipts, keeping earlier failures intact.
- Accept the original FE's list-valued repeated Vary headers in the Stream Load
  fixture while continuing to reject ambiguous framing/routing fields. Request
  an explicit server timeout and distinguish acknowledged commits from unknown
  server transaction termination; local socket or database cleanup does not
  manufacture evidence that an uncertain transaction has ended.
  Derive bounded pending-reference queues from frozen arrivals and the unchanged
  request deadline, preserving the active upload limit and end-to-end latency.
  Record expired requests as failures without reading their bodies, and retain
  the original queue-overflow run and server write-stall evidence separately.
- Add opt-in collection of existing fragment/Thrift RPC counters and bounded
  tailing of the FE's existing GC log without changing its logging or protocols.
  Preserve lazy missing counters, process identities, separate read/confirmed
  archive cursors and the original default collector interface. Keep partial
  RPC coverage and unmapped GC events explicit; offline tests and a read-only
  smoke do not establish complete allocation/network attribution or overhead.
- Add opt-in stop-after-failure handling for concurrent-browser matrices,
  preserving the complete frozen plan, attempted-window failures and unfinished
  windows. Keep background cleanup failures and actual child exit evidence
  separate from browser completion or runtime performance qualification.
- Resolve incomplete process observations during UI background-helper exit with
  a bounded parent wait and the original phase deadline. Reject live identity
  changes and unresolved resource observations, preserve real exit statuses and
  first failures, and keep previous failed windows separate from repaired runs.
- Bound browser preparation to four simultaneous setup operations while retaining
  all declared contexts for the unchanged shared 300-second action window. Record
  actual created/ready counts, preserve preparation deadlines and first failures,
  and archive the exact process-RSS observation that crosses the original limit.
  Validate with 35 Python and 21 Node offline checks after preserving old sources;
  keep the original 50-context resource failure and full runtime matrix pending.
- Validate every timed point-query payload against a precomputed deterministic
  key model, including text/prepared and reused/per-request connections. Reject
  wrong-key, null, wrong-type and extra-column responses despite a correct row
  count. Bind oracle coverage to raw key sequences and retain earlier row-count
  diagnostics under their original tool hashes rather than upgrading them.
- Extend baseline fixtures with an owned-loopback read-only S3 endpoint serving
  verified Parquet bytes, per-phase request evidence and real schema/read/write
  oracles. Expose an explicit BE test memory profile and record fresh 4 GiB
  startup evidence after preserving 2 GiB memory-pressure failures. Retain the
  original BE executable, audit settings and transport; fixture reachability
  and rate-grid width do not establish integrated license or performance gates.
- Add an original-build Group Commit fixture for four batch sizes, both
  full-prepare modes and repeated server-prepared execution. Validate actual
  OK receipts, fast-path reuse, independent visibility and complete row models;
  preserve driver/protocol parsing failures and verified session/table cleanup.
- Add full-row Flight connection/batch fixtures and preserve the original
  65,535-batch payload mismatch as a failing case. Add bounded read-only resource
  sampling with process identity checks, metric allowlists and honest namespace
  traffic/GC attribution. Correct LP023 decoded-payload sizes using signed
  fixtures and a valid-signature invalid-claims negative case; retain every
  performance gate and keep incomplete cases from being reported as passed.
- Add an original-build DML/transaction fixture with independent visibility,
  commit/abort evidence, complete data models and cleanup. Record unsupported
  combinations and ACK-only START TRANSACTION separately from actual BEGIN.
  Add a plan-first P1 primitive matrix harness with bounded histograms and
  explicit missing classifier/integration scope; final tool checks and bounded
  smoke records remain separate from the unrun formal measurement matrix.
- Freeze the FE-only entry classification, operation/management contracts,
  compatibility boundaries and concrete acceptance mappings in
  `docs/license-p0-contract-20260922.md` and its JSON companion. Add a source
  inventory checker that detects unreviewed entry or hash changes; passing
  this design gate does not mean the corresponding runtime hooks are active.
- Extend the Java license core with an explicit bounded public-key manifest,
  separate license/clock-repair purposes, retained-key rotation checks and
  deterministic Unicode scalar rules shared with the offline issuer. Continue
  using JDK 17 JCA Ed25519 and the existing Jackson dependency, without adding
  a BE verifier or changing existing FE/BE communication protocols.
- Add an injectable monotonic license clock, bounded high-water progression,
  committed repair epochs and dedicated signed clock-repair challenges. Keep
  challenge consumption and prepared repair facts separate from publication;
  restarting or changing leadership invalidates unconsumed local challenges.
- Implement immutable active/pending/base import facts, original commit
  versions, a bounded 1,024-entry receipt history and strict restoration
  consistency. Add same-request acknowledgement, renewal coverage and capacity
  protection, explicit pending-base activation and a final time/member/trust
  recheck. `docs/license-import-core-20260922.md` and
  `docs/license-clock-core-20260922.md` specify the P2 persistence boundaries;
  the P1 core does not itself append or replay database journal records.
- Preserve allocation-free primary query-status evaluation and add a bounded
  live-clock epoch check. Provide a separate immutable management evaluation
  for simultaneous expiry, capability and independent FE/BE quota reasons;
  isolated-slot/base warnings do not independently reject a valid entitlement.
- Extend `tools/license-issuer/` with explicit-zone date conversion, claims
  preparation from an actual deployment request, authenticated renewal
  preflight, public trust-manifest export and dedicated repair signing and
  verification. Keep original keygen/sign/verify commands, strict bounded
  parsing and non-sensitive errors; private test keys are generated only in
  temporary directories and are not distributed as product trust material.
- Add `tools/license-checks/` for contract validation, Java/OpenSSL license
  and repair interoperability, full-code-point text compatibility, explicit
  source-versus-built-artifact dependency checks and controlled JDBC baseline
  measurement. The isolated baseline runner uses a private network namespace;
  statistics tests reject incomplete measurements and unsupported pass claims.
  Add a separate core-cost probe for snapshot/clock and management primitives,
  including actual thread allocation, GC and elapsed-time measurements; it
  does not claim to measure the future P3 classifier. Evidence records identify
  actual runtimes, loaded artifacts and hashes.
- Register all new commercial Java/Python source and tests in
  `dist/source-headers.json` and the matching License Eyes exception block,
  preserving upstream headers and existing third-party grants. Record targeted
  JUnit, offline issuer and repository-check results in the implementation
  evidence. Neither isolated core tests nor an unchanged-build A/A baseline
  proves integrated A/B business performance, SQL/API/UI enforcement, durable
  recovery or multi-FE propagation; those require later integration evidence.
- The first-batch entry below is historical. This batch supplies the trusted
  clock and import-policy primitives that were absent then; runtime SQL/API/UI
  admission and database persistence remain separate integration work. BE code,
  directly accessed BE endpoints and previously issued BE plans remain under
  the explicitly accepted FE-only scope boundary.

## License acceptance fixtures and validation corrections (2026-09-24)

- Add shared RFC 8032 known answers and fixed project license/repair JWS
  fixtures, with four Java and three Python/OpenSSL tests. Public test seeds
  remain test resources and are never installed as production trust roots.
- Add deterministic full-range point keys and bounded measurement barriers
  to the JDBC baseline tooling, preserving end-to-end queue latency and
  recording CPU boundaries separately from reused connection cleanup.
- Add predeclared rate calibration with explicit latency/drain limits;
  incomplete sweeps, insufficient confirmation windows and query errors
  cannot establish a capacity bracket or a release performance pass.
- Add a deterministic 128-byte CSV fixture and actual FE-to-BE Stream Load
  checks, including duplicate-label visibility on a DUPLICATE KEY table.
  Full input generation is recorded separately from actual loaded rows.
- Add isolated SQL/HTTP metadata and original-permission fixtures, with
  explicit error-envelope checks, temporary-account cleanup and restoration
  of the test FE HTTP-auth setting. Preserve failed probes separately.
- Generate the frozen 100-file Parquet input with existing distribution
  dependencies, independently read every row and compare complete row/payload
  digests to a separate model. Keep local fixture proof separate from actual
  external-store reachability and performance acceptance.
- Record the requested Kylin/openEuler, ARM64/x86 and JDK 17.0.4 target
  environment without extending local test results to untested combinations.
  Update implementation evidence to 104 Java and 25 offline issuer tests;
  full baseline precision and integrated runtime enforcement remain unproven.

## License primitives and offline issuer, first implementation batch (2026-09-22)

- Add strict compact-JWS verification under
  `fe/fe-core/src/main/java/org/apache/doris/massdb/license/`, using JDK 17
  Ed25519 and the existing Jackson dependency. Bound parsing, require the
  pinned algorithm/type/key, preserve original signing bytes, and distinguish
  verified immutable claims from deployment/time/member admission decisions.
- Add immutable query-status evaluation for active/pending entitlement and
  registered member counts. Keep committed base capacity separate: damaged
  capacity records do not invalidate otherwise usable query entitlement, and
  missing records do not imply a fresh-cluster bootstrap allowance. These
  classes do not implement a trusted clock, import admission or persistence.
- Add `tools/license-issuer/` with explicit offline key generation, signing,
  verification and real OpenSSL tests. No production/test trust root or private
  key is included; the tool is separate from FE/BE packaging.
- Record the user-approved FE-only license scope in the admission contract and
  26 performance case definitions. Preserve existing BE code, protocols, ports
  and connection settings. Previously issued plans may continue or reopen scans
  at BE after license expiry; new FE queries and plan requests remain subject to
  admission. Existing direct BE paths are accepted exclusions, not verified
  closures or measured low-probability events.
- Remove the previous internal-identity, execution-credential, lease and BE
  revocation work from current release prerequisites. FE still manages registered
  FE/BE capacity and releases slots only after committed member removal. All
  applicable performance cases remain unexecuted; excluded protocol tasks are
  marked out of scope, never passed.
- Record targeted FE tests, Java/OpenSSL interoperability, issuer tests and
  repository checks in `docs/license-implementation-progress-20260922.md`.
  Register new source headers. No SQL/API/UI/BE hook is active, no database
  service is changed, and no end-to-end performance or release claim is made.

## Runtime license certificate execution plan (2026-09-22)

- `docs/license-certificate-execution-plan-20260922.md`: define an offline signed
  license lifecycle, SQL/HTTP import, replicated FE state, FE admission and
  registered FE/BE node quotas while preserving ingestion, updates and safe
  metadata. Retain renewal, trusted time and repair, commit receipts, recovery,
  cache/prepared/queue handling, function capabilities, independent ingestion
  planning and FE output classification.
- Apply the user's explicit decision to leave BE unchanged. Classify the 48
  historical audit items as 25 retained FE items, 16 FE subsets and 7 accepted
  exclusions. Keep BE source references as boundary evidence; do not require
  BE credentials, identity redesign, protocol changes, leases or revoked old
  processes. Recalculate the scoped estimate as 31–45 person-days, provisional.
- Keep the FE certificate details/import tab in the first release, with existing
  ADMIN permissions, validation previews, receipts, proxy/i18n support, bounded
  requests and browser/real-FE acceptance tests. Upgrade and activation gates
  apply to FE license metadata and admission; BE requires no licensing upgrade.
- Require no measurable business performance regression under controlled A/A
  and A/B comparisons with the same unchanged BE build and connection settings.
  Include all new FE work, ingestion, metadata, UI and state transitions;
  regressions or insufficient evidence block release. No performance pass is
  inferred from the scope reduction or isolated certificate tests.
- `docs/license-code-coverage-20260922.md` and its JSON companion preserve 1,423
  historical records and 1,171 source hashes. Schema v2 separates historical
  advice from current requirements: 350 FE records, 891 FE subsets and 182
  accepted BE exclusions. Keep 19 original requirement mappings and add R20 for
  the scope decision. These counts are not runtime coverage or passing tests.
- Preserve historical isolated JDK signature/timezone/dependency probes and the
  later implementation results in their evidence records. This scope revision
  changes documentation only; SQL/API/UI admission, persistence and end-to-end
  integration remain to be implemented and validated.

## Master FE lock and journal incident runbook (2026-09-22)

- `docs/fe-lock-journal-runbook-20260922.md`: provide offline collection commands
  and a source-grounded procedure for following transaction/metadata waiters
  through journal completion, BDB replication or storage, asynchronous logging,
  and report task dependencies. Distinguish monitor waits, write-lock ownership,
  invisible read/StampedLock owners, and per-snapshot lock addresses.
- `tools/fe-stall-collect.sh`: allow an explicit matching `--jcmd` executable and
  stop subsequent thread sampling after a failed or timed-out JVM request.
- `tools/fe-thread-dump-summary.py`: summarize one offline thread dump with
  bounded stack groups and path indexes; optionally print all blocks referencing
  a lock address without inferring ownership. Register its commercial header.
- Validate collector control flow with isolated mocks and thread interpretation
  with an isolated JDK 17.0.2 lock probe; check parser errors, grouping and lock
  references locally. No production attach or FE/BE behavior change.

## Production Master FE GC evidence (2026-09-22)

- `docs/fe-gc-log-analysis-20260922.md`: analyze the supplied September 20
  Master GC excerpt, cross-check 142 collections, 426 pause events and 645
  statistics blocks, and separate concurrent cycles from pauses, historical
  allocation stalls from new events, live data from post-GC usage, and missing
  thread samples from zero threads. Record approximately 12500 Java threads
  and substantial heap-page allocation without attributing them to a specific
  application method. Keep parsed data, plots and source checksum under ignored
  `.build-records/fe-gc-20260922/`.
- Update prior configuration/source reports with the new evidence and its
  limited time coverage. No production commands or FE/BE runtime changes.

## Production FE configuration audit (2026-09-22)

- `docs/fe-config-audit-20260922.md`: compare the supplied FE configuration
  with registered fields, launcher behavior, and runtime consumers. Document
  ignored keys, Thrift fallback and the 100000-worker ceiling, database quota
  overrides, distinct transaction deadlines, report coalescing, clone limits,
  disk selection semantics, and conditional logging/checkpoint pressure.
- Update `docs/fe-stall-investigation-20260921.md` and its reproduction baseline
  to the user's confirmed Xms125g/Xmx300g attachment; distinguish source defaults
  from supplied settings, especially the earlier 4096-worker hypothesis.
  Incorporate the reported ingestion failures at lower Thrift ceilings: retain
  the current capacity while distinguishing idle connections, useful work and
  downstream blocking; do not classify the ceiling itself as a proven cause.
  Record SSD-backed FE metadata and separate local I/O evidence from replicated
  journal acknowledgements, in-memory catalog work and lock contention.
- This is configuration/source analysis; no production settings or FE/BE runtime
  code are changed, and no full-cluster reproduction is claimed.

## Large-cluster FE stall investigation (2026-09-21)

- `docs/fe-stall-investigation-20260921.md`: trace week-scale ingestion stalls
  through Thrift idle connections and rejection, journal/metadata locks,
  checkpoint/GC, transaction cleanup and publishing, metrics collection, BE HTTP
  waits, and reused RPC timeouts. Distinguish verified code mechanisms from
  unconfirmed production causes, and include an offline diagnosis/remediation
  guide. Record isolated libthrift and Spring Boot property-binding evidence.
  Incorporate the reported 512G/96-core, OpenJDK 17.0.2 ZGC, Xms180g/Xmx360g
  deployment: distinguish heap limits from commitment, checkpoint's integer
  used/max threshold, missing ZGC pool metrics, allocation stalls, and runtime
  version/heap-resizing experiments without claiming a production root cause.
  Add a phased single-host reproduction plan covering real FE/BE ingestion,
  simulated report scale, small-heap quorum tests, and isolated production-size
  JVM tests, with explicit limits on equivalence to the 600-host deployment.
- `tools/fe-stall-collect.sh`: add opt-in local evidence collection with bounded
  commands, private new output directories, optional JVM thread snapshots and a
  single loopback metrics request. Do not collect process arguments/environment,
  upload evidence, run GC/dumps, or alter services. Register its commercial header
  and teach the source-header checker shell comment syntax.
- This investigation does not change FE/BE runtime code or claim to reproduce
  the production incident; the collector is syntax- and smoke-tested locally.

## Performance deep audit (2026-09-21)

- `docs/performance-deep-audit-20260921.md`: document six additional opportunities
  in mixed window aggregation, sliding MIN/MAX, JSONB conversion, ARRAY reads,
  pipeline metrics and LRU recovery. Record isolated algorithm/library results,
  adverse random-input results and excluded paths after planner checks. Prioritize
  the existing query, ingestion and lifetime findings alongside ARM/NUMA follow-up
  experiments. No database implementation changes or end-to-end speedup claims.

## Database bug audit (2026-09-07)

- `docs/bug-audit-20260907.md`: record additional query correctness and JDBC
  array fidelity findings, reproduction inputs and observed results, plus the
  transaction visible-version notification overwrite found during broader review.
- `docs/performance-audit-20260907.md`: document ten optimization opportunities
  across planning, execution, ingestion, storage, cloud metadata and report
  processing, with current-method measurements and algorithm-model evidence.
- `docs/fe-memory-gc-audit-20260907.md`: record FE collector metric compatibility,
  Arrow native-buffer retention, long-lived object/cache lifecycle findings,
  isolated current-class checks and a read-only local FE memory observation.
  Cross-check the external 23-item review, correct overbroad Flight/profile,
  InsertOverwrite and capacity claims, and extend the report to 22 MEM entries
  plus nine capacity/GC topics. Add Ranger audit, connection reset, Flight
  multi-statement cleanup and DFS cleanup-failure findings, with seven new
  isolated method probes and an equal-heap-limit G1/ZGC flag comparison.
  These audit reports do not change database implementation or fix the findings.

## FE company license display (2026-09-07)

At the maintainer's request, the FE copyright page temporarily omits the
company proprietary license reader, download link and commercial summary in
both languages. Company copyright, upstream attribution and open-source
readers remain visible. The commercial license decision, source headers and
license files in the installation and static resources remain unchanged.

## A02 company license decision (2026-09-07)

The maintainer confirmed a proprietary commercial policy for company-owned
additions and modifications not already licensed under other terms. Earlier
Apache grants, upstream backports and third-party rights are retained. Historical
pending-license statements later in this file describe the earlier review state.

- `LICENSE-MASSDB.txt`, `dist/headers/massdb-commercial.txt`,
  `dist/product-provenance.json`, `dist/source-headers.json`: record the scope,
  agreement-based authorization and open-source exceptions. Move 11 independent
  files from pending to `LicenseRef-MassDB-Commercial`; retain the four existing
  independent Apache files and all original upstream headers.
- `build-support/check-source-headers.py`, `.licenserc.yaml`,
  `fe/check/checkstyle/checkstyle.xml`: validate commercial and Apache headers,
  license text hashes and npm references; keep rejection of future pending files.
- `ui/LICENSE.txt`, `ui/package{,-lock}.json`: point current package metadata to
  the complete scope notice, preserving any rights previously granted under the
  upstream package's historical ISC declaration.
- `build.sh`, `build-support/prepare-product-notices.py`, `dist/LICENSE-dist.txt`:
  carry the commercial notice in component builds and `fe/legal/` in the full
  package; the root license points to that location without extra root files.
- The public UI legal page adds a company-license reader and download, with
  Chinese/English scope text. Source-header, package and browser checks cover
  missing/mismatched notices and preserved third-party rights. Contributor guides
  and the implementation plan record the decision and remaining release work.

This licensing change does not alter SQL execution or storage code. It does not
complete third-party license review or determine customer-specific contract terms.

## Product version presentation (2026-09-07)

- `fe/be-java-extensions/jdbc-scanner/src/main/java/org/apache/doris/jdbc/MySQLJdbcExecutor.java`:
  retain JSON number text until conversion to the target array element type,
  preserving large-integer/decimal precision and floating-point signed zero without
  intermediate `Double` rounding or repeated `BigDecimal` parsing. Preserve NULL
  elements, including nested NULL arrays, and parse timestamp fractions with
  nanosecond fields to retain microseconds at precisions 0–6. The JDBC regression
  suite compares native reads, external reads and inserted copies at these boundaries.
- `fe/fe-core/src/main/java/org/apache/doris/datasource/jdbc/client/JdbcMySQLClient.java`:
  recognize both Doris and MassDB in the remote `version_comment`, independently
  of letter case and the default locale. Keep original column metadata and Doris
  type mapping for MassDB JDBC catalogs; ordinary MySQL retains its existing mapping.
  `regression-test/suites/external_table_p0/jdbc/test_doris_jdbc_catalog.groovy`
  compares native and JDBC column types for large integers, decimals, dates,
  timestamps and arrays.
  Read parameterized Doris decimal precision/scale and string/binary lengths from
  the full type declaration; array-column JDBC metadata does not describe element
  parameters. Regression coverage includes nested decimals, CHAR and VARCHAR arrays.
- `fe/fe-core/src/main/java/org/apache/doris/httpv2/controller/HardwareInfoController.java`,
  `fe/fe-core/src/main/java/org/apache/doris/httpv2/rest/{FeVersionInfoAction,BootstrapFinishAction}.java`
  and `fe/fe-core/src/main/java/org/apache/doris/metric/MetricRepo.java`: use the
  product version for the FE home page, version/bootstrap HTTP responses and
  the version metric label. Separate build metadata remains available for diagnostics.
- `be/src/http/{web_page_handler.cpp,action/version_action.cpp}`: use the same
  product version on the BE home page, page footer and version HTTP response;
  the page version no longer includes the build hash, platform or compiler details.
- `gensrc/script/gen_build_version.sh` generates a shared product version for
  Java and C++; BE uses the generated constant directly in its heartbeat response.
- `fe/fe-core/src/main/java/org/apache/doris/system/HeartbeatMgr.java`,
  `fe/fe-core/src/main/java/org/apache/doris/service/FrontendServiceImpl.java`
  and `be/src/agent/heartbeat_server.cpp`: report that product version in local
  and remote FE heartbeats and BE heartbeats. `SHOW FRONTENDS`, `SHOW BACKENDS`
  and the corresponding `SHOW PROC` tables display `massdb-2.0.5-sql-rc02`
  without a Git hash. Build diagnostics and export provenance retain build IDs.
- `fe/fe-core/src/main/java/org/apache/doris/qe/GlobalVariable.java`: display
  `massdb-2.0.5-sql-rc02` through `@@version_comment`, derived from the build's
  version components without a Git hash or mode suffix. Keep `@@version` and
  the MySQL handshake at the existing `5.7.99` compatibility value.
- `build-support/prepare-product-notices.py`, `ui/src/constants/branding.ts` and
  `ui/src/pages/legal-notices/index.tsx`: derive `MassDB V2.0.5` for the public
  version display while retaining the complete build version and source identity
  in distribution metadata. Hotfix and release-candidate fields remain separate.

## Product release candidate rc02 (2026-09-06)

- `ui/src/components/legal-footer/index.tsx` and `ui/public/locales/{en-us,zh-cn}.json`:
  simplify the footer to company attribution, product name and the notices link;
  retain the copyright scope in the notices page and NOTICE, and retain the
  MariaDB attribution and license link.
- `gensrc/script/gen_build_version.sh`: advance the independent product version
  to `massdb-sql-2.0.5-rc02`; the Apache Doris source baseline remains `4.0.5-rc01`.
- `dist/RELEASE-NOTES.txt`: record rc02 and the Playground layout improvements.
- `AGENTS.md` and the distribution guide: record the maintainer's standing
  authorization to discard this checkout's test metadata and obsolete
  installations on rebuild; retain only the latest verified output package.

## Historical changes through bdd44bf2835b

| Path | Change and attribution handling |
| --- | --- |
| `be/src/http/default_path_handlers.cpp` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `be/src/http/web_page_handler.cpp` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `be/src/olap/compaction.cpp` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `be/src/olap/rowset/segment_v2/inverted_index/query_v2/collect/multi_segment_util.h` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `be/src/tools/meta_tool.cpp` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `be/src/vec/functions/function_multi_match.cpp` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `be/src/vec/functions/function_search.cpp` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `be/test/vec/function/function_search_test.cpp` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `build-for-release.sh` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `build.sh` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `docker-compose/README.md` | Added in this fork. See the provenance evidence appendix for authorship and licensing status. |
| `docker-compose/conf/be/be.conf` | Copied from `conf/be.conf`; original ASF header retained, whitespace adjusted and modification notice added. |
| `docker-compose/conf/fe/fe.conf` | Copied from `conf/fe.conf`; original ASF header retained, whitespace adjusted and modification notice added. |
| `docker-compose/docker-compose.be-host.yml` | Added in this fork. See the provenance evidence appendix for authorship and licensing status. |
| `docker-compose/docker-compose.fe-host.yml` | Added in this fork. See the provenance evidence appendix for authorship and licensing status. |
| `docker-compose/docker-compose.same-host.yml` | Added in this fork. See the provenance evidence appendix for authorship and licensing status. |
| `docs/group-commit-be-restart-fix-plan.md` | Added in this fork. See the provenance evidence appendix for authorship and licensing status. |
| `fe/fe-common/src/main/java/org/apache/doris/common/Config.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/catalog/Env.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/catalog/TabletInvertedIndex.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/cloud/transaction/CloudGlobalTransactionMgr.java` | Apache Doris upstream backport(s) #61881; local commit(s) `5abf4fdd0d5`. Upstream authorship is retained; no company-original change is claimed. |
| `fe/fe-core/src/main/java/org/apache/doris/httpv2/controller/HardwareInfoController.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/load/GroupCommitManager.java` | Apache Doris upstream backport(s) #60652 and #61555; local commit(s) `3d3b870a175 and 508fb026de8`. Upstream authorship is retained; no company-original change is claimed. |
| `fe/fe-core/src/main/java/org/apache/doris/master/ReportHandler.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/planner/GroupCommitPlanner.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/qe/Coordinator.java` | Apache Doris upstream backport(s) #60652; local commit(s) `3d3b870a175`. Upstream authorship is retained; no company-original change is claimed. |
| `fe/fe-core/src/main/java/org/apache/doris/rpc/BackendServiceClient.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/rpc/BackendServiceProxy.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/system/SystemInfoService.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/task/AgentTaskCleanupDaemon.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/task/PublishVersionTask.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/transaction/DatabaseTransactionMgr.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/java/org/apache/doris/transaction/GlobalTransactionMgr.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `fe/fe-core/src/main/resources/doris-logo.png` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |
| `fe/fe-core/src/test/java/org/apache/doris/cloud/transaction/CloudGlobalTransactionMgrTest.java` | Apache Doris upstream backport(s) #61881, test part taken on 2026-11-10 from the branch-4.1 backport `291f6869f78` (`5abf4fdd0d5` had omitted it). Upstream authorship is retained; no company-original change is claimed. |
| `fe/fe-core/src/test/java/org/apache/doris/master/ReportHandlerTest.java` | Added in this fork. See the provenance evidence appendix for authorship and licensing status. |
| `fe/fe-core/src/test/java/org/apache/doris/system/SystemInfoServiceTest.java` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `gensrc/script/gen_build_version.sh` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `regression-test/suites/load_p0/routine_load/test_routine_load_be_restart.groovy` | Apache Doris upstream backport(s) #61881; local commit(s) `5abf4fdd0d5`. Upstream authorship is retained; no company-original change is claimed. |
| `regression-test/suites/search/test_search_dsl_syntax.groovy` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `thirdparty/build-thirdparty.sh` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `ui/public/img/background.png` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |
| `ui/public/img/logo.png` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |
| `ui/src/components/codemirror-with-fullscreen/codemirror-with-fullscreen.tsx` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `ui/src/components/codemirror-with-fullscreen/massdb.css` | Renamed from `ui/src/components/codemirror-with-fullscreen/doris.css`; original notices retained. |
| `ui/src/favicon.ico` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |
| `ui/src/index.html` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `ui/src/router/index.ts` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `webroot/be/favicon.ico` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |
| `webroot/be/index.html` | Modified relative to upstream source baseline; original license header retained, modification notice added. |
| `webroot/be/logo.png` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |
| `webroot/be/massdb.css` | Renamed from `webroot/be/doris.css`; original notices retained. |
| `webroot/be/massdb.js` | Renamed from `webroot/be/doris.js`; original notices retained. |
| `webroot/static/doris-logo.png` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |
| `webroot/static/favicon.ico` | Replaced visual asset; modification recorded in this inventory, also copied into FE/UI legal resources. Company ownership evidence remains pending. |

The intervening commits include upstream fixes (`3d3b870a175`, `508fb026de8`, `5abf4fdd0d5`). These are not identified as company-original work. Full comparison methodology and contributor evidence status are in [the evidence appendix](docs/massdb-sql-copyright-review-evidence.md).

## Copyright implementation

The 2026-09-06 implementation adds a public legal-notices page, runtime library attribution, deterministic UI component notices and release checks. Router changes keep the legal page and sign-in public and evaluate login state on each navigation. FE assembly places the corresponding MariaDB source outside the web bundle. BE relinking delivery remains a separate, unfinished release task.

Localization JSON files cannot contain comments; their changes are recorded here: `ui/public/locales/zh-cn.json` and `ui/public/locales/en-us.json` add the legal-page text. The UI lockfile records the resolved build dependencies. `dist/product-provenance.json` records source/version mapping and separately records decisions that remain pending.

See [the implementation plan](docs/massdb-sql-copyright-productization-plan.md) for completed verification and remaining release requirements.

## Implementation file inventory (2026-09-06)

Existing Apache-derived files retain their original headers and carry the fixed
MassDB modification notice. For JSON metadata, the lockfile, and ignore rules,
this inventory provides the associated modification record. The generated UI
and FE `legal/MODIFICATIONS.txt` carry this file with the notices.

| Scope | Files | Change |
| --- | --- | --- |
| Product documentation | `README.md`, `CONTRIBUTING.md`, `AGENTS.md`, `ui/README.md`, `docker-compose/README.md` | Product identity, contribution rules, build and legal-material instructions. |
| FE web presentation | `ui/src/pages/{login,layout}/index.tsx`, `ui/src/pages/login/index.less`, `ui/src/router/{index.ts,renderRouter.tsx}`, `ui/src/index.{tsx,html}`, `ui/src/utils/utils.ts` | Shared footer, public notice route, live login-state evaluation and proxy-aware resources. |
| UI text and metadata | `ui/public/locales/{en-us,zh-cn}.json`, `ui/package.json`, `ui/package-lock.json`, `.gitignore`, `ui/.nvmrc`, `ui/.npmrc` | Legal-page translations, locked toolchain/dependencies and internal package identity. The pre-existing ISC metadata remains under review. |
| UI collection | `ui/config/webpack.common.js`, `ui/scripts/collect-bundled-licenses.cjs` | Build metadata, module/license inventory, SBOM, asset hashes and webpack evidence. |
| New UI components | `ui/src/constants/branding.ts`, `ui/src/components/legal-footer/`, `ui/src/pages/legal-notices/` | Typed product metadata, runtime attribution and local license readers. New-file license and company copyright decisions remain pending; explicit transition headers are checked by the source-header registry. |
| Distribution tooling | `build.sh`, `build-support/prepare-product-notices.py`, `dist/product-provenance.json` | Verify UI/JAR resources and assemble matching MariaDB source separately in FE packages. New tooling license decision remains pending. |
| License evidence | `dist/LICENSE-dist.txt`, `dist/ui-licenses/` | Correct MariaDB version and LGPL paths; preserve supplemental third-party text with source URLs and hashes. |
| Header correction | Three `docker-compose/docker-compose.*.yml` files and `fe/fe-core/src/test/java/org/apache/doris/master/ReportHandlerTest.java` | Maintainer confirmed independent authorship. Removed ASF contributor-agreement statement while retaining the existing Apache 2.0 grant; company ownership remains unverified. |
| Java header checks | `fe/check/checkstyle/checkstyle.xml`, `dist/headers/apache-2.0.txt` | Check the independent test's generic Apache header separately; keep upstream checks for other Java files. |
| BE presentation | `be/src/http/web_page_handler.cpp`, `be/src/http/default_path_handlers.cpp` | Match image alternative text to MassDB SQL and label Apache Doris documentation as an upstream reference. |
| Verification | `ui/scripts/legal-notices.test.cjs`, `build-support/test_product_notices.py` | Public routing/browser checks and artifact validation with failure cases. New test-file licensing remains pending. |
| Planning and evidence | `docs/massdb-sql-copyright-productization-plan.md`, `docs/massdb-sql-copyright-review-evidence.md`, `MODIFICATIONS.md` | Implementation status, historical source inventory and release requirements. |

Only modification-notice comments were added to the other historical text files
listed above; no database execution behavior is changed by those annotations.
A historical new path is not evidence of company ownership. Asset evidence,
upstream cherry-pick mapping, new-code licensing and complete FE/BE release
validation remain open as recorded in the plan.


## Pre-commit review corrections (2026-09-06)

- `build-support/prepare-product-notices.py`, `build.sh`, `env.sh`: assemble FE
  notices from the pinned local MariaDB source archive; validate Python and
  Node/npm before dependency compilation. Custom/headless UI paths need no Node.
  Source archives use Git export metadata or an explicit source reference;
  development builds may report `unknown` instead of inventing a commit.
- `dist/sources/`, `dist/source-version.json`, `.gitattributes`, `.gitignore`:
  retain corresponding LGPL source and support source-archive provenance.
- `build-support/check-source-headers.py`, `dist/source-headers.json`,
  `.licenserc.yaml`, `.github/workflows/license-eyes.yml`,
  `fe/check/checkstyle/checkstyle.xml`, `dist/headers/apache-2.0.txt`:
  validate registered transition headers, existing Apache grants and unchanged
  upstream headers. New independent Java uses a `massdb/` path segment and the
  complete generic Apache or company/SPDX template. `build-for-release.sh`
  rejects unresolved licensing and unknown source references.
- `docker/compilation/Dockerfile.ui` supplies a separate supported UI toolchain;
  legacy `Dockerfile`, `Dockerfile.gcc7`, `Dockerfile.gcc10` and `arm/Dockerfile`
  retain their native compiler environments and document the UI split.
- `ui/src/components/legal-footer/index.tsx`, `ui/src/constants/branding.ts`,
  `ui/src/index.html`, `ui/scripts/collect-bundled-licenses.cjs`:
  hide unconfirmed company-specific scope wording while keeping MariaDB notices,
  identify route segments case-sensitively from the end, and use the configured
  notice Python interpreter.
- `build-support/test_product_notices.py` and `ui/scripts/legal-notices.test.cjs`
  add offline/source archive, toolchain, attribution and ambiguous-prefix cases.
- `AGENTS.md`, `ui/README.md`, `docker/README.md`, the implementation plan and
  evidence appendix document the toolchain, transition state and review results.

The four historical independent files already contained Apache 2.0 license
language before this work. Its retention is an engineering preservation choice,
not verification of the original grant's authority or corporate ownership.
The source-header registry records pending new-file licensing separately.

## Full package build correction (2026-09-06)

- `build-for-release.sh`: copy the FoundationDB tools before compression so
  the archive includes the same tools as the unpacked release directory.

## Login footer presentation (2026-09-06)

- `ui/src/pages/login/index.tsx`, `ui/src/pages/login/index.less`,
  `ui/src/components/legal-footer/index.tsx` and `index.less`: extend the login
  background across the page and use a transparent, wrapping footer without a
  divider. Keep all runtime attributions and license links visible, with the
  existing footer appearance on business pages.

## Isolated package rebuild (2026-09-06)

- `build.sh`: honor `--output` when copying Cloud and FoundationDB tools so a
  rebuild into a fresh directory does not replace the default output files.

## Distribution artifact review (2026-09-06)

- `ui/src/pages/legal-notices/index.tsx` and `ui/scripts/legal-notices.test.cjs`:
  require plain-text notices and reject successful HTTP responses containing
  HTML/JSON error bodies; verify recovery after a missing notice is restored.
- `build.sh`: copy common declarations into Cloud output and include distribution
  notices, product/upstream version mapping and scoped native-link evidence.
- `build-support/prepare-product-notices.py`, `build-support/test_product_notices.py`:
  require clean known source provenance for release, and inventory actual Java
  archives, nested archives, embedded notices and Maven declarations offline.
  SBOM generation does not mark license review complete.
- `dist/LICENSE-dist.txt`, `dist/NOTICE-dist.txt`, `dist/licenses/`,
  `dist/binary-license-evidence.json`, `dist/native-link-evidence.json` and
  `dist/RELEASE-NOTES.txt`: record FoundationDB 7.1.57/7.3.69, Debezium 1.9.8.Final,
  Jindo binary license uncertainty and evidence scoped to the reviewed ARM64
  executables. Keep conditional native dependencies in the build catalog.
- `.gitignore`: exclude the local `.claude/` tool directory without inspecting it.
- The implementation plan, review appendix and dated package review record retain
  unresolved rights decisions and distinguish historical artifacts from current
  source validation.

## Authenticated footer presentation (2026-09-06)

- `ui/src/pages/layout/index.tsx`: use the transparent, compact footer throughout
  the authenticated layout, including Playground and QueryProfile. Let the page
  background continue behind the footer, remove its divider, and wrap runtime
  attributions without hiding copyright text or license links.

## Company attribution (2026-09-06)

- `NOTICE.txt`, `dist/product-provenance.json`: enable the maintainer-requested
  2026 attribution for company-owned modifications and original additions, using
  the Chinese and English company names. Retain all existing upstream notices;
  this attribution does not select a license for the pending independent files.
- `build-support/prepare-product-notices.py`, `build-for-release.sh`:
  derive the company addendum from product metadata and verify the source NOTICE
  during UI generation and release preflight. Include NOTICE at the release root;
  existing component and FE legal packaging also carry the company addendum.
- `build-support/test_product_notices.py`, `ui/scripts/legal-notices.test.cjs`:
  check metadata drift, missing company attribution despite updated hashes,
  public NOTICE access, and company display in both authenticated UI languages.
- `ui/README.md` and the implementation/review documents record attribution
  maintenance and distinguish customer materials from internal build evidence.

## Minimal installation package (2026-09-06)

- `build-support/prepare-product-notices.py`: assemble a new full installation
  from unchanged component inputs, retain runtime files and applicable legal
  materials, and store SBOMs, link evidence, source history, checksums and separate
  debug symbols in an external audit directory. Remove UI audit inventories from
  the delivered FE JAR and verify its remaining assets against the build inventory.
- `build.sh`, `dist/LICENSE-dist.txt`: stop copying historical native-link reports
  into components and remove the catalog's dependency on an on-disk evidence file.
- `build-for-release.sh`: use an isolated output directory, propagate the product
  version into the build, include Hive UDF, and use the common package assembler.
- `dist/RELEASE-NOTES.txt`, `ui/public/locales/en-us.json` and `zh-cn.json`:
  retain concise product modification and source-access explanations; keep
  internal implementation history out of the installed UI and package root.
- `build-support/test_product_notices.py`: exercise package input preservation,
  exclusion of audit files and separate symbols, required notices and sources,
  rejection of live data, and validation of FE assets after inventory removal.

The full package retains one shared set of plain-text license materials under
`fe/legal/`; normal component builds keep their own declarations for independent
distribution. No runtime library is stripped or removed by this packaging step.

## Build output retention (2026-09-06)

- `build-for-release.sh`: remove the current build's temporary component copies
  only after successful assembly and archive checks. Stage builds outside output,
  compress audit records and symbols under `.build-records/`, and publish only the
  final package/archive/checksum to `output/`. Refuse existing destination paths
  and stop immediately on build failure, preserving inputs for diagnosis.
- `ui/scripts/collect-bundled-licenses.cjs`, `ui/scripts/legal-notices.test.cjs`
  and `ui/README.md` use `.build-records/ui/` for build evidence and screenshots.
- `.gitignore`, `.licenserc.yaml`, `AGENTS.md` and the distribution guide separate
  internal records from deliverables and protect local installations and database
  state during cleanup. Path migrations and subsequent maintainer-requested
  deletion of the old installations and their data are recorded separately;
  historical installation copies are not retained by default.

## Playground layout (2026-09-06)

- `ui/src/pages/layout/` and `ui/src/pages/playground/`: size the SQL workspace
  between the navigation and runtime footer, align its panels and toolbars, and
  remove independent viewport heights and fixed search positioning. Keep the
  database tree and query results scrollable inside their panels.
- The database search and refresh controls occupy separate accessible controls;
  sidebar dragging updates the layout column and editor width, and narrow windows
  stack the tree above the editor. Existing upstream headers remain unchanged.
- `ui/scripts/legal-notices.test.cjs` checks panel/footer geometry, search/refresh,
  tree scrolling and sidebar resizing alongside the existing notice checks.
