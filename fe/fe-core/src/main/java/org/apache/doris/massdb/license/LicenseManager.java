// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import org.apache.doris.common.Config;
import org.apache.doris.common.DdlException;
import org.apache.doris.common.ErrorCode;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.ByteArrayOutputStream;
import java.io.DataInput;
import java.io.DataOutput;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** FE-owned management service. Query consumers only read published snapshots and the trusted clock. */
public final class LicenseManager implements AutoCloseable {
    private static final Logger LOG = LogManager.getLogger(LicenseManager.class);

    public enum Action {
        STATUS, DEPLOYMENT, VALIDATE, IMPORT, IMPORT_RECEIPT,
        CLOCK_CHALLENGE, CLOCK_REPAIR, CLOCK_REPAIR_RECEIPT, CLOCK_CONFIRM
    }

    /** The existing FE journal and leadership remain the authority for durable writes. */
    public interface Host {
        boolean isMaster();

        Membership membership();

        default long frontendVersion() {
            return membership().version;
        }

        /**
         * Writes the record to the journal. Throws {@link NotCommittedException} when the record is refused
         * before anything is written; any other failure leaves the outcome unknown.
         */
        void commit(short operation, LicensePersistRecord record) throws IOException;

        /** Before the one-time deployment initialization only: every registered FE carries the license module. */
        boolean activationReady();

        /** The plain manifest earlier FEs read; this version only compares it with the built-in keys. */
        String trustStorePath();

        /** The issuer-signed manifest that may add keys; empty or null when none is configured. */
        default String signedTrustManifestPath() {
            return Config.massdb_license_trust_manifest_signed;
        }

        /** The trust root; tests substitute their own, production always uses the keys compiled into the jar. */
        default LicenseTrustStore builtInTrust() throws LicenseException {
            return LicenseTrustStore.builtIn();
        }

        Map<String, Object> localCapability(String trustDigest);

        /** What the other FEs' wall clocks say about ours; UNKNOWN without a majority to compare with. */
        default LicenseClock.PeerVerdict peerClockVerdict(long selfWallMillis, long toleranceMillis) {
            return LicenseClock.PeerVerdict.UNKNOWN;
        }

        /** Registered FEs whose trust digest differs from ours, as "node=digest-prefix"; unreachable ones skipped. */
        default List<String> trustDigestMismatches(String localDigest) {
            return Collections.emptyList();
        }
    }

    public static final class Membership {
        public final int feNodes;
        public final int beNodes;
        public final long version;

        public Membership(int feNodes, int beNodes, long version) {
            if (feNodes < 0 || beNodes < 0 || version < 0) {
                throw new IllegalArgumentException("Invalid license membership snapshot");
            }
            this.feNodes = feNodes;
            this.beNodes = beNodes;
            this.version = version;
        }
    }

    @FunctionalInterface
    public interface MembershipMutation {
        void run() throws DdlException;
    }

    /**
     * A journal write refused before anything was written (leadership lost, an invalid operation): the record
     * can never be replayed, so the commit is known not to have happened rather than uncertain (review L4).
     */
    public static final class NotCommittedException extends IOException {
        private static final long serialVersionUID = 1L;

        public NotCommittedException(String message) {
            super(message);
        }
    }

    private static final UUID UNINITIALIZED = new UUID(0, 0);
    private static final int MAX_RATE_IDENTITIES = 4096;
    private static final int MAX_REPLAY_GAPS = 32;
    private static final long MAX_PROBE_BACKOFF_NANOS = TimeUnit.SECONDS.toNanos(60);
    /** A settled local suspicion must hold this long on the master before it is persisted for the cluster. */
    static final long SUSPECT_PERSIST_NANOS = TimeUnit.MINUTES.toNanos(5);
    private static final long PEER_CLOCK_CHECK_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(60);
    private static final long TRUST_CHECK_INTERVAL_NANOS = TimeUnit.HOURS.toNanos(1);
    private static final long MEMBERSHIP_RECONCILE_NANOS = TimeUnit.SECONDS.toNanos(30);
    /**
     * How long a management caller waits for its turn on the license executors (review L7). Work still queued after
     * this is withdrawn and never runs, and the caller is answered NOT_SUBMITTED; work that has started is waited
     * for, the journal bounds it. Two nested waits stay below the 15 s socket timeout of a follower's forward, so a
     * forwarded request gets this definite answer instead of UNKNOWN. Not final so that tests can shorten it.
     */
    static volatile long queueWaitMillis = 5000;

    /** Work withdrawn from a license executor's queue before it started. */
    private static final class QueueWaitExceeded extends Exception {
        private static final long serialVersionUID = 1L;

        private QueueWaitExceeded() {
            super(null, null, false, false);
        }
    }

    /**
     * A journal this FE did not apply. Every license record is a full snapshot, so the next record closes the gap;
     * a skipped member operation can at most undercount members until this FE is rebuilt from an image. Recorded
     * for the status page and logs only, never persisted and never a reason to stop protected reads.
     */
    public static final class ReplayGap {
        public final long journalId;
        public final short opCode;
        public final String kind;
        public final long wallMillis;

        ReplayGap(long journalId, short opCode, String kind, long wallMillis) {
            this.journalId = journalId;
            this.opCode = opCode;
            this.kind = kind;
            this.wallMillis = wallMillis;
        }

        Map<String, Object> toMap() {
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("journal_id", journalId);
            value.put("op_code", opCode);
            value.put("kind", kind);
            value.put("wall_millis", wallMillis);
            return value;
        }
    }

    /** Atomic read view for the query hot path, preventing torn reads between snapshot and clock. */
    private static final class PublishedState {
        private final LicenseSnapshot snapshot;
        private final LicenseClock clock;

        private PublishedState(LicenseSnapshot snapshot, LicenseClock clock) {
            this.snapshot = snapshot;
            this.clock = clock;
        }
    }

    private final Host host;
    private final boolean checkpoint;
    private final LicenseClock.TimeSource time;
    private final LicenseClock.Settings clockSettings;
    private final LicenseImportPolicy policy = new LicenseImportPolicy();
    private final ThreadPoolExecutor verification;
    private final ThreadPoolExecutor mutations;
    private final Map<String, Bucket> rates = new LinkedHashMap<>();
    private final AtomicBoolean maintenancePending = new AtomicBoolean();
    private final AtomicInteger leadershipGeneration = new AtomicInteger();
    private volatile LicensePersistRecord committed;
    // Only the latest successfully applied state is retained; no historical or cross-trust cache.
    private LicensePersistRecord.Restored verifiedState;
    private volatile long appliedVersion;
    private volatile LicenseImportState imports;
    private volatile LicenseClock clock;
    private volatile LicenseClockRepair repair;
    private volatile LicenseSnapshot snapshot;
    private volatile PublishedState published;
    private volatile LicenseVerifier verifier = new LicenseVerifier(Collections.emptyMap());
    private volatile LicenseClockRepairVerifier repairVerifier = new LicenseClockRepairVerifier(Collections.emptyMap());
    private volatile String trustDigest;
    private volatile boolean trustLoaded;
    private volatile boolean recoveryComplete;
    private volatile boolean invalidSlots;
    private volatile List<Map<String, Object>> isolatedSlots = Collections.emptyList();
    private volatile boolean leader;
    private volatile boolean bootstrapEligible;
    private volatile boolean closed;
    private volatile LicensePersistRecord uncertainCommit;
    private volatile LicensePersistRecord committedPendingApply;
    private ScheduledExecutorService scheduler;
    private long lastMaintenanceWarningNanos = Long.MIN_VALUE;
    private long lastReportedClockEpoch = -1;
    private boolean lastReportedClockSuspect;
    private final ArrayDeque<ReplayGap> replayGaps = new ArrayDeque<>();
    private volatile long replayGapCount;
    private volatile long ignoredRecordCount;
    private int probeFailures;
    private long nextProbeNanos;
    private long suspectSinceNanos = Long.MIN_VALUE;
    private long nextPeerClockCheckNanos;
    private final AtomicBoolean peerClockCheckRunning = new AtomicBoolean();
    private long nextTrustCheckNanos;
    private final AtomicBoolean trustCheckRunning = new AtomicBoolean();
    private volatile boolean membershipDirty = true;
    private volatile long nextMembershipRefreshNanos;

    public LicenseManager(Host host, boolean checkpoint) {
        this(host, checkpoint, LicenseClock.SYSTEM);
    }

    LicenseManager(Host host, boolean checkpoint, LicenseClock.TimeSource time) {
        this.host = host;
        this.checkpoint = checkpoint;
        this.time = time;
        this.clockSettings = clockSettings();
        nextProbeNanos = time.monotonicNanos();
        nextPeerClockCheckNanos = nextProbeNanos;
        nextTrustCheckNanos = nextProbeNanos;
        nextMembershipRefreshNanos = nextProbeNanos;
        verification = checkpoint ? null : executor(2, "license-verification");
        mutations = checkpoint ? null : executor(1, "license-commit");
        snapshot = new LicenseSnapshot(UNINITIALIZED, null, null, null, 0, 0,
                false, false, false, 0, 0);
        published = new PublishedState(snapshot, null);
    }

    static LicenseClock.Settings clockSettings() {
        return new LicenseClock.Settings(seconds(Config.massdb_license_clock_rollback_tolerance_seconds),
                seconds(Config.massdb_license_clock_startup_tolerance_seconds),
                seconds(Config.massdb_license_clock_settling_seconds));
    }

    private static long seconds(long value) {
        return TimeUnit.SECONDS.toMillis(Math.max(0, Math.min(value, LicenseClock.MAX_MILLIS / 1000)));
    }

    private static ThreadPoolExecutor executor(int workers, String name) {
        return new ThreadPoolExecutor(workers, workers, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(32), threads(name), new ThreadPoolExecutor.AbortPolicy());
    }

    private static ThreadFactory threads(String name) {
        AtomicInteger next = new AtomicInteger();
        return runnable -> {
            Thread thread = new Thread(runnable, name + "-" + next.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }

    public LicenseManagementResult execute(Action action, String payload, String principal, boolean administrator)
            throws LicenseManagementException {
        if (closed || checkpoint) {
            throw failure("LICENSE_NOT_READY", 503, "NOT_SUBMITTED", null);
        }
        if (action == Action.STATUS) {
            return status(administrator);
        }
        if (!administrator) {
            throw failure("LICENSE_ADMIN_REQUIRED", 403, "NOT_SUBMITTED", null);
        }
        if (!host.isMaster() || !leader) {
            throw failure("LICENSE_NOT_LEADER", 503, "NOT_SUBMITTED", null);
        }
        requireInitialized();
        if (action == Action.DEPLOYMENT) {
            Membership membership = host.membership();
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("schema_version", 1);
            body.put("product", "MassDB SQL");
            body.put("deployment_id", committed.getDeploymentId().toString());
            body.put("registered_fe_nodes", membership.feNodes);
            body.put("registered_be_nodes", membership.beNodes);
            return new LicenseManagementResult(200, body);
        }
        if (action == Action.IMPORT_RECEIPT) {
            return importReceipt(payload);
        }
        if (action == Action.CLOCK_REPAIR_RECEIPT) {
            return repairReceipt(payload);
        }
        // Size rejection precedes rate accounting, queue allocation and cryptographic verification.
        if (action != Action.CLOCK_CHALLENGE && action != Action.CLOCK_CONFIRM) {
            int maximum = action == Action.CLOCK_REPAIR ? LicenseClockRepairVerifier.MAX_COMPACT_LENGTH
                    : LicenseVerifier.MAX_COMPACT_LENGTH;
            if (payload == null || payload.length() > maximum) {
                throw failure("LICENSE_INPUT_TOO_LARGE", 400, "NOT_SUBMITTED", null);
            }
        }
        rate(principal);
        String fingerprint = null;
        if (action == Action.IMPORT || action == Action.VALIDATE || action == Action.CLOCK_REPAIR) {
            try {
                fingerprint = LicenseVerifier.fingerprint(payload);
            } catch (LicenseException e) {
                throw importFailure(e, null);
            }
        }
        try {
            return await(verification, submit(verification, () -> manage(action, payload)), fingerprint);
        } catch (LicenseManagementException failure) {
            if (action == Action.CLOCK_REPAIR && "UNKNOWN".equals(failure.getBody().get("submission_status"))) {
                throw new LicenseManagementException(failure.getReason(), failure.getHttpStatus(), "UNKNOWN",
                        fingerprint, LicenseConfirmationIds.repairIdHint(payload), 0, getAppliedVersion());
            }
            throw failure;
        }
    }

    private LicenseManagementResult manage(Action action, String payload) throws LicenseManagementException {
        requireInitialized();
        if (action == Action.CLOCK_CHALLENGE) {
            return mutate(() -> {
                requireWritable();
                try {
                    Map<String, Object> body = response("LICENSE_APPLIED", "APPLIED", null, getAppliedVersion());
                    body.put("challenge", repair.newChallenge().toClaims());
                    body.put("committed_version", getAppliedVersion());
                    body.put("applied_version", getAppliedVersion());
                    return new LicenseManagementResult(200, body);
                } catch (LicenseRepairException e) {
                    if (committedPendingApply != null) {
                        return knownCommit(null, null);
                    }
                    throw repairFailure(e);
                }
            }, null);
        }
        if (action == Action.CLOCK_REPAIR) {
            return repair(payload);
        }
        if (action == Action.CLOCK_CONFIRM) {
            return mutate(() -> {
                requireWritable();
                long advanceMillis = clock.confirmPending();
                Map<String, Object> body = response("LICENSE_APPLIED", "APPLIED", null, getAppliedVersion());
                body.put("confirmed_forward_seconds", advanceMillis / 1000);
                body.put("trusted_utc", clock.confirmedNowMillis() / 1000);
                if (advanceMillis > 0) {
                    LOG.warn("License clock forward correction confirmed by an administrator: forward_seconds={}",
                            advanceMillis / 1000);
                }
                return new LicenseManagementResult(200, body);
            }, null);
        }
        final String fingerprint;
        final LicenseImportPolicy.Prepared prepared;
        try {
            fingerprint = LicenseVerifier.fingerprint(payload);
            LicensePersistRecord pending = committedPendingApply;
            if (action == Action.IMPORT && pending != null
                    && pending.submissionVersion(fingerprint) > getAppliedVersion()) {
                return importReceipt(fingerprint);
            }
            prepared = policy.prepare(payload, imports, context(), verifier);
        } catch (LicenseException e) {
            throw importFailure(e, null);
        }
        if (action == Action.VALIDATE) {
            Map<String, Object> body = response("LICENSE_VALIDATED", "NOT_SUBMITTED", fingerprint, 0);
            body.put("idempotent", prepared.isIdempotent());
            body.put("coverage_gap_seconds", prepared.getCoverageGapSeconds());
            body.put("changes", changes(prepared));
            // Hints only: import re-runs prepare and its own commit recheck; it does not accept these versions.
            body.put("expected_license_version", prepared.getExpectedLicenseVersion());
            body.put("expected_membership_version", prepared.getExpectedMembershipVersion());
            return new LicenseManagementResult(200, body);
        }
        if (prepared.isIdempotent()) {
            return importReceipt(fingerprint);
        }
        // No other FE is probed: every licensed FE version can replay the records an import writes, because
        // imports never write a state an older FE rejects (LicenseImportPolicy) and the persisted shape is frozen.
        return mutate(() -> {
            try {
                LicensePersistRecord pending = committedPendingApply;
                if (pending != null && pending.submissionVersion(fingerprint) > getAppliedVersion()) {
                    return importReceipt(fingerprint);
                }
                LicenseImportState.Receipt previous = imports.findReceipt(fingerprint);
                if (previous != null) {
                    return importReceipt(fingerprint);
                }
                requireWritable();
                LicenseImportPolicy.Prepared checked = policy.recheckForCommit(prepared, imports, context(), verifier);
                LicensePersistRecord next = committed.withImports(LicensePersistRecord.ACCEPT,
                        checked.getToPersist(), true).withoutRollout();
                persist(next, fingerprint);
                // Changes describe this commit's decision; receipts are not extended or persisted with them.
                LicenseManagementResult receipt = importReceipt(fingerprint);
                Map<String, Object> body = new LinkedHashMap<>(receipt.getBody());
                body.put("coverage_gap_seconds", checked.getCoverageGapSeconds());
                body.put("changes", changes(checked));
                return new LicenseManagementResult(receipt.getHttpStatus(), body);
            } catch (LicenseException e) {
                throw importFailure(e, fingerprint);
            } catch (IOException e) {
                throw failure("LICENSE_METADATA_UNAVAILABLE", 503, "NOT_SUBMITTED", fingerprint);
            }
        }, fingerprint);
    }

    private LicenseManagementResult repair(String payload) throws LicenseManagementException {
        final LicenseClockRepairVerifier.Ticket ticket;
        try {
            ticket = repairVerifier.verify(payload);
        } catch (LicenseRepairException e) {
            throw repairFailure(e);
        }
        return mutate(() -> {
            try {
                LicensePersistRecord pending = committedPendingApply;
                if (pending != null) {
                    LicenseClockRepair.Receipt waiting = pending.clockState().getReceipts().get(ticket.getRepairId());
                    if (waiting != null && pending.submissionVersion(waiting.getFingerprint()) > getAppliedVersion()) {
                        if (!waiting.getFingerprint().equals(ticket.getFingerprint())) {
                            throw failure("LICENSE_REPAIR_CONFLICT", 409, "NOT_SUBMITTED", ticket.getFingerprint());
                        }
                        return knownCommit(pending, ticket.getFingerprint(), ticket.getRepairId().toString());
                    }
                }
                LicenseClockRepair.Receipt previous = committed.clockState().getReceipts().get(ticket.getRepairId());
                if (previous != null) {
                    if (!previous.getFingerprint().equals(ticket.getFingerprint())) {
                        throw failure("LICENSE_REPAIR_CONFLICT", 409, "NOT_SUBMITTED", ticket.getFingerprint());
                    }
                    return repairReceipt(ticket.getRepairId().toString());
                }
                requireWritable();
                repair.commitRepair(repair.prepareRepair(payload));
                return repairReceipt(ticket.getRepairId().toString());
            } catch (LicenseRepairException e) {
                if (committedPendingApply != null) {
                    return knownCommit(ticket.getFingerprint(), ticket.getRepairId().toString());
                }
                LicenseManagementException failure = repairFailure(e);
                throw new LicenseManagementException(failure.getReason(), failure.getHttpStatus(),
                        (String) failure.getBody().get("submission_status"), ticket.getFingerprint(),
                        ticket.getRepairId().toString(), 0, getAppliedVersion());
            } catch (IOException e) {
                throw failure("LICENSE_NOT_READY", 503, "UNKNOWN", ticket.getFingerprint());
            }
        }, ticket.getFingerprint());
    }

    private synchronized LicenseManagementResult importReceipt(String fingerprint) throws LicenseManagementException {
        if (!LicenseText.isHex64(fingerprint)) {
            throw failure("LICENSE_INVALID_FINGERPRINT", 400, "NOT_SUBMITTED", null);
        }
        LicensePersistRecord pending = committedPendingApply;
        if (pending != null && pending.submissionVersion(fingerprint) > getAppliedVersion()) {
            return knownCommit(pending, fingerprint, null);
        }
        LicenseImportState.Receipt receipt = imports.findReceipt(fingerprint);
        if (receipt == null) {
            throw failure("LICENSE_IMPORT_HISTORY_UNAVAILABLE", 503, "UNKNOWN", fingerprint);
        }
        long version = committed.submissionVersion(fingerprint);
        if (version == 0) {
            throw failure("LICENSE_IMPORT_HISTORY_UNAVAILABLE", 503, "UNKNOWN", fingerprint);
        }
        Map<String, Object> body = response("LICENSE_APPLIED", "APPLIED", fingerprint, version);
        body.put("license_id", receipt.getLicenseId());
        body.put("sequence", receipt.getSequence());
        body.put("license_version", receipt.getCommittedVersion());
        return new LicenseManagementResult(200, body);
    }

    private synchronized LicenseManagementResult repairReceipt(String id) throws LicenseManagementException {
        UUID parsed = LicenseCodec.parseCanonicalUuid(id);
        if (parsed == null) {
            throw failure("LICENSE_INVALID_REPAIR_ID", 400, "NOT_SUBMITTED", null);
        }
        try {
            LicensePersistRecord pending = committedPendingApply;
            if (pending != null) {
                LicenseClockRepair.Receipt waiting = pending.clockState().getReceipts().get(parsed);
                if (waiting != null && pending.submissionVersion(waiting.getFingerprint()) > getAppliedVersion()) {
                    return knownCommit(pending, waiting.getFingerprint(), id);
                }
            }
            LicenseClockRepair.Receipt receipt = committed.clockState().getReceipts().get(parsed);
            if (receipt == null) {
                throw failure("LICENSE_REPAIR_HISTORY_UNAVAILABLE", 503, "UNKNOWN", null);
            }
            long version = committed.submissionVersion(receipt.getFingerprint());
            Map<String, Object> body = response("LICENSE_APPLIED", "APPLIED", receipt.getFingerprint(), version);
            body.put("repair_id", id);
            body.put("clock_epoch", receipt.getClockEpoch());
            return new LicenseManagementResult(200, body);
        } catch (IOException e) {
            throw failure("LICENSE_NOT_READY", 503, "UNKNOWN", null);
        }
    }

    private synchronized LicenseManagementResult status(boolean administrator) {
        LicenseClock currentClock = clock;
        LicenseSnapshot current = snapshot;
        LicenseClock.Reading reading = currentClock == null ? null : currentClock.read();
        long seconds = reading == null ? 0 : reading.getTrustedMillis() / 1000;
        LicenseSnapshot.Evaluation evaluation = reading == null ? current.evaluate(seconds) : current.evaluate(reading);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", evaluation.getPrimaryStatus().name());
        LicenseImportState state = imports;
        LicenseDocument effective = state == null ? null : currentCertificate(state, seconds);
        body.put("expires_at", effective == null ? null : effective.getExpiresAt());
        body.put("administrator", administrator);
        if (administrator) {
            LicensePersistRecord record = committed;
            body.put("deployment_id", record == null ? null : record.getDeploymentId().toString());
            body.put("activated", record != null && record.isActivated());
            body.put("recovery_ready", ready());
            body.put("reasons", evaluation.getReasons());
            body.put("warnings", evaluation.getWarnings());
            body.put("trusted_utc", seconds);
            body.put("clock_epoch", reading == null ? null : reading.getClockEpoch());
            LicenseClock.Diagnostics clockDiagnostics = currentClock == null ? null : currentClock.diagnostics();
            body.put("clock_committed_suspect", currentClock != null && currentClock.isCommittedSuspect());
            body.put("clock_local_suspect", clockDiagnostics != null && clockDiagnostics.isLocalSuspect());
            body.put("clock_startup_suspect", clockDiagnostics != null && clockDiagnostics.isStartupSuspect());
            body.put("clock_settled", clockDiagnostics != null && clockDiagnostics.isSettled());
            body.put("clock_enforced", currentClock != null && currentClock.isEnforced());
            body.put("clock_pending_forward_seconds",
                    clockDiagnostics == null ? 0 : clockDiagnostics.getPendingForwardMillis() / 1000);
            body.put("clock_pending_age_seconds",
                    clockDiagnostics == null ? 0 : clockDiagnostics.getPendingAgeMillis() / 1000);
            body.put("clock_pending_startup", clockDiagnostics != null && clockDiagnostics.isPendingStartup());
            body.put("clock_peer_verdict",
                    clockDiagnostics == null ? null : clockDiagnostics.getPeerVerdict().name());
            body.put("confirmed_utc", currentClock == null ? null : currentClock.confirmedNowMillis() / 1000);
            body.put("registered_fe_nodes", current.getRegisteredFe());
            body.put("registered_be_nodes", current.getRegisteredBe());
            body.put("max_fe_nodes", effective == null ? null : effective.getMaxFeNodes());
            body.put("max_be_nodes", effective == null ? null : effective.getMaxBeNodes());
            body.put("base_max_fe_nodes", current.hasTrustedBaseCapacity() ? current.getBaseMaxFeNodes() : null);
            body.put("base_max_be_nodes", current.hasTrustedBaseCapacity() ? current.getBaseMaxBeNodes() : null);
            body.put("active", state == null ? null : details(state.getActive()));
            body.put("pending", state == null ? null : details(state.getPending()));
            body.put("highest_sequence", state == null ? 0 : state.getHighestSequence());
            body.put("applied_version", getAppliedVersion());
            body.put("trust_sha256", trustDigest);
            body.put("invalid_slots", isolatedSlots);
            body.put("replay_gaps", replayGapCount);
            body.put("ignored_records", ignoredRecordCount);
            List<Map<String, Object>> gaps = new ArrayList<>();
            for (ReplayGap gap : replayGaps) {
                gaps.add(gap.toMap());
            }
            body.put("recent_replay_gaps", gaps);
        }
        return new LicenseManagementResult(200, body);
    }

    private static List<Map<String, Object>> changes(LicenseImportPolicy.Prepared prepared) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (LicenseImportPolicy.Change change : prepared.getChanges()) {
            result.add(change.toMap());
        }
        return result;
    }

    private static LicenseDocument currentCertificate(LicenseImportState state, long seconds) {
        if (state.getPending() != null && seconds >= state.getPending().getDocument().getNotBefore()) {
            return state.getPending().getDocument();
        }
        return state.getActive() == null ? null : state.getActive().getDocument();
    }

    private static Map<String, Object> details(LicenseImportState.Slot slot) {
        if (slot == null) {
            return null;
        }
        LicenseDocument document = slot.getDocument();
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("license_id", document.getLicenseId());
        value.put("fingerprint", document.getFingerprint());
        value.put("customer_id", document.getCustomerId());
        value.put("issuer", document.getIssuer());
        value.put("edition", document.getEdition());
        value.put("sequence", document.getSequence());
        value.put("not_before", document.getNotBefore());
        value.put("expires_at", document.getExpiresAt());
        value.put("max_fe_nodes", document.getMaxFeNodes());
        value.put("max_be_nodes", document.getMaxBeNodes());
        value.put("features", document.getFeatures());
        return value;
    }

    private LicenseImportPolicy.Context context() {
        Membership members = host.membership();
        // Use confirmed time so an unconfirmed startup boot-clock jump cannot activate pending renewals
        // or reject valid imports before NTP sync.
        LicenseClock.Reading reading = clock.readConfirmed();
        return new LicenseImportPolicy.Context(reading.getTrustedMillis() / 1000, reading.isSuspect(), ready(),
                members.feNodes, members.beNodes, 0, 0, members.version);
    }

    private boolean ready() {
        return recoveryComplete && uncertainCommit == null && committedPendingApply == null
                && committed != null && trustDigest != null;
    }

    private void requireInitialized() throws LicenseManagementException {
        if (!recoveryComplete || committed == null || imports == null || repair == null) {
            throw failure("LICENSE_NOT_READY", 503, "NOT_SUBMITTED", null);
        }
    }

    private void requireWritable() throws LicenseManagementException {
        requireInitialized();
        if (!leader || !host.isMaster()) {
            throw failure("LICENSE_NOT_LEADER", 503, "NOT_SUBMITTED", null);
        }
        if (uncertainCommit != null) {
            throw failure("LICENSE_COMMIT_UNCERTAIN", 503, "UNKNOWN", null);
        }
        if (committedPendingApply != null) {
            throw failure("LICENSE_NOT_READY", 503, "NOT_SUBMITTED", null);
        }
    }

    private Map<String, Object> response(String reason, String submission, String fingerprint, long version) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("reason", reason);
        body.put("message", reason);
        body.put("retryable", false);
        body.put("submission_status", submission);
        body.put("fingerprint", fingerprint);
        body.put("committed_version", version);
        body.put("applied_version", getAppliedVersion());
        return body;
    }

    private LicenseManagementException failure(String reason, int status, String submission, String fingerprint) {
        return new LicenseManagementException(reason, status, submission, fingerprint, 0, getAppliedVersion());
    }

    private LicenseManagementException importFailure(LicenseException exception, String fingerprint) {
        LicenseErrorCode code = exception.getErrorCode();
        int status;
        switch (code) {
            case IMPORT_CONFLICT:
            case IMPORT_SUPERSEDED:
            case STALE_IMPORT_DECISION:
                status = 409;
                break;
            case IMPORT_NOT_READY:
            case VERIFICATION_UNAVAILABLE:
            case IMPORT_HISTORY_UNAVAILABLE:
                status = 503;
                break;
            default:
                status = 400;
        }
        return failure("LICENSE_" + code.name(), status,
                code == LicenseErrorCode.IMPORT_HISTORY_UNAVAILABLE ? "UNKNOWN" : "NOT_SUBMITTED", fingerprint);
    }

    private LicenseManagementException repairFailure(LicenseRepairException exception) {
        LicenseRepairException.Code code = exception.getCode();
        int status = code == LicenseRepairException.Code.COMMIT_UNCERTAIN
                || code == LicenseRepairException.Code.STORE_UNAVAILABLE
                || code == LicenseRepairException.Code.NOT_LEADER ? 503
                : code == LicenseRepairException.Code.STALE_PREPARATION ? 409 : 400;
        return failure("LICENSE_" + code.name(), status,
                code == LicenseRepairException.Code.COMMIT_UNCERTAIN ? "UNKNOWN" : "NOT_SUBMITTED", null);
    }

    private static final class Bucket {
        double tokens = 3;
        long at;
        final ArrayDeque<Long> recent = new ArrayDeque<>();

        Bucket(long at) {
            this.at = at;
        }
    }

    private void rate(String principal) throws LicenseManagementException {
        if (principal == null || principal.length() > 1024) {
            throw failure("LICENSE_ADMIN_REQUIRED", 403, "NOT_SUBMITTED", null);
        }
        long now = time.monotonicNanos();
        synchronized (rates) {
            Bucket bucket = rates.get(principal);
            if (bucket == null) {
                Iterator<Bucket> existing = rates.values().iterator();
                while (existing.hasNext()) {
                    if (now - existing.next().at >= TimeUnit.MINUTES.toNanos(1)) {
                        existing.remove();
                    }
                }
                if (rates.size() >= MAX_RATE_IDENTITIES) {
                    throw failure("LICENSE_RATE_LIMITED", 429, "NOT_SUBMITTED", null);
                }
                bucket = new Bucket(now);
                rates.put(principal, bucket);
            }
            long elapsed = Math.max(0, now - bucket.at);
            bucket.tokens = Math.min(3, bucket.tokens + elapsed / 6_000_000_000.0);
            bucket.at = now;
            while (!bucket.recent.isEmpty() && now - bucket.recent.peekFirst() >= TimeUnit.MINUTES.toNanos(1)) {
                bucket.recent.removeFirst();
            }
            if (bucket.tokens < 1 || bucket.recent.size() >= 10) {
                throw failure("LICENSE_RATE_LIMITED", 429, "NOT_SUBMITTED", null);
            }
            bucket.tokens--;
            bucket.recent.addLast(now);
        }
    }

    private Future<LicenseManagementResult> submit(ThreadPoolExecutor executor,
            Callable<LicenseManagementResult> work) throws LicenseManagementException {
        try {
            return executor.submit(work);
        } catch (RejectedExecutionException e) {
            throw failure("LICENSE_MANAGEMENT_BUSY", 429, "NOT_SUBMITTED", null);
        }
    }

    private LicenseManagementResult mutate(Callable<LicenseManagementResult> work, String fingerprint)
            throws LicenseManagementException {
        return await(mutations, submit(mutations, work), fingerprint);
    }

    /**
     * Waits for work submitted to {@code executor}. Work still queued after {@link #queueWaitMillis} is removed, so it
     * never runs, and QueueWaitExceeded is thrown; work that has started is waited for until it finishes.
     */
    private static <T> T awaitTurn(ThreadPoolExecutor executor, Future<T> future)
            throws InterruptedException, ExecutionException, QueueWaitExceeded {
        try {
            return future.get(queueWaitMillis, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            if (future instanceof Runnable && executor.remove((Runnable) future)) {
                future.cancel(false);
                throw new QueueWaitExceeded();
            }
            return future.get();
        }
    }

    /**
     * Serialize member admission, its existing journal acknowledgement and publication with imports/base activation.
     * The caller must enter before acquiring Env/member locks; journal callbacks never acquire this queue.
     * Removal is permitted even when license recovery or time is unavailable, retaining existing safety checks.
     */
    public void runMembershipMutation(int additionalFe, int additionalBe, MembershipMutation work)
            throws DdlException {
        if (additionalFe < 0 || additionalBe < 0) {
            throw new IllegalArgumentException("Negative license member admission");
        }
        if (closed || checkpoint) {
            throw new DdlException("LICENSE_NOT_READY", ErrorCode.ERR_LICENSE_NOT_READY);
        }
        final Future<?> future;
        try {
            future = mutations.submit(() -> {
                if (!leader || !host.isMaster()) {
                    throw new DdlException("LICENSE_NOT_LEADER", ErrorCode.ERR_LICENSE_NOT_READY);
                }
                if (additionalFe != 0 || additionalBe != 0) {
                    requireCapacity(additionalFe, additionalBe);
                }
                try {
                    work.run();
                } finally {
                    // Existing ADD may have registered an earlier batch member before a later journal failure.
                    // Count that authoritative state even on failure; never invent a rollback/free reservation.
                    publish();
                }
                return null;
            });
        } catch (RejectedExecutionException e) {
            throw new DdlException("LICENSE_MANAGEMENT_BUSY", ErrorCode.ERR_LICENSE_NOT_READY);
        }
        try {
            awaitTurn(mutations, future);
        } catch (QueueWaitExceeded e) {
            throw new DdlException("LICENSE_MANAGEMENT_BUSY", ErrorCode.ERR_LICENSE_NOT_READY);
        } catch (InterruptedException e) {
            cancelIfQueued(mutations, future);
            Thread.currentThread().interrupt();
            throw new DdlException("LICENSE_MEMBERSHIP_COMMIT_UNCERTAIN", ErrorCode.ERR_LICENSE_NOT_READY);
        } catch (CancellationException e) {
            throw new DdlException("LICENSE_NOT_READY", ErrorCode.ERR_LICENSE_NOT_READY);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof DdlException) {
                throw (DdlException) e.getCause();
            }
            if (e.getCause() instanceof RuntimeException) {
                throw (RuntimeException) e.getCause();
            }
            if (e.getCause() instanceof Error) {
                throw (Error) e.getCause();
            }
            throw new DdlException("LICENSE_MEMBERSHIP_COMMIT_UNCERTAIN", ErrorCode.ERR_LICENSE_NOT_READY);
        }
    }

    /**
     * Serialize a serving image dump with license/member commits. Enter before acquiring Env or metadata locks.
     * The callback holds its own replay/snapshot locks; no Manager monitor is held across image I/O.
     */
    public String runImageSnapshot(Callable<String> writer) throws IOException {
        if (closed || checkpoint) {
            throw new IOException("License image snapshot is unavailable");
        }
        final Future<String> future;
        try {
            future = mutations.submit(() -> {
                if (closed || uncertainCommit != null || committedPendingApply != null) {
                    throw new IOException("License image snapshot has an unconfirmed or unapplied commit");
                }
                return writer.call();
            });
        } catch (RejectedExecutionException e) {
            throw new IOException("License image snapshot queue is unavailable");
        }
        try {
            return awaitTurn(mutations, future);
        } catch (QueueWaitExceeded e) {
            throw new IOException("License image snapshot queue is busy");
        } catch (InterruptedException e) {
            cancelIfQueued(mutations, future);
            Thread.currentThread().interrupt();
            throw new IOException("License image snapshot completion is unavailable");
        } catch (CancellationException e) {
            throw new IOException("License image snapshot was cancelled");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof Error) {
                throw (Error) e.getCause();
            }
            // Snapshot implementations may carry metadata/certificate text in their failure message.
            throw new IOException("License image snapshot failed");
        }
    }

    private void requireCapacity(int additionalFe, int additionalBe) throws DdlException {
        if (!ready()) {
            throw new DdlException("LICENSE_NOT_READY", ErrorCode.ERR_LICENSE_NOT_READY);
        }
        Membership members = host.membership();
        LicenseImportState currentImports = imports;
        LicenseSnapshot current = snapshot(currentImports, members, true, invalidSlots);
        int maxFe;
        int maxBe;
        if (current.hasTrustedBaseCapacity()) {
            maxFe = current.getBaseMaxFeNodes();
            maxBe = current.getBaseMaxBeNodes();
        } else if (committed.isBootstrap() && !committed.isActivated() && imports.getHighestSequence() == 0) {
            // The real initial FE is installed by Env bootstrap, never inferred from missing/corrupt slots.
            maxFe = 1;
            maxBe = 0;
        } else {
            throw new DdlException("LICENSE_BASE_CAPACITY_UNAVAILABLE", ErrorCode.ERR_LICENSE_NOT_READY);
        }
        // A smaller pending (only from metadata written before downgrade-safe imports) reserves its ceiling until
        // activation commits the new base. Larger pending limits never grant capacity early. Member ADD path only.
        if (currentImports.getPending() != null) {
            LicenseDocument pending = currentImports.getPending().getDocument();
            maxFe = Math.min(maxFe, pending.getMaxFeNodes());
            maxBe = Math.min(maxBe, pending.getMaxBeNodes());
        }
        if ((long) members.feNodes + additionalFe > maxFe) {
            throw new DdlException("LICENSE_FE_LIMIT_EXCEEDED", ErrorCode.ERR_LICENSE_CONFLICT);
        }
        if ((long) members.beNodes + additionalBe > maxBe) {
            throw new DdlException("LICENSE_BE_LIMIT_EXCEEDED", ErrorCode.ERR_LICENSE_CONFLICT);
        }
    }

    /** Replay and image load only refresh the immutable view; they do not perform new member admission. */
    public void onMembershipChanged() {
        membershipDirty = true;
        publish();
    }

    private static void cancelIfQueued(ThreadPoolExecutor executor, Future<?> future) {
        future.cancel(false);
        if (future instanceof Runnable) {
            executor.remove((Runnable) future);
        }
    }

    private LicenseManagementResult await(ThreadPoolExecutor executor, Future<LicenseManagementResult> future,
            String fingerprint) throws LicenseManagementException {
        try {
            return awaitTurn(executor, future);
        } catch (QueueWaitExceeded e) {
            throw failure("LICENSE_MANAGEMENT_BUSY", 429, "NOT_SUBMITTED", fingerprint);
        } catch (InterruptedException e) {
            // Interrupting the requester cannot prove that the journal did not commit.
            cancelIfQueued(executor, future);
            Thread.currentThread().interrupt();
            throw failure("LICENSE_COMMIT_UNCERTAIN", 503, "UNKNOWN", fingerprint);
        } catch (CancellationException e) {
            throw failure("LICENSE_MANAGEMENT_UNAVAILABLE", 503, "NOT_SUBMITTED", fingerprint);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof LicenseManagementException) {
                LicenseManagementException failure = (LicenseManagementException) e.getCause();
                if (failure.getHttpStatus() == 202) {
                    return new LicenseManagementResult(202, failure.getBody());
                }
                throw failure;
            }
            throw failure("LICENSE_MANAGEMENT_UNAVAILABLE", 503, "UNKNOWN", fingerprint);
        }
    }

    /** No state monitor is held across the existing journal's durable acknowledgement. */
    private void persist(LicensePersistRecord next, String fingerprint) throws LicenseManagementException {
        if (!leader || !host.isMaster()) {
            throw failure("LICENSE_NOT_LEADER", 503, "NOT_SUBMITTED", fingerprint);
        }
        try {
            host.commit(next.getOperation(), next);
        } catch (NotCommittedException e) {
            // Nothing reached the journal: no state changed, and the next round retries from the committed facts.
            throw failure(leader && host.isMaster() ? "LICENSE_MANAGEMENT_UNAVAILABLE" : "LICENSE_NOT_LEADER", 503,
                    "NOT_SUBMITTED", fingerprint);
        } catch (IOException | RuntimeException e) {
            uncertainCommit = next;
            publishUnavailable();
            throw failure("LICENSE_COMMIT_UNCERTAIN", 503, "UNKNOWN", fingerprint);
        }
        try {
            replay(next);
            if (getAppliedVersion() != next.getVersion()) {
                throw new IOException("License record was not applied");
            }
        } catch (IOException | RuntimeException e) {
            // A local application failure cannot undo the acknowledged journal commit.
            // Keep its receipt confirmable and retry this exact record before any later mutation.
            committedPendingApply = next;
            publishUnavailable();
            throw new LicenseManagementException("LICENSE_COMMITTED_PENDING_APPLY", 202, "COMMITTED",
                    fingerprint, next.getVersion(), getAppliedVersion());
        }
    }

    private LicenseManagementResult knownCommit(String fingerprint, String repairId) {
        return knownCommit(committedPendingApply, fingerprint, repairId);
    }

    private LicenseManagementResult knownCommit(LicensePersistRecord record, String fingerprint, String repairId) {
        Map<String, Object> body = response("LICENSE_COMMITTED_PENDING_APPLY", "COMMITTED", fingerprint,
                record.getVersion());
        body.put("retryable", true);
        if (repairId != null) {
            body.put("repair_id", repairId);
        }
        return new LicenseManagementResult(202, body);
    }

    /**
     * Gap-tolerant replay. Every record is a full snapshot of the license state, so any newer record of the same
     * deployment supersedes the local state whether or not the versions are contiguous; a gap is only reported.
     * Older or equal versions, a regressed activation and a changed bootstrap flag are ignored with a warning. An
     * INITIALIZE record of another deployment is a master that re-initialized after losing every license record;
     * it is adopted as a reset so this FE does not diverge from the cluster.
     */
    public synchronized void replay(LicensePersistRecord record) throws IOException {
        loadTrust();
        if (committed != null && record.getVersion() == appliedVersion && record.sameAs(committed)) {
            return;
        }
        if (committed == null) {
            apply(record);
            return;
        }
        if (!record.getDeploymentId().equals(committed.getDeploymentId())) {
            if (record.getOperation() != LicensePersistRecord.INITIALIZE) {
                ignoreRecord(record, "FOREIGN_DEPLOYMENT");
                return;
            }
            LOG.warn("License deployment was re-initialized by the master; replacing the local license state: "
                    + "previous_version={}, record_version={}", appliedVersion, record.getVersion());
            recordReplayGap(-1, (short) -1, "DEPLOYMENT_RESET");
            apply(record, true);
            return;
        }
        if (record.getVersion() <= committed.getVersion()) {
            ignoreRecord(record, "STALE_VERSION");
            return;
        }
        if (committed.isActivated() && !record.isActivated()) {
            ignoreRecord(record, "ACTIVATION_REGRESSED");
            return;
        }
        if (record.isBootstrap() != committed.isBootstrap()) {
            ignoreRecord(record, "BOOTSTRAP_CHANGED");
            return;
        }
        if (record.getVersion() != committed.getVersion() + 1) {
            recordReplayGap(-1, (short) -1, "RECORD_VERSION_GAP");
        }
        apply(record);
    }

    private void ignoreRecord(LicensePersistRecord record, String reason) {
        ignoredRecordCount++;
        LOG.warn("Ignoring a license record during replay: reason={}, record_version={}, operation={}, "
                + "applied_version={}", reason, record.getVersion(), record.getOperation(), appliedVersion);
    }

    /** Diagnostics for a journal this FE did not apply; no flag, no persistence, no effect on admission. */
    public synchronized void recordReplayGap(long journalId, short opCode, String kind) {
        replayGapCount++;
        if (replayGaps.size() >= MAX_REPLAY_GAPS) {
            replayGaps.removeFirst();
        }
        replayGaps.addLast(new ReplayGap(journalId, opCode, kind, time.wallTimeMillis()));
        LOG.warn("License replay gap: kind={}, journal_id={}, op_code={}, applied_version={}; later records "
                + "supersede the gap, rebuild this FE from an image if member facts may be missing",
                kind, journalId, opCode, appliedVersion);
    }

    public synchronized List<ReplayGap> getReplayGaps() {
        return new ArrayList<>(replayGaps);
    }

    public long getReplayGapCount() {
        return replayGapCount;
    }

    public long getIgnoredRecordCount() {
        return ignoredRecordCount;
    }

    private void apply(LicensePersistRecord record) throws IOException {
        apply(record, false);
    }

    /**
     * Applies a record. With {@code reset} the record starts another deployment, so the clock, the repair state and
     * the verified state are built anew instead of carried over; the current ones stay in place until everything
     * fallible has succeeded, so a failed reset leaves this FE as it was (review L6).
     */
    private void apply(LicensePersistRecord record, boolean reset) throws IOException {
        LicensePersistRecord.Restored restored = record.restore(verifier, reset ? null : verifiedState);
        LicenseClockRepair.State clockState = record.clockState();
        // Prepare all fallible metadata/snapshot work before replacing any published facts.
        Membership members = host.membership();
        boolean clearsUncertain = uncertainCommit == null || reset || record.sameAs(uncertainCommit)
                || record.getVersion() >= uncertainCommit.getVersion();
        boolean clearsPendingApply = committedPendingApply == null || reset || record.sameAs(committedPendingApply)
                || record.getVersion() >= committedPendingApply.getVersion();
        boolean complete = recoveryComplete && trustDigest != null && clearsUncertain && clearsPendingApply;
        LicenseSnapshot replacement = snapshot(restored.imports, members, complete, restored.invalidSlots);
        LicenseClock currentClock = reset ? null : clock;
        LicenseClock nextClock = currentClock;
        if (nextClock == null) {
            nextClock = new LicenseClock(clockState.getFacts(), time, clockSettings);
            nextClock.setEnforced(leader && host.isMaster());
        }
        LicenseClockRepair nextRepair = reset ? null : repair;
        if (!checkpoint && nextRepair == null) {
            nextRepair = new LicenseClockRepair(record.getDeploymentId(), nextClock, repairVerifier, new ClockStore());
            if (leader && host.isMaster()) {
                nextRepair.beginLeadership();
            }
        }
        if (currentClock != null && !nextClock.applyCommitted(clockState.getFacts())
                && clockState.getFacts().getVersion() > nextClock.getCommittedFacts().getVersion()) {
            // A degraded master wrote facts behind this FE's clock; keep the local maximum, the next watermark
            // from a healthy master realigns the record.
            LOG.warn("Ignoring regressed license clock facts: record_version={}, record_epoch={}, local_epoch={}",
                    record.getVersion(), clockState.getFacts().getClockEpoch(), nextClock.getClockEpoch());
        }
        nextClock.setCommittedSuspect(record.isClockSuspect());
        clock = nextClock;
        repair = nextRepair;
        imports = restored.imports;
        invalidSlots = restored.invalidSlots;
        if (!restored.isolated.equals(isolatedSlots)) {
            for (Map<String, Object> detail : restored.isolated) {
                LOG.warn("License slot isolated on this FE: slot={}, key_id={}, reason={}, trust_sha256={}, "
                        + "record_version={}; compare trust_sha256 with the master and check the trust configuration",
                        detail.get("slot"), detail.get("key_id"), detail.get("reason"), trustDigest,
                        record.getVersion());
            }
            if (restored.isolated.isEmpty() && !isolatedSlots.isEmpty()) {
                LOG.info("License slots are no longer isolated on this FE: record_version={}", record.getVersion());
            }
        }
        isolatedSlots = restored.isolated;
        committed = record;
        if (!record.isComplete()) {
            LOG.warn("License record {} carries the legacy incomplete flag; ignored", record.getVersion());
        }
        if (reset) {
            suspectSinceNanos = Long.MIN_VALUE;
        }
        if (uncertainCommit != null && clearsUncertain) {
            uncertainCommit = null;
        }
        if (committedPendingApply != null && clearsPendingApply) {
            committedPendingApply = null;
        }
        snapshot = replacement;
        published = new PublishedState(replacement, nextClock);
        membershipDirty = false;
        nextMembershipRefreshNanos = time.monotonicNanos() + MEMBERSHIP_RECONCILE_NANOS;
        appliedVersion = record.getVersion();
        verifiedState = restored;
    }

    private final class ClockStore implements LicenseClockRepair.Store {
        @Override
        public LicenseClockRepair.State load() throws LicenseClockRepair.StoreException {
            try {
                return committed.clockState();
            } catch (IOException | RuntimeException e) {
                throw new LicenseClockRepair.StoreException();
            }
        }

        @Override
        public boolean compareAndSet(long expectedVersion, LicenseClockRepair.State replacement)
                throws LicenseClockRepair.StoreException {
            try {
                requireWritable();
                if (committed.clockState().getFacts().getVersion() != expectedVersion) {
                    return false;
                }
                short operation = replacement.getFacts().getClockEpoch() > clock.getClockEpoch()
                        || replacement.getFacts().getRepairAuthorizationVersion()
                            != clock.getCommittedFacts().getRepairAuthorizationVersion()
                        ? LicensePersistRecord.REPAIR : LicensePersistRecord.WATERMARK;
                persist(committed.withClock(operation, replacement), null);
                return true;
            } catch (LicenseManagementException e) {
                // NOT_SUBMITTED: refused before the journal write (not the master, an earlier commit pending, the
                // host refused), so nothing was committed. Anything else leaves the outcome unknown (recheck F3).
                throw new LicenseClockRepair.StoreException(
                        "NOT_SUBMITTED".equals(e.getBody().get("submission_status")));
            } catch (IOException e) {
                throw new LicenseClockRepair.StoreException();
            }
        }
    }

    private synchronized void loadTrust() {
        if (trustLoaded) {
            return;
        }
        trustLoaded = true;
        LicenseTrustStore trust = null;
        try {
            trust = host.builtInTrust();
            if (trust == null) {
                trust = LicenseTrustStore.builtIn();
            }
        } catch (LicenseException | RuntimeException e) {
            if (!checkpoint) {
                LOG.warn("Built-in license public keys are unavailable (failure_type={}); "
                        + "check the doris-fe.jar of this FE", e.getClass().getSimpleName());
            }
        }
        // Keys are added only through a manifest the issuer signed with a built-in trust key.
        String signedPath = host.signedTrustManifestPath();
        if (signedPath != null && !signedPath.isEmpty()) {
            try {
                if (trust == null) {
                    throw new LicenseException(LicenseErrorCode.UNTRUSTED_KEY);
                }
                trust = trust.merge(trust.verifySigned(readManifest(signedPath)));
            } catch (IOException | LicenseException | RuntimeException e) {
                if (!checkpoint) {
                    LOG.warn("Signed license trust manifest rejected: reason={}, failure_type={}; built-in public keys "
                                    + "remain in use; check massdb_license_trust_manifest_signed and restart this FE",
                            failureReason(e, "TRUST_MANIFEST_LOAD_FAILED"), e.getClass().getSimpleName());
                }
            }
        }
        // The plain manifest is kept for earlier FE versions. It no longer extends trust: entries that match the
        // built-in keys are fine, anything else is ignored with a warning. Only an FE without built-in keys (a
        // damaged jar) still falls back to it, so that such an FE is at least diagnosable.
        String path = host.trustStorePath();
        if (path != null && !path.isEmpty()) {
            try {
                LicenseTrustStore plain = LicenseTrustStore.parse(readManifest(path));
                if (trust == null) {
                    trust = plain;
                    if (!checkpoint) {
                        LOG.warn("Built-in license public keys are unavailable; using the plain manifest "
                                + "massdb_license_trust_store_file as a fallback");
                    }
                } else {
                    List<String> extra = trust.extraKeys(plain);
                    if (!extra.isEmpty() && !checkpoint) {
                        LOG.warn("Plain license trust manifest names {} key(s) that are not built in: {}; they are "
                                + "ignored because a plain file cannot extend trust. Install an issuer-signed manifest "
                                + "through massdb_license_trust_manifest_signed instead", extra.size(), extra);
                    }
                }
            } catch (IOException | LicenseException | RuntimeException e) {
                // A missing, malformed or conflicting optional file never disables the built-in keys.
                if (!checkpoint) {
                    LOG.warn("License trust loading failed: reason={}, failure_type={}; built-in public keys "
                                    + "remain in use; check massdb_license_trust_store_file and restart this FE",
                            failureReason(e, "TRUST_STORE_LOAD_FAILED"), e.getClass().getSimpleName());
                }
            }
        }
        if (trust == null || trust.getKeys(LicenseTrustStore.Purpose.LICENSE).isEmpty()) {
            // No fallback key or implicit entitlement; management remains available for diagnostics.
            trustDigest = null;
            return;
        }
        verifier = trust.newLicenseVerifier();
        repairVerifier = new LicenseClockRepairVerifier(trust.getKeys(LicenseTrustStore.Purpose.TIME_REPAIR));
        trustDigest = trust.digest();
    }

    private static byte[] readManifest(String path) throws IOException {
        try (InputStream input = Files.newInputStream(Paths.get(path))) {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int count;
            while (buffer.size() <= 65536
                    && (count = input.read(chunk, 0, Math.min(chunk.length, 65537 - buffer.size()))) != -1) {
                buffer.write(chunk, 0, count);
            }
            return buffer.toByteArray();
        }
    }

    private static String failureReason(Exception e, String fallback) {
        return e instanceof LicenseException ? ((LicenseException) e).getErrorCode().name() : fallback;
    }

    private synchronized void publish() {
        snapshot = snapshot(imports, host.membership(), ready(), invalidSlots);
        published = new PublishedState(snapshot, clock);
        membershipDirty = false;
        nextMembershipRefreshNanos = time.monotonicNanos() + MEMBERSHIP_RECONCILE_NANOS;
    }

    private synchronized void publishUnavailable() {
        LicenseSnapshot previous = snapshot;
        snapshot = snapshot(imports, new Membership(previous.getRegisteredFe(), previous.getRegisteredBe(),
                previous.getMembershipVersion()), false, invalidSlots);
        published = new PublishedState(snapshot, clock);
        membershipDirty = true;
    }

    private void maybePublish(boolean force) {
        LicenseSnapshot current = snapshot;
        if (force || membershipDirty || current.isLicenseReady() != ready()
                || current.hasInvalidSlots() != invalidSlots
                || time.monotonicNanos() - nextMembershipRefreshNanos >= 0) {
            publish();
        }
    }

    private static LicenseSnapshot snapshot(LicenseImportState state, Membership members,
            boolean ready, boolean invalidSlots) {
        return new LicenseSnapshot(state == null ? UNINITIALIZED : state.getDeploymentId(),
                state == null || state.getActive() == null ? null : state.getActive().getDocument(),
                state == null || state.getPending() == null ? null : state.getPending().getDocument(),
                state == null || state.getEffectiveBase() == null ? null : state.getEffectiveBase().getDocument(),
                members.feNodes, members.beNodes, ready, false, invalidSlots,
                state == null ? 0 : state.getLicenseVersion(), members.version);
    }

    public synchronized void loadImage(DataInput input) throws IOException {
        loadTrust();
        if (input.readBoolean()) {
            // Written by FEs before 2026-10-23 after a skipped journal. The record below is complete on its own.
            recordReplayGap(-1, (short) -1, "LEGACY_IMAGE_FLAG");
        }
        if (input.readBoolean()) {
            apply(LicensePersistRecord.read(input));
        }
    }

    public synchronized void saveImage(DataOutput output) throws IOException {
        // The module keeps its shape; the boolean is always false and earlier FEs that read true only mark themselves.
        output.writeBoolean(false);
        output.writeBoolean(committed != null);
        if (committed != null) {
            committed.write(output);
        }
    }

    public void onReplayComplete() {
        if (!recoveryComplete) {
            synchronized (this) {
                if (!recoveryComplete) {
                    loadTrust();
                    recoveryComplete = true;
                    try {
                        publish();
                    } catch (RuntimeException e) {
                        recoveryComplete = false;
                        throw e;
                    }
                }
            }
        }
    }

    public synchronized void onMasterStart(boolean pristineBootstrap) {
        if (checkpoint) {
            return;
        }
        loadTrust();
        leadershipGeneration.incrementAndGet();
        leader = true;
        bootstrapEligible = pristineBootstrap;
        recoveryComplete = true;
        membershipDirty = true;
        suspectSinceNanos = Long.MIN_VALUE;
        if (repair != null) {
            repair.beginLeadership();
        }
        LicenseClock current = clock;
        if (current != null) {
            current.setEnforced(host.isMaster());
        }
        queueMaintenance();
    }

    public synchronized void onNonMaster() {
        leadershipGeneration.incrementAndGet();
        leader = false;
        suspectSinceNanos = Long.MIN_VALUE;
        if (repair != null) {
            repair.endLeadership();
        }
        LicenseClock current = clock;
        if (current != null) {
            // A follower's wall clock never enters the trusted time; its suspicion is reported, not enforced.
            current.setEnforced(false);
        }
    }

    public synchronized void start() {
        if (!checkpoint && scheduler == null && !closed) {
            scheduler = Executors.newSingleThreadScheduledExecutor(threads("license-maintenance"));
            scheduler.scheduleWithFixedDelay(this::queueMaintenance, 1, 1, TimeUnit.SECONDS);
        }
    }

    private void queueMaintenance() {
        if (checkpoint || closed || !maintenancePending.compareAndSet(false, true)) {
            return;
        }
        if (needsInitialization() && probeDue()) {
            try {
                // All-FE HTTP probes may take seconds. Never occupy the durable member/import queue with them.
                verification.execute(() -> {
                    boolean handedOver = false;
                    try {
                        InitializationProof proof = probeInitialization();
                        recordProbeOutcome(proof != null);
                        handedOver = enqueueMaintenance(proof);
                    } catch (RuntimeException | Error e) {
                        recordProbeOutcome(false);
                        warnMaintenance(e);
                        if (e instanceof Error) {
                            throw e;
                        }
                    } finally {
                        // An Error used to leave the flag set, so this master never initialized (review L5).
                        if (!handedOver) {
                            maintenancePending.set(false);
                        }
                    }
                });
            } catch (RejectedExecutionException e) {
                maintenancePending.set(false);
            }
        } else {
            enqueueMaintenance(null);
        }
    }

    /** A failed all-FE probe (an FE offline or on an older package) backs off exponentially up to one minute. */
    private synchronized boolean probeDue() {
        return time.monotonicNanos() - nextProbeNanos >= 0;
    }

    private synchronized void recordProbeOutcome(boolean success) {
        long now = time.monotonicNanos();
        if (success) {
            probeFailures = 0;
            nextProbeNanos = now;
            return;
        }
        probeFailures = Math.min(probeFailures + 1, 6);
        nextProbeNanos = now + Math.min(MAX_PROBE_BACKOFF_NANOS, TimeUnit.SECONDS.toNanos(1L << probeFailures));
    }

    /** Returns whether the round was queued; its task clears maintenancePending when it ends. */
    private boolean enqueueMaintenance(InitializationProof proof) {
        try {
            mutations.execute(() -> {
                try {
                    maintenance(proof);
                } finally {
                    maintenancePending.set(false);
                }
            });
            return true;
        } catch (RejectedExecutionException e) {
            maintenancePending.set(false);
            return false;
        }
    }

    private boolean needsInitialization() {
        return !closed && committed == null && uncertainCommit == null && committedPendingApply == null
                && leader && host.isMaster();
    }

    private InitializationProof probeInitialization() {
        if (!needsInitialization()) {
            return null;
        }
        int generation = leadershipGeneration.get();
        long frontendVersion = host.frontendVersion();
        return host.activationReady() ? new InitializationProof(generation, frontendVersion) : null;
    }

    private static final class InitializationProof {
        private final int generation;
        private final long frontendVersion;

        private InitializationProof(int generation, long frontendVersion) {
            this.generation = generation;
            this.frontendVersion = frontendVersion;
        }
    }

    void maintenance() {
        maintenance(probeInitialization(), true);
    }

    private void maintenance(InitializationProof proof) {
        maintenance(proof, false);
    }

    private void maintenance(InitializationProof proof, boolean forcePublish) {
        try {
            maybePublish(forcePublish);
            reportClockState();
            observeClock();
            if (!leader || !host.isMaster() || uncertainCommit != null) {
                return;
            }
            if (committedPendingApply != null) {
                replay(committedPendingApply);
                if (committedPendingApply != null) {
                    return;
                }
            }
            if (committed == null) {
                if (proof == null || proof.generation != leadershipGeneration.get()
                        || proof.frontendVersion != host.frontendVersion()) {
                    return;
                }
                long wall = time.wallTimeMillis();
                if (wall < 0 || wall > LicenseClock.MAX_MILLIS) {
                    return;
                }
                persist(LicensePersistRecord.initial(UUID.randomUUID(), bootstrapEligible, wall), null);
            }
            checkTrustDigests();
            persistClockSuspicion();
            if (ready()) {
                if (!clock.isSuspect() && imports.getPending() != null) {
                    LicenseImportPolicy.Prepared prepared = policy.prepareBaseActivation(imports, context());
                    if (prepared.requiresPersistence()) {
                        persist(committed.withImports(LicensePersistRecord.BASE, prepared.getToPersist(), false),
                                null);
                    }
                }
                // Only confirmed time is written, so the watermark flows in every state, suspect included;
                // stopping it would let a cluster that restarts every few minutes freeze its trusted time.
                repair.checkpoint(watermarkIntervalMillis());
            }
        } catch (LicenseManagementException | LicenseException | LicenseRepairException | IOException
                | RuntimeException e) {
            // Never log a certificate/provider message. Retry only from the current committed facts. An unchecked
            // failure used to escape to the executor, which printed a stack trace every second (review L5).
            warnMaintenance(e);
        } catch (Error e) {
            warnMaintenance(e);
            throw e;
        }
    }

    /** Once an hour the master compares every FE's effective trust digest with its own and only warns. */
    private void checkTrustDigests() {
        String local = trustDigest;
        if (local == null || closed) {
            return;
        }
        long now = time.monotonicNanos();
        synchronized (this) {
            if (now - nextTrustCheckNanos < 0 || !trustCheckRunning.compareAndSet(false, true)) {
                return;
            }
            nextTrustCheckNanos = now + TRUST_CHECK_INTERVAL_NANOS;
        }
        try {
            verification.execute(() -> {
                try {
                    List<String> mismatches = host.trustDigestMismatches(local);
                    if (!mismatches.isEmpty()) {
                        LOG.warn("License trust differs between FEs: local trust_sha256={}, mismatched={}; "
                                + "a certificate accepted by the master may be isolated on those FEs",
                                local, mismatches);
                    }
                } catch (RuntimeException e) {
                    warnMaintenance(e);
                } finally {
                    trustCheckRunning.set(false);
                }
            });
        } catch (RejectedExecutionException e) {
            trustCheckRunning.set(false);
        }
    }

    /** Readiness for protected reads on this FE, for load-balancer health checks; no detail beyond yes or no. */
    public boolean isReadyForReads() {
        return ready() && clock != null;
    }

    public int getInvalidSlotCount() {
        return isolatedSlots.size();
    }

    /**
     * The master persists its own suspicion only after it has held for a while past the settling period and
     * the other FEs do not say this master is the outlier; it clears the persisted flag as soon as its wall
     * clock is back within tolerance. Followers never persist.
     */
    private void persistClockSuspicion() throws LicenseManagementException, IOException {
        long now = time.monotonicNanos();
        boolean local = clock.isLocalSuspect() && clock.settled();
        if (!local) {
            suspectSinceNanos = Long.MIN_VALUE;
            if (committed.isClockSuspect()) {
                LOG.info("License clock is back within tolerance; clearing the persisted suspicion");
                persist(committed.withClockCleared(), null);
            }
            return;
        }
        if (suspectSinceNanos == Long.MIN_VALUE) {
            suspectSinceNanos = now;
            return;
        }
        if (now - suspectSinceNanos >= SUSPECT_PERSIST_NANOS && !committed.isClockSuspect()
                && clock.getPeerVerdict() != LicenseClock.PeerVerdict.OUTLIER) {
            persist(committed.withClockSuspect(), null);
        }
    }

    /** Track the pending forward correction and, on the master, ask the other FEs about our wall clock. */
    private void observeClock() {
        LicenseClock current = clock;
        if (current == null) {
            return;
        }
        LicenseClock.Event event = current.observe();
        LicenseClock.Diagnostics diagnostics = current.diagnostics();
        switch (event) {
            case FORWARD_PENDING:
                LOG.warn("License clock observed a forward wall-clock correction of {} s; it is pending "
                        + "confirmation and does not change the trusted time yet",
                        diagnostics.getPendingForwardMillis() / 1000);
                break;
            case FORWARD_CONFIRMED:
                LOG.warn("License clock confirmed a forward wall-clock correction; trusted time advanced");
                break;
            case FORWARD_DISCARDED:
                LOG.info("License clock discarded a forward wall-clock correction that was taken back");
                break;
            default:
                break;
        }
        boolean needsVerdict = diagnostics.getPendingForwardMillis() > 0 || diagnostics.isLocalSuspect();
        if (!needsVerdict) {
            current.setPeerVerdict(LicenseClock.PeerVerdict.UNKNOWN);
            return;
        }
        if (!leader || !host.isMaster() || closed) {
            return;
        }
        long now = time.monotonicNanos();
        int expectedLeadership;
        long expectedPending;
        synchronized (this) {
            if (now - nextPeerClockCheckNanos < 0 || !peerClockCheckRunning.compareAndSet(false, true)) {
                return;
            }
            nextPeerClockCheckNanos = now + PEER_CLOCK_CHECK_INTERVAL_NANOS;
            expectedLeadership = leadershipGeneration.get();
            expectedPending = current.currentPendingGeneration();
        }
        try {
            verification.execute(() -> {
                try {
                    // Peers normally agree within seconds; the small startup tolerance tells a cluster-wide
                    // correction from one FE that moved alone. The 12 h rollback tolerance would call a lone
                    // one-hour jump "agreed" and confirm it at once (seen in the 2026-10-23 drill).
                    LicenseClock.PeerVerdict verdict = host.peerClockVerdict(time.wallTimeMillis(),
                            clockSettings.getStartupToleranceMillis());
                    if (leadershipGeneration.get() == expectedLeadership && leader && host.isMaster()
                            && current.setPeerVerdictIfCurrent(verdict, expectedPending)
                            && verdict != LicenseClock.PeerVerdict.UNKNOWN) {
                        LOG.warn("License clock peer check: this master's wall clock is {} with the majority of FEs",
                                verdict == LicenseClock.PeerVerdict.AGREE ? "consistent" : "an outlier compared");
                    }
                } catch (RuntimeException e) {
                    warnMaintenance(e);
                } finally {
                    peerClockCheckRunning.set(false);
                }
            });
        } catch (RejectedExecutionException e) {
            peerClockCheckRunning.set(false);
        }
    }

    static long watermarkIntervalMillis() {
        long seconds = Math.max(60, Math.min(3600, Config.massdb_license_watermark_interval_seconds));
        return TimeUnit.SECONDS.toMillis(seconds);
    }

    /** Observe transitions on the existing background cadence, never log from the query clock. */
    private synchronized void reportClockState() {
        LicenseClock current = clock;
        if (current == null) {
            return;
        }
        current.trustedNowMillis();
        long epoch = current.getClockEpoch();
        boolean suspect = current.isLocalSuspect() || current.isCommittedSuspect();
        if (epoch == lastReportedClockEpoch && suspect == lastReportedClockSuspect) {
            return;
        }
        if (suspect) {
            LOG.warn("License clock is suspect: clock_epoch={}, applied_version={}, leader={}, committed={}, "
                            + "enforced={}, settled={}; verify this FE's wall clock, the state clears by itself "
                            + "once it is back within tolerance",
                    epoch, appliedVersion, leader && host.isMaster(), current.isCommittedSuspect(),
                    current.isEnforced(), current.settled());
        } else if (lastReportedClockSuspect) {
            LOG.info("License clock is no longer suspect: clock_epoch={}, applied_version={}", epoch, appliedVersion);
        }
        lastReportedClockEpoch = epoch;
        lastReportedClockSuspect = suspect;
    }

    private synchronized void warnMaintenance(Throwable error) {
        long now = System.nanoTime();
        if (lastMaintenanceWarningNanos == Long.MIN_VALUE
                || now - lastMaintenanceWarningNanos >= TimeUnit.MINUTES.toNanos(1)) {
            lastMaintenanceWarningNanos = now;
            LOG.warn("License maintenance failed ({} at {}); retrying from committed state",
                    error.getClass().getSimpleName(), origin(error));
        }
    }

    /**
     * Where a failure was thrown, as Class.method:line of the first Doris frame (else the first frame). Never the
     * message, which may carry certificate or provider text.
     */
    static String origin(Throwable error) {
        StackTraceElement[] trace = error.getStackTrace();
        if (trace.length == 0) {
            return "unknown";
        }
        StackTraceElement frame = trace[0];
        for (StackTraceElement candidate : trace) {
            if (candidate.getClassName().startsWith("org.apache.doris.")) {
                frame = candidate;
                break;
            }
        }
        String type = frame.getClassName();
        return type.substring(type.lastIndexOf('.') + 1) + "." + frame.getMethodName() + ":" + frame.getLineNumber();
    }

    public long getAppliedVersion() {
        return appliedVersion;
    }

    public boolean isActivated() {
        LicensePersistRecord record = committed;
        return record != null && record.isActivated();
    }

    public LicenseSnapshot getSnapshot() {
        return snapshot;
    }

    /** The query hot path reads only the atomically published view and allocation-free trusted clock. */
    public LicenseQueryStatus queryStatus() {
        PublishedState state = published;
        return state.clock == null ? LicenseQueryStatus.LICENSE_NOT_READY : state.snapshot.queryStatus(state.clock);
    }

    public Map<String, Object> capability() {
        loadTrust();
        return host.localCapability(trustDigest);
    }

    @Override
    public void close() {
        closed = true;
        onNonMaster();
        synchronized (this) {
            if (scheduler != null) {
                scheduler.shutdownNow();
            }
        }
        if (verification != null) {
            cancelQueued(verification);
            cancelQueued(mutations);
        }
    }

    private static void cancelQueued(ThreadPoolExecutor executor) {
        // shutdownNow removes queued FutureTasks without completing them; unblock waiting management callers.
        for (Runnable queued : executor.shutdownNow()) {
            if (queued instanceof Future<?>) {
                ((Future<?>) queued).cancel(false);
            }
        }
    }
}
