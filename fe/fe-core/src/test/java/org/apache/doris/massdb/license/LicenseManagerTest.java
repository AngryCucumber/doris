// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import org.apache.doris.common.Config;
import org.apache.doris.common.DdlException;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

class LicenseManagerTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    @TempDir
    Path directory;
    private KeyPair issuer;
    private KeyPair repairKey;
    private KeyPair trustKey;
    private LicenseTrustStore testRoot;
    private FakeClock time;
    private Host host;
    private LicenseManager manager;
    private int principal;
    private long previousRollback;
    private long previousStartup;
    private long previousSettling;

    @BeforeEach
    void setUp() throws Exception {
        // Tight tolerances and no settling period keep the clock scenarios short; defaults are tested separately.
        previousRollback = Config.massdb_license_clock_rollback_tolerance_seconds;
        previousStartup = Config.massdb_license_clock_startup_tolerance_seconds;
        previousSettling = Config.massdb_license_clock_settling_seconds;
        Config.massdb_license_clock_rollback_tolerance_seconds = 5;
        Config.massdb_license_clock_startup_tolerance_seconds = 5;
        Config.massdb_license_clock_settling_seconds = 0;
        issuer = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        repairKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        // The FE trusts the test issuer only through a manifest signed by the (test) built-in trust key.
        trustKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        ObjectNode root = JSON.createObjectNode().put("schema_version", 1);
        root.putArray("keys").add(key("test-trust", "trust", trustKey));
        testRoot = LicenseTrustStore.parse(JSON.writeValueAsBytes(root));
        ObjectNode manifest = JSON.createObjectNode().put("schema_version", 1).put("issued_at", 1_700_000_000L)
                .put("sequence", 1);
        manifest.putArray("keys").add(key("issuer", "license", issuer)).add(key("repair", "time_repair", repairKey));
        Path file = directory.resolve("trust.jws");
        Files.write(file, LicenseTrustStoreTest.signed(manifest, "test-trust", LicenseTrustStore.SIGNED_MANIFEST_TYPE,
                trustKey).getBytes(StandardCharsets.US_ASCII));
        time = new FakeClock();
        host = new Host(file.toString(), testRoot);
        manager = new LicenseManager(host, false, time);
        manager.onReplayComplete();
    }

    @AfterEach
    void close() {
        manager.close();
        Config.massdb_license_clock_rollback_tolerance_seconds = previousRollback;
        Config.massdb_license_clock_startup_tolerance_seconds = previousStartup;
        Config.massdb_license_clock_settling_seconds = previousSettling;
    }

    @Test
    void notReadyFailuresCarryARetryAfterAndStatusShowsTrustAndIsolatedSlots() throws Exception {
        LicenseManagementException notReady = new LicenseManagementException("LICENSE_NOT_READY", 503,
                "NOT_SUBMITTED", null, 0, 0);
        Assertions.assertEquals(30, notReady.getRetryAfterSeconds());
        Assertions.assertEquals(30, notReady.getBody().get("retry_after_seconds"));
        LicenseManagementException other = new LicenseManagementException("LICENSE_NOT_LEADER", 503,
                "NOT_SUBMITTED", null, 0, 0);
        Assertions.assertEquals(0, other.getRetryAfterSeconds());
        Assertions.assertFalse(other.getBody().containsKey("retry_after_seconds"));
        Assertions.assertFalse(manager.isReadyForReads());
        start();
        Assertions.assertTrue(manager.isReadyForReads());
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        Map<String, Object> status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertTrue(status.get("trust_sha256").toString().matches("[0-9a-f]{64}"));
        Assertions.assertEquals(Collections.emptyList(), status.get("invalid_slots"));
        Assertions.assertEquals(0, manager.getInvalidSlotCount());
        // The same record replayed by an FE whose trust lacks the issuer key isolates the slot and names the key id.
        LicensePersistRecord record = host.records.get(host.records.size() - 1);
        ObjectNode otherRoot = JSON.createObjectNode().put("schema_version", 1);
        otherRoot.putArray("keys").add(key("test-trust", "trust", trustKey))
                .add(key("other-issuer", "license", KeyPairGenerator.getInstance("Ed25519").generateKeyPair()));
        try (LicenseManager other2 = new LicenseManager(new Host("", LicenseTrustStore.parse(
                JSON.writeValueAsBytes(otherRoot))), false, time)) {
            other2.replay(record);
            other2.onReplayComplete();
            Assertions.assertEquals(LicenseQueryStatus.INVALID, other2.queryStatus());
            // The import wrote the certificate into the active and the base slot; both are isolated.
            Assertions.assertEquals(2, other2.getInvalidSlotCount());
            List<Map<String, Object>> isolated = (List<Map<String, Object>>) other2.execute(
                    LicenseManager.Action.STATUS, null, "admin", true).getBody().get("invalid_slots");
            Assertions.assertEquals(Arrays.asList("active", "base"),
                    isolated.stream().map(d -> d.get("slot")).collect(java.util.stream.Collectors.toList()));
            for (Map<String, Object> detail : isolated) {
                Assertions.assertEquals("issuer", detail.get("key_id"));
                Assertions.assertEquals("UNTRUSTED_KEY", detail.get("reason"));
            }
        }
    }

    @Test
    void idleReplayCompletionDoesNotRebuildMembershipButActualChangesStillPublish() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        LicenseSnapshot published = manager.getSnapshot();
        int reads = host.membershipReads.get();
        for (int i = 0; i < 10000; i++) {
            manager.onReplayComplete();
        }
        Assertions.assertSame(published, manager.getSnapshot());
        Assertions.assertEquals(reads, host.membershipReads.get());
        host.changeMembers(2, 3);
        manager.onMembershipChanged();
        Assertions.assertEquals(2, manager.getSnapshot().getRegisteredFe());
        Assertions.assertEquals(3, manager.getSnapshot().getRegisteredBe());
        Assertions.assertEquals(reads + 1, host.membershipReads.get());
        manager.replay(host.records.get(host.records.size() - 1).withClockSuspect());
        Assertions.assertEquals(LicenseQueryStatus.CLOCK_SUSPECT, manager.queryStatus());
        Assertions.assertEquals(reads + 2, host.membershipReads.get());
        manager.onReplayComplete();
        Assertions.assertEquals(LicenseQueryStatus.CLOCK_SUSPECT, manager.queryStatus());
        Assertions.assertEquals(reads + 2, host.membershipReads.get());
    }

    @Test
    void failedInitialPublicationCanRetryAndReplayGapsDoNotStopReads() throws Exception {
        LicensePersistRecord initial = LicensePersistRecord.initial(UUID.randomUUID(), true, time.wall);
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.replay(initial);
            host.publicationFailure.set(true);
            Assertions.assertThrows(IllegalStateException.class, restored::onReplayComplete);
            Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, restored.queryStatus());
            restored.onReplayComplete();
            Assertions.assertNotEquals(LicenseQueryStatus.LICENSE_NOT_READY, restored.queryStatus());
            int reads = host.membershipReads.get();
            host.publicationFailure.set(true);
            // A skipped journal is diagnostics only: no member read, no flag, no change of admission.
            restored.recordReplayGap(7, (short) -1, "FORCE_SKIP_JOURNAL_ID");
            Assertions.assertEquals(reads, host.membershipReads.get());
            Assertions.assertNotEquals(LicenseQueryStatus.LICENSE_NOT_READY, restored.queryStatus());
            Assertions.assertEquals(1, restored.getReplayGapCount());
            Assertions.assertEquals(7, restored.getReplayGaps().get(0).journalId);
            restored.onReplayComplete();
            Assertions.assertEquals(reads, host.membershipReads.get());
            Assertions.assertNotEquals(LicenseQueryStatus.LICENSE_NOT_READY, restored.queryStatus());
        } finally {
            host.publicationFailure.set(false);
        }
    }

    @Test
    void initializationProbeDoesNotHoldMemberQueueAndCannotCommitAcrossMemberChanges() throws Exception {
        host.probeEntered = new CountDownLatch(1);
        host.probeRelease = new CountDownLatch(1);
        ExecutorService callers = Executors.newSingleThreadExecutor();
        try {
            manager.onMasterStart(false);
            Assertions.assertTrue(host.probeEntered.await(5, TimeUnit.SECONDS));
            Future<?> removal = callers.submit(() -> {
                manager.runMembershipMutation(0, 0, () -> {
                    host.changeMembers(1, 0);
                    host.frontendVersion++;
                });
                return null;
            });
            removal.get(2, TimeUnit.SECONDS);
            Assertions.assertEquals(0, manager.getAppliedVersion());
            host.probeRelease.countDown();
            awaitBackgroundMaintenance();
            manager.runMembershipMutation(0, 0, () -> { });
            Assertions.assertEquals(0, manager.getAppliedVersion());
            host.probeEntered = null;
            manager.maintenance();
            Assertions.assertEquals(1, manager.getAppliedVersion());
        } finally {
            host.probeRelease.countDown();
            callers.shutdownNow();
        }
    }

    @Test
    void initializationProofCannotSurviveLeadershipChange() throws Exception {
        host.probeEntered = new CountDownLatch(1);
        host.probeRelease = new CountDownLatch(1);
        manager.onMasterStart(false);
        try {
            Assertions.assertTrue(host.probeEntered.await(5, TimeUnit.SECONDS));
            manager.onNonMaster();
            manager.onMasterStart(false);
            host.probeRelease.countDown();
            awaitBackgroundMaintenance();
            manager.runMembershipMutation(0, 0, () -> { });
            Assertions.assertEquals(0, manager.getAppliedVersion());
            host.probeEntered = null;
            manager.maintenance();
            Assertions.assertEquals(1, manager.getAppliedVersion());
        } finally {
            host.probeRelease.countDown();
        }
    }

    @Test
    void uncertainInitialCommitDoesNotRepeatTheCompatibilityProbe() throws Exception {
        host.throwAfterWrite = true;
        manager.onMasterStart(true);
        awaitBackgroundMaintenance();
        Assertions.assertEquals(0, manager.getAppliedVersion());
        Assertions.assertEquals(1, host.records.size());
        Assertions.assertEquals(1, host.activationProbes.get());

        host.throwAfterWrite = false;
        host.compatible = false;
        manager.onMasterStart(true);
        awaitBackgroundMaintenance();
        Assertions.assertEquals(1, host.activationProbes.get());
        Assertions.assertEquals(1, host.records.size());
        Assertions.assertEquals(0, manager.getAppliedVersion());
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());

        manager.replay(host.records.get(0));
        Assertions.assertEquals(1, manager.getAppliedVersion());
        Assertions.assertNotEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());
    }

    @Test
    void committedInitialRecordCanFinishApplyingWithoutAnotherCompatibilityProbe() throws Exception {
        host.failPublicationAfterCommit = true;
        manager.onMasterStart(true);
        awaitBackgroundMaintenance();
        Assertions.assertEquals(0, manager.getAppliedVersion());
        Assertions.assertEquals(1, host.records.size());
        Assertions.assertEquals(1, host.activationProbes.get());

        host.compatible = false;
        manager.onMasterStart(true);
        awaitBackgroundMaintenance();
        Assertions.assertEquals(1, host.activationProbes.get());
        Assertions.assertEquals(1, host.records.size());
        Assertions.assertEquals(1, manager.getAppliedVersion());
        Assertions.assertNotEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());
    }

    @Test
    void imageSnapshotSerializesMemberAndLicenseCommitsWithoutBlockingStatus() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        String renewal = certificate(2, 1000, 2300);
        int committed = host.records.size();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        ExecutorService clients = Executors.newFixedThreadPool(4);
        try {
            Future<String> image = clients.submit(() -> manager.runImageSnapshot(() -> {
                Assertions.assertFalse(Thread.holdsLock(manager));
                events.add("snapshot-enter");
                entered.countDown();
                Assertions.assertTrue(release.await(10, TimeUnit.SECONDS));
                Assertions.assertEquals(committed, host.records.size());
                Assertions.assertEquals(1, host.feNodes);
                events.add("snapshot-exit");
                return "image.ready";
            }));
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            Future<?> membership = clients.submit(() -> {
                manager.runMembershipMutation(1, 1, () -> {
                    host.changeMembers(2, 1);
                    events.add("member");
                });
                return null;
            });
            awaitMutationQueueSize(1);
            Future<LicenseManagementException> imported = clients.submit(() -> Assertions.assertThrows(
                    LicenseManagementException.class, () -> manager.execute(LicenseManager.Action.IMPORT,
                            renewal, "snapshot-renewal", true)));
            awaitMutationQueueSize(2);
            Assertions.assertFalse(membership.isDone());
            Assertions.assertFalse(imported.isDone());
            Future<Integer> status = clients.submit(() -> manager.execute(
                    LicenseManager.Action.STATUS, null, "snapshot-reader", false).getHttpStatus());
            Assertions.assertEquals(200, status.get(2, TimeUnit.SECONDS).intValue());
            Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
            release.countDown();
            Assertions.assertEquals("image.ready", image.get(5, TimeUnit.SECONDS));
            membership.get(5, TimeUnit.SECONDS);
            // The preceding member commit invalidates the import prepared while the image held the queue.
            LicenseManagementException stale = imported.get(5, TimeUnit.SECONDS);
            Assertions.assertEquals(409, stale.getHttpStatus());
            Assertions.assertEquals("LICENSE_STALE_IMPORT_DECISION", stale.getReason());
            Assertions.assertEquals(Arrays.asList("snapshot-enter", "snapshot-exit", "member"), events);
            Assertions.assertEquals(committed, host.records.size());
            Assertions.assertEquals(200, run(LicenseManager.Action.IMPORT, renewal).getHttpStatus());
            Assertions.assertEquals(committed + 1, host.records.size());
        } finally {
            release.countDown();
            clients.shutdownNow();
            Assertions.assertTrue(clients.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void imageSnapshotRejectsUncertainAndUnappliedCommitsUntilColdReplayConfirmsThem() throws Exception {
        start();
        String first = certificate(1, 900, 2000);
        String second = certificate(2, 1000, 2300);
        AtomicBoolean wroteImage = new AtomicBoolean();
        host.throwAfterWrite = true;
        Assertions.assertThrows(LicenseManagementException.class, () -> run(LicenseManager.Action.IMPORT, first));
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());
        Assertions.assertThrows(IOException.class, () -> manager.runImageSnapshot(() -> {
            wroteImage.set(true);
            return "unsafe.image";
        }));
        Assertions.assertFalse(wroteImage.get());
        host.throwAfterWrite = false;
        LicensePersistRecord accepted = coldRecord(host.records.get(host.records.size() - 1));
        manager.replay(accepted);
        manager.replay(coldRecord(accepted));
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        Assertions.assertEquals("APPLIED", run(LicenseManager.Action.IMPORT_RECEIPT,
                LicenseVerifier.fingerprint(first)).getBody().get("submission_status"));
        Assertions.assertEquals("confirmed.image", manager.runImageSnapshot(() -> "confirmed.image"));

        host.failPublicationAfterCommit = true;
        Assertions.assertEquals(202, run(LicenseManager.Action.IMPORT, second).getHttpStatus());
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());
        Assertions.assertThrows(IOException.class, () -> manager.runImageSnapshot(() -> {
            wroteImage.set(true);
            return "unapplied.image";
        }));
        Assertions.assertFalse(wroteImage.get());
        LicensePersistRecord pending = coldRecord(host.records.get(host.records.size() - 1));
        manager.replay(pending);
        manager.replay(coldRecord(pending));
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        Assertions.assertEquals("APPLIED", run(LicenseManager.Action.IMPORT_RECEIPT,
                LicenseVerifier.fingerprint(second)).getBody().get("submission_status"));
        Assertions.assertEquals("applied.image", manager.runImageSnapshot(() -> "applied.image"));
    }

    @Test
    void closingCancelsQueuedImageAndMemberRequestsWithoutRunningTheirCallbacks() throws Exception {
        start();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean queuedImageRan = new AtomicBoolean();
        AtomicBoolean queuedMemberRan = new AtomicBoolean();
        ExecutorService clients = Executors.newFixedThreadPool(3);
        try {
            Future<IOException> running = clients.submit(() -> Assertions.assertThrows(IOException.class,
                    () -> manager.runImageSnapshot(() -> {
                        entered.countDown();
                        release.await(10, TimeUnit.SECONDS);
                        throw new IOException("sensitive image payload");
                    })));
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            Future<IOException> queued = clients.submit(() -> Assertions.assertThrows(IOException.class,
                    () -> manager.runImageSnapshot(() -> {
                        queuedImageRan.set(true);
                        return "must-not-exist.image";
                    })));
            awaitMutationQueueSize(1);
            Future<DdlException> member = clients.submit(() -> Assertions.assertThrows(DdlException.class,
                    () -> manager.runMembershipMutation(0, 0, () -> queuedMemberRan.set(true))));
            awaitMutationQueueSize(2);
            manager.close();
            Assertions.assertNotNull(queued.get(5, TimeUnit.SECONDS));
            Assertions.assertNotNull(member.get(5, TimeUnit.SECONDS));
            IOException failure = running.get(5, TimeUnit.SECONDS);
            Assertions.assertFalse(failure.toString().contains("sensitive image payload"));
            Assertions.assertNull(failure.getCause());
            Assertions.assertFalse(queuedImageRan.get());
            Assertions.assertFalse(queuedMemberRan.get());
            Assertions.assertThrows(IOException.class, () -> manager.runImageSnapshot(() -> "closed.image"));
        } finally {
            release.countDown();
            clients.shutdownNow();
            Assertions.assertTrue(clients.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void imageSnapshotFailuresAreSafeAndDoNotPoisonLaterSnapshots() throws Exception {
        // Read-only follower/uninitialized dumps need the barrier too, without acquiring master privileges.
        for (Exception cause : new Exception[] {new IOException("private certificate text"),
                new IllegalStateException("private certificate text")}) {
            IOException failure = Assertions.assertThrows(IOException.class,
                    () -> manager.runImageSnapshot(() -> {
                        throw cause;
                    }));
            Assertions.assertFalse(failure.toString().contains("private certificate text"));
            Assertions.assertNull(failure.getCause());
        }
        Assertions.assertEquals("follower.image", manager.runImageSnapshot(() -> "follower.image"));
        Assertions.assertEquals(0, manager.getAppliedVersion());
        try (LicenseManager checkpoint = new LicenseManager(host, true, time)) {
            Assertions.assertThrows(IOException.class, () -> checkpoint.runImageSnapshot(() -> "checkpoint.image"));
        }
    }

    @Test
    void coldReplayOfTheSameVersionWithDifferentFactsIsIgnoredWithoutStoppingReads() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        long version = manager.getAppliedVersion();
        ObjectNode conflict = imageJson(image(manager));
        ObjectNode clock = (ObjectNode) conflict.get("clock");
        clock.put("high_water_millis", clock.get("high_water_millis").longValue() + 1);
        manager.replay(recordFromEnvelope(conflict));
        Assertions.assertEquals(version, manager.getAppliedVersion());
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.queryStatus());
        Assertions.assertEquals(1, manager.getIgnoredRecordCount());
        Assertions.assertEquals(0, image(manager)[0]);
    }

    private void awaitMutationQueueSize(int expected) throws Exception {
        java.lang.reflect.Field field = LicenseManager.class.getDeclaredField("mutations");
        field.setAccessible(true);
        ThreadPoolExecutor worker = (ThreadPoolExecutor) field.get(manager);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (worker.getQueue().size() < expected && System.nanoTime() < deadline) {
            Thread.sleep(2);
        }
        Assertions.assertEquals(expected, worker.getQueue().size());
    }

    private static LicensePersistRecord coldRecord(LicensePersistRecord record) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        record.write(new DataOutputStream(bytes));
        return LicensePersistRecord.read(input(bytes.toByteArray()));
    }

    @Test
    void memberAdmissionRequiresCommittedCapacityAndOnlyProvenBootstrapHasOneFe() throws Exception {
        AtomicBoolean changed = new AtomicBoolean();
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());
        Assertions.assertThrows(DdlException.class,
                () -> manager.runMembershipMutation(0, 1, () -> changed.set(true)));
        start();
        Assertions.assertEquals("LICENSE_FE_LIMIT_EXCEEDED", Assertions.assertThrows(DdlException.class,
                () -> manager.runMembershipMutation(1, 0, () -> changed.set(true))).getDetailMessage());
        Assertions.assertEquals("LICENSE_BE_LIMIT_EXCEEDED", Assertions.assertThrows(DdlException.class,
                () -> manager.runMembershipMutation(0, 1, () -> changed.set(true))).getDetailMessage());
        Assertions.assertFalse(changed.get());
        // A replay gap is reported, never a reason to refuse admission beyond the committed capacity.
        manager.recordReplayGap(9, (short) 6201, "FORCE_SKIP_JOURNAL_ID");
        Assertions.assertEquals("LICENSE_FE_LIMIT_EXCEEDED", Assertions.assertThrows(DdlException.class,
                () -> manager.runMembershipMutation(1, 0, () -> changed.set(true))).getDetailMessage());
        // Reducing existing membership stays possible in every state.
        manager.runMembershipMutation(0, 0, () -> changed.set(true));
        Assertions.assertTrue(changed.get());
    }

    @Test
    void expiredCertificateKeepsCommittedCapacityAndUpdatesSnapshotsAtMembershipCommit() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1100));
        time.advance(100_000);
        Assertions.assertEquals(LicenseQueryStatus.EXPIRED, manager.queryStatus());
        manager.runMembershipMutation(2, 5, () -> host.changeMembers(3, 5));
        Assertions.assertEquals(3, manager.getSnapshot().getRegisteredFe());
        Assertions.assertEquals(5, manager.getSnapshot().getRegisteredBe());
        AtomicBoolean changed = new AtomicBoolean();
        Assertions.assertEquals("LICENSE_FE_LIMIT_EXCEEDED", Assertions.assertThrows(DdlException.class,
                () -> manager.runMembershipMutation(1, 0, () -> changed.set(true))).getDetailMessage());
        Assertions.assertEquals("LICENSE_BE_LIMIT_EXCEEDED", Assertions.assertThrows(DdlException.class,
                () -> manager.runMembershipMutation(0, 1, () -> changed.set(true))).getDetailMessage());
        Assertions.assertFalse(changed.get());
        Assertions.assertEquals(LicenseQueryStatus.EXPIRED, manager.queryStatus());
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxFeNodes());
    }

    @Test
    void lowerRenewalIsAcceptedBeforeExpiryOnlyAfterMembershipShrinksAndPersistsTheNewBase() throws Exception {
        start();
        String old = certificate(1, 900, 1100);
        run(LicenseManager.Action.IMPORT, old);
        manager.runMembershipMutation(2, 5, () -> host.changeMembers(3, 5));
        String lower = certificateWithLimits(2, 1000, 2000, 2, 3);
        // M17-03: the old certificate is unexpired and membership has not shrunk.
        assertCapacityImportRejected(lower);
        manager.runMembershipMutation(0, 0, () -> host.changeMembers(2, 3));
        Map<String, Object> validated = run(LicenseManager.Action.VALIDATE, lower).getBody();
        Assertions.assertEquals(Arrays.asList("FE_LIMIT_REDUCED", "BE_LIMIT_REDUCED"), codes(validated));
        // M17-13b: validate is not a reservation; membership growth before import is judged again.
        manager.runMembershipMutation(1, 2, () -> host.changeMembers(3, 5));
        assertCapacityImportRejected(lower);
        manager.runMembershipMutation(0, 0, () -> host.changeMembers(2, 5));
        assertCapacityImportRejected(lower);
        manager.runMembershipMutation(0, 0, () -> host.changeMembers(2, 3));
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        Map<String, Object> imported = run(LicenseManager.Action.IMPORT, lower).getBody();
        Assertions.assertEquals("APPLIED", imported.get("submission_status"));
        // M17-17: the same candidate and facts produce the same changes from validate and import.
        Assertions.assertEquals(validated.get("changes"), imported.get("changes"));
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        Assertions.assertEquals(2, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxBeNodes());
        Map<String, Object> status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertEquals(2000L, status.get("expires_at"));
        Assertions.assertEquals(2, status.get("max_fe_nodes"));
        Assertions.assertEquals(3, status.get("base_max_be_nodes"));
        assertAdditionalNodesRejected(manager);
        long version = manager.getAppliedVersion();
        Map<String, Object> retry = run(LicenseManager.Action.IMPORT, old).getBody();
        Assertions.assertNull(retry.get("changes"));
        Assertions.assertEquals(version, manager.getAppliedVersion());
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxBeNodes());
        Assertions.assertEquals(2L, run(LicenseManager.Action.STATUS, null).getBody().get("highest_sequence"));

        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(image(manager)));
            restored.onReplayComplete();
            restored.onMasterStart(false);
            awaitMaintenance();
            Assertions.assertTrue(restored.queryStatus().permitsNewQuery());
            Assertions.assertEquals(2, restored.getSnapshot().getBaseMaxFeNodes());
            Assertions.assertEquals(3, restored.getSnapshot().getBaseMaxBeNodes());
            assertAdditionalNodesRejected(restored);
        }
    }

    @Test
    void smallerPendingCapsAddsBeforeAndAfterRestartUntilLowerBaseCommitIsApplied() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1100));
        manager.runMembershipMutation(1, 3, () -> host.changeMembers(2, 3));
        time.advance(100_000);
        assertFutureReductionRejected(certificateWithLimits(2, 1200, 2000, 2, 3));
        replayLegacyPending(2, 1200, 2000, 2, 3);
        Assertions.assertEquals(LicenseQueryStatus.EXPIRED, manager.queryStatus());
        Assertions.assertEquals(5, manager.getSnapshot().getBaseMaxBeNodes());
        assertAdditionalNodesRejected(manager);
        byte[] pendingImage = image(manager);
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(pendingImage));
            restored.onReplayComplete();
            restored.onMasterStart(false);
            awaitMaintenance();
            Assertions.assertEquals(5, restored.getSnapshot().getBaseMaxBeNodes());
            assertAdditionalNodesRejected(restored);
        }
        time.advance(100_000);
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        assertAdditionalNodesRejected(manager);
        host.throwAfterWrite = true;
        manager.maintenance();
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());
        host.throwAfterWrite = false;
        LicensePersistRecord base = host.records.get(host.records.size() - 1);
        Assertions.assertEquals(LicensePersistRecord.BASE, base.getOperation());
        manager.replay(base);
        manager.replay(base);
        Assertions.assertEquals(2, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxBeNodes());
        Assertions.assertNull(run(LicenseManager.Action.STATUS, null).getBody().get("pending"));
        assertAdditionalNodesRejected(manager);
    }

    @Test
    void memberGrowthBeforeLowerRenewalCommitRejectsTheStaleDecision() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1100));
        manager.runMembershipMutation(1, 2, () -> host.changeMembers(2, 2));
        time.advance(100_000);
        String lower = certificateWithLimits(2, 1100, 2000, 2, 3);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        holdVerification(entered, release);
        ExecutorService client = Executors.newSingleThreadExecutor();
        try {
            Future<Integer> imported = client.submit(() -> importStatus(lower, "lower-membership-race"));
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            manager.runMembershipMutation(0, 2, () -> host.changeMembers(2, 4));
            release.countDown();
            Assertions.assertEquals(409, imported.get(5, TimeUnit.SECONDS));
            Assertions.assertEquals(5, manager.getSnapshot().getBaseMaxBeNodes());
            Assertions.assertEquals(1L, run(LicenseManager.Action.STATUS, null).getBody().get("highest_sequence"));
            assertCapacityImportRejected(lower);
        } finally {
            release.countDown();
            client.shutdownNow();
        }
    }

    private void assertCapacityImportRejected(String certificate) throws Exception {
        byte[] before = image(manager);
        int records = host.records.size();
        for (LicenseManager.Action action : new LicenseManager.Action[] {
                LicenseManager.Action.VALIDATE, LicenseManager.Action.IMPORT}) {
            LicenseManagementException failure = Assertions.assertThrows(LicenseManagementException.class,
                    () -> run(action, certificate));
            Assertions.assertEquals("LICENSE_NODE_LIMIT_TOO_SMALL", failure.getReason());
            Assertions.assertEquals(400, failure.getHttpStatus());
            Assertions.assertEquals(6201, failure.getSqlErrorCode());
            Assertions.assertEquals("45000", failure.getSqlState());
            Assertions.assertEquals("NOT_SUBMITTED", failure.getBody().get("submission_status"));
            Assertions.assertEquals(false, failure.getBody().get("retryable"));
            Assertions.assertArrayEquals(before, image(manager));
            Assertions.assertEquals(records, host.records.size());
        }
    }

    private static void assertAdditionalNodesRejected(LicenseManager target) {
        AtomicBoolean changed = new AtomicBoolean();
        Assertions.assertEquals("LICENSE_FE_LIMIT_EXCEEDED", Assertions.assertThrows(DdlException.class,
                () -> target.runMembershipMutation(1, 0, () -> changed.set(true))).getDetailMessage());
        Assertions.assertEquals("LICENSE_BE_LIMIT_EXCEEDED", Assertions.assertThrows(DdlException.class,
                () -> target.runMembershipMutation(0, 1, () -> changed.set(true))).getDetailMessage());
        Assertions.assertFalse(changed.get());
    }

    @Test
    void batchAdmissionRejectsBeforeAnyMemberSideEffectAndConcurrentAddsShareOneSlot() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        host.changeMembers(2, 4);
        AtomicInteger mutations = new AtomicInteger();
        Assertions.assertThrows(DdlException.class,
                () -> manager.runMembershipMutation(0, 2, mutations::incrementAndGet));
        Assertions.assertEquals(0, mutations.get());
        ExecutorService clients = Executors.newFixedThreadPool(2);
        CountDownLatch go = new CountDownLatch(1);
        try {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < 2; i++) {
                results.add(clients.submit(() -> {
                    go.await();
                    try {
                        manager.runMembershipMutation(0, 1, () -> {
                            host.changeMembers(host.feNodes, host.beNodes + 1);
                            mutations.incrementAndGet();
                        });
                        return true;
                    } catch (DdlException e) {
                        Assertions.assertEquals("LICENSE_BE_LIMIT_EXCEEDED", e.getDetailMessage());
                        return false;
                    }
                }));
            }
            go.countDown();
            int successes = 0;
            for (Future<Boolean> result : results) {
                successes += result.get(5, TimeUnit.SECONDS) ? 1 : 0;
            }
            Assertions.assertEquals(1, successes);
            Assertions.assertEquals(1, mutations.get());
            Assertions.assertEquals(5, manager.getSnapshot().getRegisteredBe());
        } finally {
            go.countDown();
            clients.shutdownNow();
        }
    }

    @Test
    void failedMemberJournalKeepsActualRegisteredUsageAndFailedDropReleasesNothing() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        host.changeMembers(1, 3);
        Assertions.assertThrows(IllegalStateException.class,
                () -> manager.runMembershipMutation(0, 2, () -> {
                    host.changeMembers(1, 4);
                    throw new IllegalStateException("Existing journal failed after registering the first member");
                }));
        Assertions.assertEquals(4, manager.getSnapshot().getRegisteredBe());
        manager.runMembershipMutation(0, 1, () -> host.changeMembers(1, 5));
        Assertions.assertThrows(IllegalStateException.class,
                () -> manager.runMembershipMutation(0, 0, () -> {
                    throw new IllegalStateException("Drop not acknowledged; do not remove the member");
                }));
        Assertions.assertEquals(5, manager.getSnapshot().getRegisteredBe());
        Assertions.assertThrows(DdlException.class, () -> manager.runMembershipMutation(0, 1, () -> {
            throw new AssertionError("Admission must reject before running the callback");
        }));
        manager.runMembershipMutation(0, 0, () -> host.changeMembers(1, 4));
        Assertions.assertEquals(4, manager.getSnapshot().getRegisteredBe());
        manager.runMembershipMutation(0, 1, () -> host.changeMembers(1, 5));
        Assertions.assertEquals(5, manager.getSnapshot().getRegisteredBe());
    }

    @Test
    void futurePendingCapacityCannotAdmitMembersUntilBaseRecordIsApplied() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1200));
        String deployment = run(LicenseManager.Action.DEPLOYMENT, null).getBody().get("deployment_id").toString();
        ObjectNode future = claims(deployment, 2, 1300, 2000);
        ((ObjectNode) future.get("limits")).put("max_fe_nodes", 6).put("max_be_nodes", 9);
        run(LicenseManager.Action.IMPORT, sign(future, "issuer", "massdb-license+jws", issuer));
        host.changeMembers(3, 5);
        time.advance(301_000);
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.queryStatus());
        Assertions.assertThrows(DdlException.class, () -> manager.runMembershipMutation(1, 1, () -> {
            throw new AssertionError("A pending query entitlement cannot grant uncommitted capacity");
        }));
        host.throwAfterWrite = true;
        manager.maintenance();
        Assertions.assertThrows(DdlException.class, () -> manager.runMembershipMutation(1, 1, () -> {
            throw new AssertionError("An uncertain capacity commit cannot admit a member");
        }));
        host.throwAfterWrite = false;
        LicensePersistRecord base = host.records.get(host.records.size() - 1);
        Assertions.assertEquals(LicensePersistRecord.BASE, base.getOperation());
        manager.replay(base);
        manager.replay(base);
        manager.runMembershipMutation(3, 4, () -> host.changeMembers(6, 9));
        Assertions.assertEquals(6, manager.getSnapshot().getRegisteredFe());
        Assertions.assertEquals(9, manager.getSnapshot().getRegisteredBe());
    }

    @Test
    void acceptedMemberChangeInvalidatesAnImportPreparedBeforeItsCommit() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        String renewal = certificate(2, 900, 2500);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        holdVerification(entered, release);
        ExecutorService client = Executors.newSingleThreadExecutor();
        try {
            Future<Integer> imported = client.submit(() -> importStatus(renewal, "membership-race"));
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            manager.runMembershipMutation(0, 1, () -> host.changeMembers(1, 1));
            release.countDown();
            Assertions.assertEquals(409, imported.get(5, TimeUnit.SECONDS));
            Assertions.assertEquals(1L, run(LicenseManager.Action.STATUS, null).getBody().get("highest_sequence"));
            Assertions.assertEquals(1, manager.getSnapshot().getRegisteredBe());
        } finally {
            release.countDown();
            client.shutdownNow();
        }
    }

    @Test
    void identityIsCommittedOnlyByCompatibleMasterAndSurvivesRecovery() throws Exception {
        Assertions.assertThrows(LicenseManagementException.class,
                () -> manager.execute(LicenseManager.Action.DEPLOYMENT, null, "admin", true));
        Assertions.assertEquals(0, host.records.size());
        host.compatible = false;
        manager.onMasterStart(true);
        awaitMaintenance();
        Assertions.assertEquals(0, manager.getAppliedVersion());
        host.compatible = true;
        manager.maintenance();
        Map<String, Object> deployment = run(LicenseManager.Action.DEPLOYMENT, null).getBody();
        Assertions.assertEquals(5, deployment.size());
        Assertions.assertEquals(1, host.records.size());
        Assertions.assertTrue(host.records.get(0).isBootstrap());
        byte[] image = image(manager);
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(image));
            restored.onReplayComplete();
            restored.onMasterStart(false);
            Assertions.assertEquals(deployment, restored.execute(LicenseManager.Action.DEPLOYMENT,
                    null, "other", true).getBody());
        }
    }

    @Test
    void validateAndRejectedInputsNeverChangeCommittedFacts() throws Exception {
        start();
        String valid = certificate(1, 900, 2000);
        long version = manager.getAppliedVersion();
        Assertions.assertEquals("NOT_SUBMITTED", run(LicenseManager.Action.VALIDATE, valid)
                .getBody().get("submission_status"));
        Assertions.assertEquals(version, manager.getAppliedVersion());
        Assertions.assertFalse(manager.isActivated());
        run(LicenseManager.Action.IMPORT, valid);
        byte[] accepted = image(manager);
        LicenseManagementException bad = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.IMPORT, valid + "x"));
        Assertions.assertEquals(400, bad.getHttpStatus());
        Assertions.assertFalse(bad.toString().contains(valid));
        Assertions.assertArrayEquals(accepted, image(manager));
        LicenseManagementException oversized = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.IMPORT, new String(new char[65537])));
        Assertions.assertEquals("LICENSE_INPUT_TOO_LARGE", oversized.getReason());
        Assertions.assertArrayEquals(accepted, image(manager));
    }

    @Test
    void importsDoNotProbeOtherFrontendsAndDuplicatesKeepTheirOriginalVersion() throws Exception {
        start();
        int probes = host.activationProbes.get();
        String first = certificate(1, 900, 2000);
        Map<String, Object> original = run(LicenseManager.Action.IMPORT, first).getBody();
        String second = certificate(2, 900, 3000);
        run(LicenseManager.Action.IMPORT, second);
        long version = manager.getAppliedVersion();
        // Another FE is offline or runs different bytes, and the registered FE set changed after the last import.
        host.compatible = false;
        host.frontendVersion = 2;
        Map<String, Object> duplicate = run(LicenseManager.Action.IMPORT, first).getBody();
        Assertions.assertEquals(original.get("committed_version"), duplicate.get("committed_version"));
        Assertions.assertEquals(version, manager.getAppliedVersion());
        Assertions.assertEquals(2L, run(LicenseManager.Action.STATUS, null).getBody().get("highest_sequence"));
        Assertions.assertEquals("APPLIED", run(LicenseManager.Action.IMPORT, certificate(3, 900, 4000))
                .getBody().get("submission_status"));
        Assertions.assertEquals("APPLIED", run(LicenseManager.Action.IMPORT, certificate(4, 900, 5000))
                .getBody().get("submission_status"));
        Assertions.assertEquals(4L, run(LicenseManager.Action.STATUS, null).getBody().get("highest_sequence"));
        Assertions.assertEquals(probes, host.activationProbes.get());
        // New records carry no FE package proof; the persisted shape is unchanged (null is the initial value).
        Assertions.assertTrue(imageJson(image(manager)).get("rollout").isNull());
    }

    @Test
    void adminPolicyAndPublicStatusDoNotExposeCustomerOrRawCertificate() throws Exception {
        start();
        String certificate = certificate(1, 900, 2000);
        LicenseManagementException denied = Assertions.assertThrows(LicenseManagementException.class,
                () -> manager.execute(LicenseManager.Action.IMPORT, certificate, "reader", false));
        Assertions.assertEquals(403, denied.getHttpStatus());
        Assertions.assertEquals(1, manager.getAppliedVersion());
        run(LicenseManager.Action.IMPORT, certificate);
        Map<String, Object> publicStatus = manager.execute(LicenseManager.Action.STATUS, null,
                "reader", false).getBody();
        Assertions.assertEquals(3, publicStatus.size());
        Assertions.assertEquals(2000L, publicStatus.get("expires_at"));
        Assertions.assertFalse(JSON.writeValueAsString(run(LicenseManager.Action.STATUS, null).getBody())
                .contains(certificate));
    }

    @Test
    void pendingReadEntitlementAndCommittedBaseRemainSeparate() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1200));
        run(LicenseManager.Action.IMPORT, certificate(2, 1300, 3000));
        time.advance(301_000);
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.getSnapshot().queryStatus(1301));
        long before = manager.getAppliedVersion();
        manager.maintenance();
        Assertions.assertTrue(manager.getAppliedVersion() > before);
        Assertions.assertNull(run(LicenseManager.Action.STATUS, null).getBody().get("pending"));
        Assertions.assertEquals(LicensePersistRecord.BASE, host.records.get(3).getOperation());
    }

    @Test
    void uncertainCommitCanBeConfirmedByReplayWithoutApplyingItTwice() throws Exception {
        start();
        String certificate = certificate(1, 900, 2000);
        host.throwAfterWrite = true;
        LicenseManagementException uncertain = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.IMPORT, certificate));
        Assertions.assertEquals("UNKNOWN", uncertain.getBody().get("submission_status"));
        Assertions.assertEquals(1, manager.getAppliedVersion());
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.getSnapshot().queryStatus(1000));
        LicensePersistRecord actuallyCommitted = host.records.get(host.records.size() - 1);
        host.throwAfterWrite = false;
        manager.replay(actuallyCommitted);
        manager.replay(actuallyCommitted);
        Assertions.assertEquals(2, manager.getAppliedVersion());
        Assertions.assertEquals("APPLIED", run(LicenseManager.Action.IMPORT_RECEIPT,
                LicenseVerifier.fingerprint(certificate)).getBody().get("submission_status"));
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.getSnapshot().queryStatus(1000));
    }

    @Test
    void foreignRecordsAreIgnoredButAForeignInitializeIsAdoptedAsADeploymentReset() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        String original = imageJson(image(manager)).get("deployment_id").textValue();
        LicensePersistRecord foreign = LicensePersistRecord.initial(UUID.randomUUID(), true, 1000000);
        // Any later record of another deployment is noise: ignored, state and reads unchanged.
        manager.replay(foreign.withClockSuspect());
        Assertions.assertTrue(manager.isActivated());
        Assertions.assertEquals(2, manager.getAppliedVersion());
        Assertions.assertEquals(original, imageJson(image(manager)).get("deployment_id").textValue());
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.queryStatus());
        Assertions.assertEquals(1, manager.getIgnoredRecordCount());
        // A master that lost every license record re-initializes; following it keeps the cluster consistent.
        manager.replay(foreign);
        Assertions.assertFalse(manager.isActivated());
        Assertions.assertEquals(1, manager.getAppliedVersion());
        Assertions.assertEquals(foreign.getDeploymentId().toString(),
                imageJson(image(manager)).get("deployment_id").textValue());
        Assertions.assertEquals(LicenseQueryStatus.MISSING, manager.queryStatus());
        Assertions.assertEquals("DEPLOYMENT_RESET", manager.getReplayGaps().get(0).kind);
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(image(manager)));
            restored.onReplayComplete();
            Assertions.assertFalse(restored.isActivated());
            Assertions.assertEquals(foreign.getDeploymentId().toString(),
                    imageJson(image(restored)).get("deployment_id").textValue());
        }
    }

    @Test
    void failedDeploymentResetKeepsTheCurrentLicenseState() throws Exception {
        // Review L6: the reset cleared clock, repair and verifiedState before applying the INITIALIZE record. When
        // the apply failed and the operation was skipped on replay, the FE kept running without a clock.
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        String original = imageJson(image(manager)).get("deployment_id").textValue();
        LicensePersistRecord foreign = LicensePersistRecord.initial(UUID.randomUUID(), true, 1000000);
        host.publicationFailure.set(true);
        Assertions.assertThrows(IllegalStateException.class, () -> manager.replay(foreign));
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.queryStatus());
        Assertions.assertTrue(manager.isActivated());
        Assertions.assertEquals(2, manager.getAppliedVersion());
        Assertions.assertEquals(original, imageJson(image(manager)).get("deployment_id").textValue());
        Assertions.assertDoesNotThrow(() -> manager.maintenance(), "The master's maintenance needs its clock");
        // The same reset applies once nothing fails.
        manager.replay(foreign);
        Assertions.assertEquals(foreign.getDeploymentId().toString(),
                imageJson(image(manager)).get("deployment_id").textValue());
        Assertions.assertEquals(LicenseQueryStatus.MISSING, manager.queryStatus());
    }

    @Test
    void errorInTheInitializationProbeDoesNotStopMaintenance() throws Exception {
        // Review L5: the probe caught only RuntimeException, so an Error left maintenancePending set for good and
        // this master never initialized the deployment.
        host.probeError = true;
        manager.onMasterStart(true);
        awaitBackgroundMaintenance();
        Assertions.assertEquals(0, manager.getAppliedVersion());
        host.probeError = false;
        time.advance(TimeUnit.MINUTES.toMillis(2));
        start();
    }

    @Test
    void runtimeFailureInsideMaintenanceIsLoggedAndRetried() throws Exception {
        // Review L5: an unchecked exception escaped the maintenance body to the executor, which printed a stack
        // trace on every round instead of the rate-limited warning.
        start();
        List<String> warnings = new CopyOnWriteArrayList<>();
        org.apache.logging.log4j.core.Logger logger =
                (org.apache.logging.log4j.core.Logger) LogManager.getLogger(LicenseManager.class);
        AbstractAppender appender = new AbstractAppender("license-maintenance-test", null, null, false,
                Property.EMPTY_ARRAY) {
            @Override
            public void append(LogEvent event) {
                warnings.add(event.getMessage().getFormattedMessage());
            }
        };
        appender.start();
        logger.addAppender(appender);
        try {
            host.publicationFailure.set(true);
            Assertions.assertDoesNotThrow(() -> manager.maintenance());
            Assertions.assertTrue(warnings.stream().anyMatch(message -> message.startsWith(
                    "License maintenance failed (IllegalStateException")), warnings::toString);
            Assertions.assertDoesNotThrow(() -> manager.maintenance());
            Assertions.assertEquals(LicenseQueryStatus.MISSING, manager.queryStatus());
        } finally {
            logger.removeAppender(appender);
            appender.stop();
        }
    }

    @Test
    void callerQueuedBehindALongCommitIsTurnedAwayAndItsWorkNeverRuns() throws Exception {
        // Review L7: while the single commit thread is held (by a long image dump in practice), callers waited
        // without a bound. A caller still queued after the wait limit must get a definite NOT_SUBMITTED answer,
        // and its work must not run later.
        start();
        String certificate = certificate(1, 900, 2000);
        long previousWait = queueWait(200);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean ran = new AtomicBoolean();
        ExecutorService callers = Executors.newFixedThreadPool(4);
        try {
            Future<?> holder = callers.submit(() -> {
                manager.runMembershipMutation(0, 0, () -> {
                    entered.countDown();
                    try {
                        release.await(30, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
                return null;
            });
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));

            Future<?> member = callers.submit(() -> {
                manager.runMembershipMutation(0, 0, () -> ran.set(true));
                return null;
            });
            ExecutionException busyMember = Assertions.assertThrows(ExecutionException.class,
                    () -> member.get(3, TimeUnit.SECONDS));
            Assertions.assertTrue(busyMember.getCause() instanceof DdlException, busyMember::toString);
            Assertions.assertTrue(busyMember.getCause().getMessage().contains("LICENSE_MANAGEMENT_BUSY"),
                    busyMember.getCause()::getMessage);

            Future<LicenseManagementResult> imported = callers.submit(
                    () -> run(LicenseManager.Action.IMPORT, certificate));
            ExecutionException busyImport = Assertions.assertThrows(ExecutionException.class,
                    () -> imported.get(3, TimeUnit.SECONDS));
            LicenseManagementException failure = (LicenseManagementException) busyImport.getCause();
            Assertions.assertEquals("LICENSE_MANAGEMENT_BUSY", failure.getReason());
            Assertions.assertEquals("NOT_SUBMITTED", failure.getBody().get("submission_status"));
            Assertions.assertEquals(true, failure.getBody().get("retryable"));
            Assertions.assertEquals(LicenseVerifier.fingerprint(certificate), failure.getBody().get("fingerprint"));

            Future<String> dump = callers.submit(() -> manager.runImageSnapshot(() -> "dumped"));
            ExecutionException busyDump = Assertions.assertThrows(ExecutionException.class,
                    () -> dump.get(3, TimeUnit.SECONDS));
            Assertions.assertTrue(busyDump.getCause() instanceof IOException, busyDump::toString);
            Assertions.assertEquals(0, mutationQueue().size(), "A turned-away caller leaves nothing in the queue");

            release.countDown();
            holder.get(5, TimeUnit.SECONDS);
            Assertions.assertFalse(ran.get(), "Work of a turned-away caller never runs");
            Assertions.assertEquals(1, manager.getAppliedVersion());
            run(LicenseManager.Action.IMPORT, certificate);
            Assertions.assertEquals(2, manager.getAppliedVersion());
        } finally {
            release.countDown();
            queueWait(previousWait);
            callers.shutdownNow();
        }
    }

    /** Shortens the bounded queue wait of the L7 fix; code without it waits without a bound. */
    private static long queueWait(long millis) throws Exception {
        try {
            java.lang.reflect.Field field = LicenseManager.class.getDeclaredField("queueWaitMillis");
            field.setAccessible(true);
            long previous = field.getLong(null);
            field.setLong(null, millis);
            return previous;
        } catch (NoSuchFieldException e) {
            return millis;
        }
    }

    private java.util.concurrent.BlockingQueue<Runnable> mutationQueue() throws Exception {
        java.lang.reflect.Field field = LicenseManager.class.getDeclaredField("mutations");
        field.setAccessible(true);
        return ((ThreadPoolExecutor) field.get(manager)).getQueue();
    }

    @Test
    void corruptPendingIsIsolatedAndExpiredActiveRestoresWithoutFailure() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        run(LicenseManager.Action.IMPORT, certificate(2, 1800, 3000));
        byte[] image = image(manager);
        ObjectNode envelope = imageJson(image);
        ((ObjectNode) envelope.get("pending")).put("compact", "bad.slot.signature");
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(rewriteImage(envelope)));
            restored.onReplayComplete();
            Assertions.assertEquals(LicenseQueryStatus.EXPIRING, restored.getSnapshot().queryStatus(1000));
            Assertions.assertEquals(LicenseQueryStatus.EXPIRED, restored.getSnapshot().queryStatus(2100));
        }
        envelope = imageJson(image);
        ((ObjectNode) envelope.get("base")).put("compact", "bad.base.signature");
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(rewriteImage(envelope)));
            restored.onReplayComplete();
            Assertions.assertFalse(restored.getSnapshot().hasTrustedBaseCapacity());
            Assertions.assertEquals(LicenseQueryStatus.EXPIRING, restored.getSnapshot().queryStatus(1000));
        }
    }

    @Test
    void envelopeChecksumAndUnknownVersionFailBeforeBusinessRestore() throws Exception {
        start();
        byte[] corrupt = image(manager);
        corrupt[corrupt.length - 1] ^= 1;
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            Assertions.assertThrows(IOException.class, () -> restored.loadImage(input(corrupt)));
        }
        ObjectNode unknown = imageJson(image(manager));
        unknown.put("format_version", 2);
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            Assertions.assertThrows(IOException.class, () -> restored.loadImage(input(rewriteImage(unknown))));
        }
    }

    @Test
    void unchangedWatermarksReuseVerifiedSlotsWhileColdRecoveryAndOtherFactsRemainChecked() throws Exception {
        start();
        String active = certificate(1, 900, 2000);
        String pending = certificate(2, 1800, 3000);
        run(LicenseManager.Action.IMPORT, active);
        run(LicenseManager.Action.IMPORT, pending);
        byte[] saved = image(manager);
        LicensePersistRecord record = host.records.get(host.records.size() - 1);
        LicenseVerifier counted = Mockito.spy(new LicenseVerifier(
                Collections.singletonMap("issuer", issuer.getPublic())));
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.onReplayComplete();
            installVerifier(restored, counted);
            restored.loadImage(input(saved));
            // Active and base are identical; the first cold recovery verifies each distinct slot once.
            Mockito.verify(counted).verify(active);
            Mockito.verify(counted).verify(pending);
            Mockito.verifyNoMoreInteractions(counted);
            Mockito.clearInvocations(counted);
            for (int i = 0; i < 3; i++) {
                time.advance(60_000);
                record = watermark(record);
                restored.replay(record);
                Assertions.assertEquals(record.getVersion(), restored.getAppliedVersion());
            }
            Assertions.assertTrue(restored.queryStatus().permitsNewQuery());
            host.changeMembers(4, 6);
            time.advance(60_000);
            record = watermark(record);
            restored.replay(record);
            Assertions.assertEquals(4, restored.getSnapshot().getRegisteredFe());
            Assertions.assertEquals(6, restored.getSnapshot().getRegisteredBe());
            Assertions.assertEquals(LicenseQueryStatus.LIMIT_EXCEEDED, restored.queryStatus());
            restored.replay(record.withClockSuspect());
            Assertions.assertEquals(LicenseQueryStatus.CLOCK_SUSPECT, restored.queryStatus());
            Mockito.verifyNoInteractions(counted);
        }
        try (LicenseManager cold = new LicenseManager(host, false, time)) {
            cold.onReplayComplete();
            installVerifier(cold, counted);
            cold.loadImage(input(saved));
            // A verifier reused by another manager must not imply a shared, process-wide slot cache.
            Mockito.verify(counted).verify(active);
            Mockito.verify(counted).verify(pending);
            Mockito.verifyNoMoreInteractions(counted);
        }
    }

    @Test
    void verifiedSlotReuseRequiresExactBytesAndDoesNotRememberInvalidSlots() throws Exception {
        start();
        String original = certificate(1, 900, 2000);
        run(LicenseManager.Action.IMPORT, original);
        LicensePersistRecord record = host.records.get(host.records.size() - 1);
        LicenseVerifier counted = Mockito.spy(new LicenseVerifier(
                Collections.singletonMap("issuer", issuer.getPublic())));
        LicensePersistRecord.Restored previous = record.restore(counted);
        Mockito.verify(counted).verify(original);
        Mockito.clearInvocations(counted);
        String[] parts = original.split("\\.");
        ObjectNode claims = (ObjectNode) JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
        claims.put("expires_at", 2100);
        String tampered = parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(JSON.writeValueAsBytes(claims)) + "." + parts[2];
        ObjectNode envelope = imageJson(image(manager));
        ((ObjectNode) envelope.get("active")).put("compact", tampered);
        ((ObjectNode) envelope.get("base")).put("compact", tampered);
        LicensePersistRecord damaged = recordFromEnvelope(envelope);
        LicensePersistRecord.Restored invalid = damaged.restore(counted, previous);
        Assertions.assertTrue(invalid.invalidSlots);
        Assertions.assertNull(invalid.imports.getActive());
        Assertions.assertNull(invalid.imports.getEffectiveBase());
        Mockito.verify(counted, Mockito.times(2)).verify(tampered);
        Mockito.clearInvocations(counted);
        damaged.restore(counted, invalid);
        Mockito.verify(counted, Mockito.times(2)).verify(tampered);
        Mockito.clearInvocations(counted);
        record.restore(counted, invalid);
        Mockito.verify(counted).verify(original);
        // A different valid signature with the same identity must also be rechecked against receipts.
        String resigned = sign(claims, "issuer", "massdb-license+jws", issuer);
        ((ObjectNode) envelope.get("active")).put("compact", resigned);
        ((ObjectNode) envelope.get("base")).put("compact", resigned);
        Mockito.clearInvocations(counted);
        Assertions.assertThrows(IOException.class, () -> recordFromEnvelope(envelope).restore(counted, previous));
        Mockito.verify(counted).verify(resigned);
        Mockito.verifyNoMoreInteractions(counted);
    }

    @Test
    void verifiedSlotReuseRechecksChangedCommitVersionsAndVerifierTrust() throws Exception {
        start();
        String compact = certificate(1, 900, 2000);
        run(LicenseManager.Action.IMPORT, compact);
        LicensePersistRecord record = host.records.get(host.records.size() - 1);
        LicenseVerifier counted = Mockito.spy(new LicenseVerifier(
                Collections.singletonMap("issuer", issuer.getPublic())));
        LicensePersistRecord.Restored previous = record.restore(counted);
        Mockito.clearInvocations(counted);
        ObjectNode changedVersion = imageJson(image(manager));
        ((ObjectNode) changedVersion.get("active")).put("committed_version", 2);
        ((ObjectNode) changedVersion.get("base")).put("committed_version", 2);
        ((ObjectNode) changedVersion.get("receipts").get(0)).put("committed_version", 2);
        changedVersion.put("license_version", 2);
        LicensePersistRecord.Restored changed = recordFromEnvelope(changedVersion).restore(counted, previous);
        Assertions.assertEquals(2, changed.imports.getActive().getCommittedVersion());
        Assertions.assertEquals(2, changed.imports.getEffectiveBase().getCommittedVersion());
        Mockito.verify(counted).verify(compact);
        Mockito.verifyNoMoreInteractions(counted);
        LicenseVerifier sameKeysNewIdentity = Mockito.spy(new LicenseVerifier(
                Collections.singletonMap("issuer", issuer.getPublic())));
        Assertions.assertFalse(record.restore(sameKeysNewIdentity, previous).invalidSlots);
        Mockito.verify(sameKeysNewIdentity).verify(compact);
        for (LicenseVerifier changedTrust : new LicenseVerifier[] {
                new LicenseVerifier(Collections.emptyMap()),
                new LicenseVerifier(Collections.singletonMap("issuer", repairKey.getPublic()))}) {
            LicenseVerifier spy = Mockito.spy(changedTrust);
            LicensePersistRecord.Restored invalid = record.restore(spy, previous);
            Assertions.assertTrue(invalid.invalidSlots);
            Assertions.assertNull(invalid.imports.getActive());
            Assertions.assertNull(invalid.imports.getEffectiveBase());
            Mockito.verify(spy, Mockito.times(2)).verify(compact);
        }
    }

    @Test
    void verifiedSlotReuseNeverSkipsEnvelopeAndCrossSlotConsistencyChecks() throws Exception {
        start();
        String compact = certificate(1, 900, 2000);
        run(LicenseManager.Action.IMPORT, compact);
        LicensePersistRecord record = host.records.get(host.records.size() - 1);
        LicenseVerifier counted = Mockito.spy(new LicenseVerifier(
                Collections.singletonMap("issuer", issuer.getPublic())));
        LicensePersistRecord.Restored previous = record.restore(counted);
        Mockito.clearInvocations(counted);
        ObjectNode original = imageJson(image(manager));
        ObjectNode wrongReceipt = original.deepCopy();
        ((ObjectNode) wrongReceipt.get("receipts").get(0)).put("license_id", "conflicting-license");
        ObjectNode wrongSequence = original.deepCopy().put("highest_sequence", 0);
        ObjectNode wrongLicenseVersion = original.deepCopy().put("license_version", 0);
        ObjectNode wrongPendingOrder = original.deepCopy();
        wrongPendingOrder.set("pending", original.get("active").deepCopy());
        for (ObjectNode damaged : new ObjectNode[] {
                wrongReceipt, wrongSequence, wrongLicenseVersion, wrongPendingOrder}) {
            Assertions.assertThrows(IOException.class, () -> recordFromEnvelope(damaged).restore(counted, previous));
        }
        Assertions.assertThrows(IOException.class,
                () -> recordFromEnvelope(original.deepCopy().put("format_version", 2)).restore(counted, previous));
        Assertions.assertFalse(watermark(record).restore(counted, previous).invalidSlots);
        Mockito.verifyNoInteractions(counted);
    }

    @Test
    void failedPublicationDoesNotPublishItsNewlyVerifiedSlotsIntoTheReuseState() throws Exception {
        start();
        LicenseVerifier counted = Mockito.spy(new LicenseVerifier(
                Collections.singletonMap("issuer", issuer.getPublic())));
        installVerifier(manager, counted);
        String compact = certificate(1, 900, 2000);
        host.failPublicationAfterCommit = true;
        Assertions.assertEquals(202, run(LicenseManager.Action.IMPORT, compact).getHttpStatus());
        Assertions.assertEquals(1, manager.getAppliedVersion());
        Mockito.clearInvocations(counted);
        manager.maintenance();
        Assertions.assertEquals(2, manager.getAppliedVersion());
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        Mockito.verify(counted).verify(compact);
        Mockito.verifyNoMoreInteractions(counted);
        Mockito.clearInvocations(counted);
        time.advance(LicenseManager.watermarkIntervalMillis());
        manager.maintenance();
        Assertions.assertEquals(3, manager.getAppliedVersion());
        Mockito.verifyNoInteractions(counted);
    }

    @Test
    void verificationQueueIsBoundedAndStatusRemainsAvailable() throws Exception {
        start();
        String candidate = certificate(1, 900, 2000);
        CountDownLatch entered = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        holdVerification(entered, release);
        ExecutorService clients = Executors.newFixedThreadPool(35);
        List<Future<Integer>> requests = new ArrayList<>();
        try {
            for (int i = 0; i < 35; i++) {
                String user = "queue-user-" + i;
                requests.add(clients.submit(() -> {
                    try {
                        return manager.execute(LicenseManager.Action.IMPORT, candidate, user, true).getHttpStatus();
                    } catch (LicenseManagementException e) {
                        return e.getHttpStatus();
                    }
                }));
            }
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            Future<Integer> rejected = null;
            while (rejected == null && System.nanoTime() < deadline) {
                for (Future<Integer> request : requests) {
                    if (request.isDone()) {
                        rejected = request;
                        break;
                    }
                }
                Thread.sleep(2);
            }
            Assertions.assertNotNull(rejected);
            Assertions.assertEquals(429, rejected.get().intValue());
            Assertions.assertEquals(200, manager.execute(LicenseManager.Action.STATUS, null, "reader", false)
                    .getHttpStatus());
            release.countDown();
            int successful = 0;
            for (Future<Integer> request : requests) {
                int status = request.get(5, TimeUnit.SECONDS);
                Assertions.assertTrue(status == 200 || status == 429);
                successful += status == 200 ? 1 : 0;
            }
            Assertions.assertEquals(34, successful);
            Assertions.assertEquals(2, manager.getAppliedVersion());
        } finally {
            release.countDown();
            clients.shutdownNow();
            Assertions.assertTrue(clients.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void rateLimitEnforcesBothBurstAndRollingMinuteWithoutBlockingStatus() throws Exception {
        start();
        String certificate = certificate(1, 900, 2000);
        for (int i = 0; i < 3; i++) {
            manager.execute(LicenseManager.Action.VALIDATE, certificate, "same-user", true);
        }
        Assertions.assertEquals(429, Assertions.assertThrows(LicenseManagementException.class,
                () -> manager.execute(LicenseManager.Action.VALIDATE, certificate, "same-user", true)).getHttpStatus());
        for (int i = 0; i < 7; i++) {
            time.advance(6000);
            manager.execute(LicenseManager.Action.VALIDATE, certificate, "same-user", true);
        }
        time.advance(6000);
        Assertions.assertEquals(429, Assertions.assertThrows(LicenseManagementException.class,
                () -> manager.execute(LicenseManager.Action.VALIDATE, certificate, "same-user", true)).getHttpStatus());
        Assertions.assertEquals(200, manager.execute(LicenseManager.Action.STATUS, null, "same-user", true)
                .getHttpStatus());
    }

    @Test
    void masterPersistsASustainedSuspicionAndClearsItWhenItsWallClockReturns() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        long records = host.records.size();
        time.wall -= 6_000;
        Map<String, Object> status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertEquals("CLOCK_SUSPECT", status.get("status"));
        Assertions.assertEquals(true, status.get("clock_local_suspect"));
        Assertions.assertEquals(false, status.get("clock_committed_suspect"));
        // Not persisted at once: the suspicion must hold past the persistence delay.
        manager.maintenance();
        Assertions.assertEquals(records, host.records.size());
        time.advance(TimeUnit.NANOSECONDS.toMillis(LicenseManager.SUSPECT_PERSIST_NANOS) - 1_000);
        manager.maintenance();
        Assertions.assertEquals(records, host.records.size());
        time.advance(1_000);
        manager.maintenance();
        Assertions.assertEquals(records + 1, host.records.size());
        Assertions.assertTrue(host.records.get(host.records.size() - 1).isClockSuspect());
        Assertions.assertEquals(true, run(LicenseManager.Action.STATUS, null).getBody().get("clock_committed_suspect"));
        // The wall clock is corrected; a restarted FE still sees the committed suspicion until the master clears it.
        time.wall += 6_000;
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(image(manager)));
            restored.onReplayComplete();
            Assertions.assertEquals("CLOCK_SUSPECT", restored.execute(LicenseManager.Action.STATUS,
                    null, "admin", true).getBody().get("status"));
            manager.maintenance();
            Assertions.assertEquals(records + 2, host.records.size());
            LicensePersistRecord cleared = host.records.get(host.records.size() - 1);
            Assertions.assertFalse(cleared.isClockSuspect());
            Assertions.assertEquals(LicensePersistRecord.INTEGRITY, cleared.getOperation());
            Assertions.assertEquals("EXPIRING", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
            restored.replay(cleared);
            Assertions.assertEquals("EXPIRING", restored.execute(LicenseManager.Action.STATUS,
                    null, "admin", true).getBody().get("status"));
        }
    }

    @Test
    void followerOnlyReportsItsOwnSuspicionAndWatermarksFlowWhileTheMasterIsSuspect() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        long records = host.records.size();
        time.wall -= 6_000;
        Assertions.assertEquals(LicenseQueryStatus.CLOCK_SUSPECT, manager.queryStatus());
        // The watermark records the confirmed time in every state.
        time.advance(LicenseManager.watermarkIntervalMillis());
        manager.maintenance();
        LicensePersistRecord watermark = host.records.get(host.records.size() - 1);
        Assertions.assertEquals(LicensePersistRecord.WATERMARK, watermark.getOperation());
        Assertions.assertEquals(records + 1, host.records.size());
        Assertions.assertEquals(time.wall + 6_000, watermark.clockState().getFacts().getHighWaterMillis());
        Assertions.assertEquals(watermark.getVersion(), watermark.clockState().getFacts().getVersion());
        manager.onNonMaster();
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.queryStatus());
        Map<String, Object> status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertEquals(true, status.get("clock_local_suspect"));
        Assertions.assertEquals(false, status.get("clock_enforced"));
        manager.onMasterStart(false);
        Assertions.assertEquals(LicenseQueryStatus.CLOCK_SUSPECT, manager.queryStatus());
    }

    @Test
    void forwardCorrectionWaitsForConfirmationByTimeOrAdministrator() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        long trusted = ((Number) run(LicenseManager.Action.STATUS, null).getBody().get("trusted_utc")).longValue();
        time.wall += 4_000;
        manager.maintenance();
        Map<String, Object> status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertEquals(trusted, ((Number) status.get("trusted_utc")).longValue());
        Assertions.assertEquals(4L, ((Number) status.get("clock_pending_forward_seconds")).longValue());
        Assertions.assertEquals("UNKNOWN", status.get("clock_peer_verdict"));
        time.advance(LicenseClock.CONFIRM_SMALL_FORWARD_MILLIS);
        manager.maintenance();
        status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertEquals(time.wall / 1000, ((Number) status.get("trusted_utc")).longValue());
        Assertions.assertEquals(0L, ((Number) status.get("clock_pending_forward_seconds")).longValue());

        time.wall += 100_000;
        manager.maintenance();
        Assertions.assertEquals(100L, ((Number) run(LicenseManager.Action.STATUS, null).getBody()
                .get("clock_pending_forward_seconds")).longValue());
        Map<String, Object> confirmed = run(LicenseManager.Action.CLOCK_CONFIRM, null).getBody();
        Assertions.assertEquals(100L, ((Number) confirmed.get("confirmed_forward_seconds")).longValue());
        Assertions.assertEquals(time.wall / 1000, ((Number) confirmed.get("trusted_utc")).longValue());
        Assertions.assertEquals(0L, ((Number) run(LicenseManager.Action.CLOCK_CONFIRM, null).getBody()
                .get("confirmed_forward_seconds")).longValue());
    }

    @Test
    void clockRepairCommitsNewEpochAndDuplicateDoesNotLowerItAgain() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        time.wall -= 6_000;
        Assertions.assertEquals("CLOCK_SUSPECT", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        ObjectNode challenge = JSON.valueToTree(run(LicenseManager.Action.CLOCK_CHALLENGE, null)
                .getBody().get("challenge"));
        String repairId = UUID.randomUUID().toString();
        ObjectNode claims = JSON.createObjectNode().put("schema_version", 1).put("product", "MassDB SQL")
                .put("deployment_id", challenge.get("deployment_id").textValue()).put("repair_id", repairId)
                .put("nonce", challenge.get("nonce").textValue())
                .put("clock_epoch", challenge.get("clock_epoch").longValue())
                .put("repair_authorization_version", challenge.get("repair_authorization_version").longValue())
                .put("leader_term", challenge.get("leader_term").textValue())
                .put("issued_at", 1000).put("not_before", 900).put("expires_at", 1500);
        String ticket = sign(claims, "repair", LicenseClockRepairVerifier.TYPE, repairKey);
        Map<String, Object> receipt = run(LicenseManager.Action.CLOCK_REPAIR, ticket).getBody();
        long applied = manager.getAppliedVersion();
        Assertions.assertEquals(repairId, receipt.get("repair_id"));
        Assertions.assertEquals(1L, receipt.get("clock_epoch"));
        Assertions.assertEquals("EXPIRING", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        Assertions.assertEquals(receipt, run(LicenseManager.Action.CLOCK_REPAIR, ticket).getBody());
        Assertions.assertEquals(applied, manager.getAppliedVersion());
    }

    @Test
    void followerResultUsesLocalAppliedVersionAndNeverChangesAnErrorIntoSuccess() {
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("submission_status", "APPLIED");
        body.put("committed_version", 5L);
        body.put("reason", "LICENSE_APPLIED");
        body.put("message", "LICENSE_APPLIED");
        LicenseManagementResult result = new LicenseManagementResult(200, body);
        LicenseManagementResult waiting = result.withLocalAppliedVersion(4);
        Assertions.assertEquals(202, waiting.getHttpStatus());
        Assertions.assertEquals("COMMITTED", waiting.getBody().get("submission_status"));
        Assertions.assertEquals("LICENSE_COMMITTED_PENDING_APPLY", waiting.getBody().get("reason"));
        Assertions.assertEquals(waiting.getBody().get("reason"), waiting.getBody().get("message"));
        LicenseManagementResult applied = waiting.withLocalAppliedVersion(5);
        Assertions.assertEquals(200, applied.getHttpStatus());
        Assertions.assertEquals("APPLIED", applied.getBody().get("submission_status"));
        Assertions.assertEquals("LICENSE_APPLIED", applied.getBody().get("reason"));
        Assertions.assertEquals(applied.getBody().get("reason"), applied.getBody().get("message"));
        Assertions.assertEquals("LICENSE_APPLIED", result.getBody().get("message"));
        Assertions.assertEquals(403, new LicenseManagementResult(403, body).withLocalAppliedVersion(7).getHttpStatus());
    }

    @Test
    void moreThan1024RealImportsKeepBoundedReceiptsAndEvictedHistoryStaysUnknownAfterRestart() throws Exception {
        start();
        host.retainLatestOnly = true;
        String oldest = certificate(1, 900, 3000);
        run(LicenseManager.Action.IMPORT, oldest);
        String latest = null;
        for (int sequence = 2; sequence <= LicenseImportState.MAX_RECEIPTS + 2; sequence++) {
            latest = certificate(sequence, 900, 3000);
            Assertions.assertEquals(200, run(LicenseManager.Action.IMPORT, latest).getHttpStatus());
        }
        String discardedFingerprint = LicenseVerifier.fingerprint(oldest);
        String latestFingerprint = LicenseVerifier.fingerprint(latest);
        long applied = manager.getAppliedVersion();
        byte[] bytes = image(manager);
        ObjectNode envelope = imageJson(bytes);
        Assertions.assertEquals(LicenseImportState.MAX_RECEIPTS, envelope.get("receipts").size());
        Assertions.assertEquals(3, envelope.get("receipts").get(0).get("sequence").longValue());
        Assertions.assertTrue(envelope.get("submission_versions").size() <= LicenseImportState.MAX_RECEIPTS + 3);
        Assertions.assertTrue(bytes.length <= LicensePersistRecord.MAX_BYTES);
        LicenseManagementException evicted = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.IMPORT_RECEIPT, discardedFingerprint));
        Assertions.assertEquals(6204, evicted.getSqlErrorCode());
        Assertions.assertEquals("UNKNOWN", evicted.getBody().get("submission_status"));
        Assertions.assertEquals("LICENSE_IMPORT_HISTORY_UNAVAILABLE", Assertions.assertThrows(
                LicenseManagementException.class, () -> run(LicenseManager.Action.IMPORT, oldest)).getReason());
        Assertions.assertEquals(applied, manager.getAppliedVersion());

        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(bytes));
            restored.onReplayComplete();
            restored.onMasterStart(false);
            Assertions.assertEquals(applied, restored.execute(LicenseManager.Action.IMPORT_RECEIPT,
                    latestFingerprint, "admin", true).getBody().get("committed_version"));
            Assertions.assertEquals("UNKNOWN", Assertions.assertThrows(LicenseManagementException.class,
                    () -> restored.execute(LicenseManager.Action.IMPORT_RECEIPT,
                            discardedFingerprint, "admin", true)).getBody().get("submission_status"));
            Assertions.assertEquals(applied, restored.getAppliedVersion());
        }
    }

    @Test
    void durableCommitFollowedByPublicationFailureReturns202AndReplayCompletesTheSameRecord() throws Exception {
        start();
        String candidate = certificate(1, 900, 2000);
        host.failPublicationAfterCommit = true;
        LicenseManagementResult submitted = run(LicenseManager.Action.IMPORT, candidate);
        Assertions.assertEquals(202, submitted.getHttpStatus());
        Assertions.assertEquals("LICENSE_COMMITTED_PENDING_APPLY", submitted.getBody().get("reason"));
        Assertions.assertEquals(submitted.getBody().get("reason"), submitted.getBody().get("message"));
        Assertions.assertEquals(true, submitted.getBody().get("retryable"));
        Assertions.assertEquals("COMMITTED", submitted.getBody().get("submission_status"));
        Assertions.assertEquals(LicenseVerifier.fingerprint(candidate), submitted.getBody().get("fingerprint"));
        Assertions.assertEquals(2L, submitted.getBody().get("committed_version"));
        Assertions.assertEquals(1L, submitted.getBody().get("applied_version"));
        Assertions.assertEquals(2, host.records.size());
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.getSnapshot().queryStatus(1000));
        LicenseManagementResult waiting = run(LicenseManager.Action.IMPORT_RECEIPT,
                LicenseVerifier.fingerprint(candidate));
        Assertions.assertEquals(202, waiting.getHttpStatus());
        Assertions.assertEquals(true, waiting.getBody().get("retryable"));
        Assertions.assertEquals(submitted.getBody(), waiting.getBody());
        Assertions.assertEquals(202, run(LicenseManager.Action.IMPORT, candidate).getHttpStatus());
        Assertions.assertEquals(2, host.records.size());

        LicensePersistRecord durable = host.records.get(1);
        manager.replay(durable);
        manager.replay(durable);
        Assertions.assertEquals(2, manager.getAppliedVersion());
        Assertions.assertEquals("APPLIED", run(LicenseManager.Action.IMPORT_RECEIPT,
                LicenseVerifier.fingerprint(candidate)).getBody().get("submission_status"));
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.getSnapshot().queryStatus(1000));
        Assertions.assertEquals(2, host.records.size());
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(image(manager)));
            restored.onReplayComplete();
            Assertions.assertEquals(2, restored.getAppliedVersion());
            Assertions.assertEquals(LicenseQueryStatus.EXPIRING, restored.getSnapshot().queryStatus(1000));
        }
    }

    @Test
    void durableRepairWithPublicationFailureKeepsPendingReceiptAndConflictUntilExactReplay() throws Exception {
        start();
        String certificate = certificate(1, 900, 2000);
        run(LicenseManager.Action.IMPORT, certificate);
        ObjectNode challenge = JSON.valueToTree(run(LicenseManager.Action.CLOCK_CHALLENGE, null)
                .getBody().get("challenge"));
        String ticket = repairTicket(challenge);
        ObjectNode claims = (ObjectNode) JSON.readTree(Base64.getUrlDecoder().decode(ticket.split("\\.")[1]));
        String repairId = claims.get("repair_id").textValue();
        String fingerprint = LicenseVerifier.fingerprint(ticket);
        String conflicting = sign(claims.deepCopy().put("expires_at", 1499),
                "repair", LicenseClockRepairVerifier.TYPE, repairKey);
        long appliedBefore = manager.getAppliedVersion();
        int recordsBefore = host.records.size();
        byte[] before = image(manager);
        host.failPublicationAfterCommit = true;
        for (int attempt = 0; attempt < 2; attempt++) {
            LicenseManagementResult submitted = run(LicenseManager.Action.CLOCK_REPAIR, ticket);
            Assertions.assertEquals(202, submitted.getHttpStatus());
            Assertions.assertEquals("COMMITTED", submitted.getBody().get("submission_status"));
            Assertions.assertEquals(repairId, submitted.getBody().get("repair_id"));
            Assertions.assertEquals(fingerprint, submitted.getBody().get("fingerprint"));
            Assertions.assertEquals(appliedBefore + 1, submitted.getBody().get("committed_version"));
            Assertions.assertEquals(appliedBefore, submitted.getBody().get("applied_version"));
            Assertions.assertEquals(recordsBefore + 1, host.records.size());
            Assertions.assertEquals(0L, run(LicenseManager.Action.STATUS, null).getBody().get("clock_epoch"));
            Assertions.assertArrayEquals(before, image(manager));
        }
        LicenseManagementResult waiting = run(LicenseManager.Action.CLOCK_REPAIR_RECEIPT, repairId);
        Assertions.assertEquals(202, waiting.getHttpStatus());
        Assertions.assertEquals(fingerprint, waiting.getBody().get("fingerprint"));
        LicenseManagementException conflict = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.CLOCK_REPAIR, conflicting));
        Assertions.assertEquals(409, conflict.getHttpStatus());
        Assertions.assertEquals("LICENSE_REPAIR_CONFLICT", conflict.getReason());
        Assertions.assertArrayEquals(before, image(manager));
        Assertions.assertEquals(recordsBefore + 1, host.records.size());

        LicensePersistRecord durable = host.records.get(recordsBefore);
        manager.replay(durable);
        manager.replay(durable);
        LicenseManagementResult applied = run(LicenseManager.Action.CLOCK_REPAIR_RECEIPT, repairId);
        Assertions.assertEquals(200, applied.getHttpStatus());
        Assertions.assertEquals("APPLIED", applied.getBody().get("submission_status"));
        Assertions.assertEquals(1L, applied.getBody().get("clock_epoch"));
        Assertions.assertEquals(appliedBefore + 1, applied.getBody().get("committed_version"));
        Assertions.assertEquals(applied.getBody(), run(LicenseManager.Action.CLOCK_REPAIR, ticket).getBody());
        Assertions.assertEquals(appliedBefore + 1, manager.getAppliedVersion());
        Assertions.assertEquals(recordsBefore + 1, host.records.size());
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(5, manager.getSnapshot().getBaseMaxBeNodes());
        Assertions.assertEquals(LicenseVerifier.fingerprint(certificate),
                ((Map<?, ?>) run(LicenseManager.Action.STATUS, null).getBody().get("active")).get("fingerprint"));
    }

    @Test
    void brokenOptionalTrustFallsBackToBuiltInKeysAndNeverAcceptsAnUntrustedCertificate() throws Exception {
        Path missing = directory.resolve("missing-trust.json");
        Path invalid = directory.resolve("invalid-trust.json");
        Path oversized = directory.resolve("oversized-trust.json");
        Files.write(invalid, "{\"schema_version\":1,\"keys\":[]}".getBytes(StandardCharsets.UTF_8));
        Files.write(oversized, new byte[65537]);
        for (Path path : new Path[] {missing, invalid, oversized}) {
            // A missing, malformed or oversized signed manifest leaves the real built-in keys in force.
            Host untrustedHost = new Host(path.toString(), LicenseTrustStore.builtIn());
            try (LicenseManager untrusted = new LicenseManager(untrustedHost, false, time)) {
                untrusted.onReplayComplete();
                untrusted.onMasterStart(true);
                awaitInitialized(untrusted);
                String deployment = untrusted.execute(LicenseManager.Action.DEPLOYMENT, null, "admin", true)
                        .getBody().get("deployment_id").toString();
                String candidate = sign(claims(deployment, 1, 900, 2000),
                        "issuer", "massdb-license+jws", issuer);
                byte[] before = image(untrusted);
                LicenseManagementException rejected = Assertions.assertThrows(LicenseManagementException.class,
                        () -> untrusted.execute(LicenseManager.Action.IMPORT, candidate, "admin", true));
                Assertions.assertEquals("LICENSE_UNTRUSTED_KEY", rejected.getReason());
                Assertions.assertArrayEquals(before, image(untrusted));
                Assertions.assertEquals(1, untrustedHost.records.size());
                Assertions.assertFalse(untrusted.isActivated());
                Assertions.assertEquals(LicenseTrustStore.builtIn().digest(),
                        untrusted.capability().get("trust_sha256"));
                // Ready on the built-in keys; without an imported certificate queries are MISSING, not NOT_READY.
                Assertions.assertEquals(LicenseQueryStatus.MISSING, untrusted.getSnapshot().queryStatus(1000));
            }
        }
    }

    @Test
    void differentConcurrentCandidatesRecheckTheCommittedVersionAndOnlyOneGetsAReceipt() throws Exception {
        start();
        String first = certificate(1, 900, 2000);
        String second = certificate(1, 900, 3000);
        CountDownLatch entered = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        holdVerification(entered, release);
        ExecutorService clients = Executors.newFixedThreadPool(2);
        try {
            Future<Integer> firstResult = clients.submit(() -> importStatus(first, "concurrent-first"));
            Future<Integer> secondResult = clients.submit(() -> importStatus(second, "concurrent-second"));
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            Assertions.assertEquals(1, manager.getAppliedVersion());
            release.countDown();
            int a = firstResult.get(5, TimeUnit.SECONDS);
            int b = secondResult.get(5, TimeUnit.SECONDS);
            Assertions.assertTrue(a == 200 && b == 409 || a == 409 && b == 200);
            String accepted = a == 200 ? first : second;
            String rejected = a == 409 ? first : second;
            Assertions.assertEquals("APPLIED", run(LicenseManager.Action.IMPORT_RECEIPT,
                    LicenseVerifier.fingerprint(accepted)).getBody().get("submission_status"));
            Assertions.assertEquals("UNKNOWN", Assertions.assertThrows(LicenseManagementException.class,
                    () -> run(LicenseManager.Action.IMPORT_RECEIPT,
                            LicenseVerifier.fingerprint(rejected))).getBody().get("submission_status"));
            Assertions.assertEquals(2, manager.getAppliedVersion());
            Assertions.assertEquals(2, host.records.size());
        } finally {
            release.countDown();
            clients.shutdownNow();
            Assertions.assertTrue(clients.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void concurrentIdenticalImportsConfirmOneDurableReceiptWhenPublicationFails() throws Exception {
        start();
        String candidate = certificate(1, 900, 2000);
        CountDownLatch entered = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        holdVerification(entered, release);
        host.failPublicationAfterCommit = true;
        ExecutorService clients = Executors.newFixedThreadPool(2);
        try {
            Future<Integer> first = clients.submit(() -> importStatus(candidate, "concurrent-pending-first"));
            Future<Integer> second = clients.submit(() -> importStatus(candidate, "concurrent-pending-second"));
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            Assertions.assertEquals(1, host.records.size());
            release.countDown();
            Assertions.assertEquals(202, first.get(5, TimeUnit.SECONDS).intValue());
            Assertions.assertEquals(202, second.get(5, TimeUnit.SECONDS).intValue());
            Assertions.assertEquals(2, host.records.size());
            Assertions.assertEquals(1, manager.getAppliedVersion());
            Assertions.assertEquals(202, run(LicenseManager.Action.IMPORT_RECEIPT,
                    LicenseVerifier.fingerprint(candidate)).getHttpStatus());
            manager.replay(host.records.get(1));
            Assertions.assertEquals(200, run(LicenseManager.Action.IMPORT, candidate).getHttpStatus());
            Assertions.assertEquals(2, manager.getAppliedVersion());
            Assertions.assertEquals(2, host.records.size());
        } finally {
            release.countDown();
            clients.shutdownNow();
            Assertions.assertTrue(clients.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void cancellingQueuedRequestReleasesItsSlotBeforeBusyWorkersAreUnblocked() throws Exception {
        start();
        String candidate = certificate(1, 900, 2000);
        CountDownLatch entered = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        holdVerification(entered, release);
        List<AsyncImport> calls = new ArrayList<>();
        // This case is about queue slots, not the wait bound of review L7: keep the queued calls queued.
        long previousWait = queueWait(TimeUnit.MINUTES.toMillis(1));
        try {
            for (int i = 0; i < 2; i++) {
                calls.add(new AsyncImport(manager, candidate, "busy-" + i));
            }
            Assertions.assertTrue(entered.await(5, TimeUnit.SECONDS));
            for (int i = 0; i < 32; i++) {
                calls.add(new AsyncImport(manager, candidate, "queued-" + i));
            }
            awaitWaiting(calls);
            Assertions.assertEquals(429, importStatus(candidate, "full-before-cancel"));
            AsyncImport cancelled = calls.get(2);
            cancelled.thread.interrupt();
            cancelled.thread.join(5000);
            Assertions.assertFalse(cancelled.thread.isAlive());
            Assertions.assertTrue(cancelled.result instanceof LicenseManagementException);
            Map<String, Object> cancellation = ((LicenseManagementException) cancelled.result).getBody();
            Assertions.assertEquals("UNKNOWN", cancellation.get("submission_status"));
            Assertions.assertEquals(LicenseVerifier.fingerprint(candidate), cancellation.get("fingerprint"));

            AsyncImport replacement = new AsyncImport(manager, candidate, "replacement");
            calls.add(replacement);
            awaitWaiting(Collections.singletonList(replacement));
            Assertions.assertEquals(429, importStatus(candidate, "full-after-replacement"));
            Assertions.assertEquals(1, host.records.size());
            release.countDown();
            for (AsyncImport call : calls) {
                call.thread.join(5000);
                Assertions.assertFalse(call.thread.isAlive());
                if (call != cancelled) {
                    Assertions.assertTrue(call.result instanceof LicenseManagementResult);
                    Assertions.assertEquals(200, ((LicenseManagementResult) call.result).getHttpStatus());
                }
            }
            Assertions.assertEquals(2, manager.getAppliedVersion());
            Assertions.assertEquals(2, host.records.size());
        } finally {
            release.countDown();
            queueWait(previousWait);
            for (AsyncImport call : calls) {
                call.thread.interrupt();
            }
            for (AsyncImport call : calls) {
                call.thread.join(5000);
                Assertions.assertFalse(call.thread.isAlive());
            }
        }
    }

    @Test
    void invalidCandidateMatrixUsesTheSamePolicyForValidateAndImportAndKeepsAllFacts() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(5, 900, 1700));
        run(LicenseManager.Action.IMPORT, certificate(6, 1800, 3000));
        String deployment = run(LicenseManager.Action.DEPLOYMENT, null).getBody().get("deployment_id").toString();
        ObjectNode valid = claims(deployment, 7, 900, 4000);
        Map<String, String> candidates = new LinkedHashMap<>();
        candidates.put(sign(valid, "unknown", "massdb-license+jws", issuer), "LICENSE_UNTRUSTED_KEY");
        candidates.put(sign(valid, "repair", "massdb-license+jws", repairKey), "LICENSE_UNTRUSTED_KEY");
        candidates.put(sign(valid, "issuer", LicenseClockRepairVerifier.TYPE, issuer), "LICENSE_INVALID_HEADER");
        candidates.put(sign(valid.deepCopy().put("deployment_id", UUID.randomUUID().toString()),
                "issuer", "massdb-license+jws", issuer), "LICENSE_DEPLOYMENT_MISMATCH");
        // Review L9: 4 is below the highest sequence 6 and was never accepted (receipts 5 and 6 are all there).
        candidates.put(sign(claims(deployment, 4, 900, 4000), "issuer", "massdb-license+jws", issuer),
                "LICENSE_IMPORT_SUPERSEDED");
        candidates.put(sign(claims(deployment, 5, 900, 4000), "issuer", "massdb-license+jws", issuer),
                "LICENSE_IMPORT_CONFLICT");
        // Two registered FEs exceed a one-FE quota; this is actual usage, not a replaced promise.
        manager.runMembershipMutation(1, 0, () -> host.changeMembers(2, 0));
        ObjectNode oneFrontend = valid.deepCopy();
        ((ObjectNode) oneFrontend.get("limits")).put("max_fe_nodes", 1);
        candidates.put(sign(oneFrontend, "issuer", "massdb-license+jws", issuer), "LICENSE_NODE_LIMIT_TOO_SMALL");
        String[] tampered = sign(valid, "issuer", "massdb-license+jws", issuer).split("\\.");
        byte[] signature = Base64.getUrlDecoder().decode(tampered[2]);
        signature[0] ^= 1;
        candidates.put(tampered[0] + "." + tampered[1] + "."
                + Base64.getUrlEncoder().withoutPadding().encodeToString(signature), "LICENSE_INVALID_SIGNATURE");
        byte[] before = image(manager);
        for (Map.Entry<String, String> candidate : candidates.entrySet()) {
            for (LicenseManager.Action action : new LicenseManager.Action[] {
                    LicenseManager.Action.VALIDATE, LicenseManager.Action.IMPORT}) {
                LicenseManagementException failure = Assertions.assertThrows(LicenseManagementException.class,
                        () -> run(action, candidate.getKey()));
                Assertions.assertEquals(candidate.getValue(), failure.getReason());
                int expected = candidate.getValue().endsWith("HISTORY_UNAVAILABLE") ? 503
                        : candidate.getValue().endsWith("IMPORT_CONFLICT")
                        || candidate.getValue().endsWith("IMPORT_SUPERSEDED") ? 409 : 400;
                Assertions.assertEquals(expected, failure.getHttpStatus());
                if (candidate.getValue().endsWith("IMPORT_SUPERSEDED")) {
                    Assertions.assertEquals("NOT_SUBMITTED", failure.getBody().get("submission_status"));
                    Assertions.assertEquals(false, failure.getBody().get("retryable"));
                    // Like the other candidate rejections, the first decision names no submission.
                    Assertions.assertNull(failure.getBody().get("fingerprint"));
                    Assertions.assertEquals(6202, failure.getSqlErrorCode());
                    Assertions.assertEquals("45000", failure.getSqlState());
                }
                Assertions.assertFalse(failure.toString().contains(candidate.getKey()));
                Assertions.assertArrayEquals(before, image(manager));
                Assertions.assertEquals(3, host.records.size());
            }
        }
    }

    @Test
    void formerReductionCandidatesAreAcceptedWithTheSameChangesFromValidateAndImport() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(5, 900, 1700));
        run(LicenseManager.Action.IMPORT, certificate(6, 1800, 3000));
        String deployment = run(LicenseManager.Action.DEPLOYMENT, null).getBody().get("deployment_id").toString();
        ObjectNode valid = claims(deployment, 7, 900, 4000);
        ObjectNode reduced = valid.deepCopy();
        ((ObjectNode) reduced.get("limits")).put("max_fe_nodes", 2);
        Map<String, List<String>> candidates = new LinkedHashMap<>();
        candidates.put(sign(valid.deepCopy().put("expires_at", 1600), "issuer", "massdb-license+jws", issuer),
                Arrays.asList("EXPIRY_SHORTENED", "PENDING_DISCARDED"));
        candidates.put(sign(valid.deepCopy().put("not_before", 1900), "issuer", "massdb-license+jws", issuer),
                Arrays.asList("COVERAGE_GAP", "PENDING_DISCARDED"));
        candidates.put(sign(reduced, "issuer", "massdb-license+jws", issuer),
                Arrays.asList("FE_LIMIT_REDUCED", "PENDING_DISCARDED"));
        byte[] before = image(manager);
        Map<String, Object> last = null;
        for (Map.Entry<String, List<String>> candidate : candidates.entrySet()) {
            last = run(LicenseManager.Action.VALIDATE, candidate.getKey()).getBody();
            Assertions.assertEquals("LICENSE_VALIDATED", last.get("reason"));
            Assertions.assertEquals(candidate.getValue(), codes(last));
            Assertions.assertArrayEquals(before, image(manager));
        }
        Map<String, Object> gap = run(LicenseManager.Action.VALIDATE,
                (String) candidates.keySet().toArray()[1]).getBody();
        Assertions.assertEquals(200L, gap.get("coverage_gap_seconds"));
        Assertions.assertEquals(200L, change(gap, "COVERAGE_GAP").get("gap_seconds"));
        Assertions.assertEquals("license-6", change(last, "PENDING_DISCARDED").get("license_id"));
        Assertions.assertEquals(3, change(last, "FE_LIMIT_REDUCED").get("previous_limit"));
        Assertions.assertEquals(2, change(last, "FE_LIMIT_REDUCED").get("limit"));
        String lowerFrontend = (String) candidates.keySet().toArray()[2];
        Map<String, Object> imported = run(LicenseManager.Action.IMPORT, lowerFrontend).getBody();
        Assertions.assertEquals("APPLIED", imported.get("submission_status"));
        Assertions.assertEquals(last.get("changes"), imported.get("changes"));
        Assertions.assertEquals(0L, imported.get("coverage_gap_seconds"));
        Map<String, Object> status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertNull(status.get("pending"));
        Assertions.assertEquals(7L, status.get("highest_sequence"));
        Assertions.assertEquals(2, status.get("base_max_fe_nodes"));
        // M17-07: the discarded pending keeps its original durable receipt.
        Map<String, Object> discarded = run(LicenseManager.Action.IMPORT_RECEIPT,
                LicenseVerifier.fingerprint(certificate(6, 1800, 3000))).getBody();
        Assertions.assertEquals("APPLIED", discarded.get("submission_status"));
        Assertions.assertEquals(6L, discarded.get("sequence"));
        Assertions.assertEquals(2L, discarded.get("license_version"));
    }

    @Test
    void futureReductionIsRejectedButImmediateReductionAndEqualFutureAreAccepted() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 100_000));
        assertFutureReductionRejected(certificateWithLimits(2, 50_000, 200_000, 2, 5));
        assertFutureReductionRejected(certificateWithLimits(2, 50_000, 200_000, 3, 4));
        Assertions.assertEquals(1L, run(LicenseManager.Action.STATUS, null).getBody().get("highest_sequence"));
        Map<String, Object> future = run(LicenseManager.Action.IMPORT,
                certificateWithLimits(2, 50_000, 200_000, 3, 5)).getBody();
        Assertions.assertEquals("APPLIED", future.get("submission_status"));
        Map<String, Object> immediate = run(LicenseManager.Action.IMPORT,
                certificateWithLimits(3, 900, 150_000, 2, 4)).getBody();
        Assertions.assertEquals(Arrays.asList("FE_LIMIT_REDUCED", "BE_LIMIT_REDUCED", "PENDING_DISCARDED"),
                codes(immediate));
        Assertions.assertEquals(2, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertNull(run(LicenseManager.Action.STATUS, null).getBody().get("pending"));
    }

    @Test
    void shorterRenewalMovesExpiryAndExpiringWarningToTheNewCertificate() throws Exception {
        start();
        long day = 24L * 60 * 60;
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1000 + 60 * day));
        Assertions.assertEquals("VALID", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        String shorter = certificate(2, 900, 1000 + 10 * day);
        Map<String, Object> imported = run(LicenseManager.Action.IMPORT, shorter).getBody();
        Assertions.assertEquals(Collections.singletonList("EXPIRY_SHORTENED"), codes(imported));
        Assertions.assertEquals(1000 + 60 * day, change(imported, "EXPIRY_SHORTENED").get("previous_expires_at"));
        Assertions.assertEquals(1000 + 10 * day, change(imported, "EXPIRY_SHORTENED").get("expires_at"));
        Map<String, Object> status = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertEquals("EXPIRING", status.get("status"));
        Assertions.assertEquals(1000 + 10 * day, status.get("expires_at"));
        Assertions.assertEquals(LicenseQueryStatus.EXPIRING, manager.queryStatus());
        time.advance(10 * day * 1000 - 1000);
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        time.advance(1000);
        Assertions.assertEquals(LicenseQueryStatus.EXPIRED, manager.queryStatus());
        Assertions.assertEquals("EXPIRED", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        // The old longer certificate only confirms its receipt; it does not restore the old expiry.
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1000 + 60 * day));
        Assertions.assertEquals(LicenseQueryStatus.EXPIRED, manager.queryStatus());
        run(LicenseManager.Action.IMPORT, certificate(3, 900, 1000 + 90 * day));
        Assertions.assertEquals("VALID", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
    }

    @Test
    void legacyLowerPendingCapsAddsAndActivatesOnlyAfterRecheckingUsage() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 100_000));
        manager.runMembershipMutation(1, 3, () -> host.changeMembers(2, 3));
        // New imports reject it; metadata written by 2026-09-30..10-15 FEs may still contain it.
        assertFutureReductionRejected(certificateWithLimits(2, 2000, 200_000, 2, 3));
        replayLegacyPending(2, 2000, 200_000, 2, 3);
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(5, manager.getSnapshot().getBaseMaxBeNodes());
        assertAdditionalNodesRejected(manager);
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        time.advance(1_000_000);
        // Usage that bypassed admission (for example a replayed member) blocks activation; base stays old.
        host.changeMembers(3, 3);
        manager.maintenance();
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertNotNull(run(LicenseManager.Action.STATUS, null).getBody().get("pending"));
        host.changeMembers(2, 3);
        manager.maintenance();
        Assertions.assertEquals(2, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxBeNodes());
        Assertions.assertNull(run(LicenseManager.Action.STATUS, null).getBody().get("pending"));
        assertAdditionalNodesRejected(manager);
    }

    @Test
    void membershipChangeBetweenValidateAndImportIsJudgedAgainAtImport() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 100_000));
        run(LicenseManager.Action.IMPORT, certificate(2, 1500, 200_000));
        String lower = certificateWithLimits(3, 900, 150_000, 2, 4);
        Map<String, Object> validated = run(LicenseManager.Action.VALIDATE, lower).getBody();
        Assertions.assertEquals(Arrays.asList("FE_LIMIT_REDUCED", "BE_LIMIT_REDUCED", "PENDING_DISCARDED"),
                codes(validated));
        // M17-13a: a member change that still fits does not invalidate the later import.
        manager.runMembershipMutation(1, 4, () -> host.changeMembers(2, 4));
        time.advance(600_000);
        Map<String, Object> imported = run(LicenseManager.Action.IMPORT, lower).getBody();
        Assertions.assertEquals("APPLIED", imported.get("submission_status"));
        // The pending started before import, so the decision now reports reductions from that certificate.
        Assertions.assertEquals(Arrays.asList("EXPIRY_SHORTENED", "FE_LIMIT_REDUCED", "BE_LIMIT_REDUCED",
                "PENDING_DISCARDED"), codes(imported));
        Assertions.assertNotEquals(validated.get("changes"), imported.get("changes"));
        Assertions.assertEquals(200_000L, change(imported, "EXPIRY_SHORTENED").get("previous_expires_at"));
        Assertions.assertEquals(2, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(4, manager.getSnapshot().getBaseMaxBeNodes());
    }

    @Test
    void replacementStatesSurviveJournalReplayImageAndCheckpointWithIdenticalStatus() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 100_000));
        manager.runMembershipMutation(1, 2, () -> host.changeMembers(2, 2));
        run(LicenseManager.Action.IMPORT, certificateWithLimits(2, 900, 50_000, 2, 2));
        run(LicenseManager.Action.IMPORT, certificateWithLimits(3, 30_000, 80_000, 2, 2));
        Map<String, Object> expected = run(LicenseManager.Action.STATUS, null).getBody();
        Assertions.assertEquals(50_000L, expected.get("expires_at"));
        Assertions.assertEquals(2, expected.get("base_max_fe_nodes"));
        Assertions.assertNotNull(expected.get("pending"));
        List<LicensePersistRecord> journal = new ArrayList<>(host.records);
        try (LicenseManager replayed = new LicenseManager(host, false, time);
                LicenseManager checkpoint = new LicenseManager(host, true, time);
                LicenseManager reloaded = new LicenseManager(host, false, time)) {
            for (LicensePersistRecord record : journal) {
                replayed.replay(coldRecord(record));
                checkpoint.replay(coldRecord(record));
            }
            replayed.onReplayComplete();
            assertSameLicenseFacts(expected, replayed.execute(LicenseManager.Action.STATUS, null, "admin", true)
                    .getBody());
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            checkpoint.saveImage(new DataOutputStream(bytes));
            Assertions.assertArrayEquals(image(manager), bytes.toByteArray());
            reloaded.loadImage(input(bytes.toByteArray()));
            reloaded.onReplayComplete();
            Map<String, Object> restored = reloaded.execute(LicenseManager.Action.STATUS, null, "admin", true)
                    .getBody();
            assertSameLicenseFacts(expected, restored);
            Map<String, String> sql = new LinkedHashMap<>();
            for (List<String> row : LicenseCommand.resultSet(restored).getResultRows()) {
                sql.put(row.get(0), row.get(1));
            }
            for (String key : new String[] {"max_fe_nodes", "max_be_nodes", "base_max_fe_nodes",
                    "base_max_be_nodes", "expires_at", "highest_sequence"}) {
                Assertions.assertEquals(String.valueOf(restored.get(key)), sql.get(key), key);
            }
        }
    }

    private static void assertSameLicenseFacts(Map<String, Object> expected, Map<String, Object> actual) {
        for (String key : new String[] {"status", "expires_at", "max_fe_nodes", "max_be_nodes", "base_max_fe_nodes",
                "base_max_be_nodes", "active", "pending", "highest_sequence", "applied_version"}) {
            Assertions.assertEquals(expected.get(key), actual.get(key), key);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<String> codes(Map<String, Object> body) {
        List<String> result = new ArrayList<>();
        for (Map<String, Object> change : (List<Map<String, Object>>) body.get("changes")) {
            result.add((String) change.get("code"));
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> change(Map<String, Object> body, String code) {
        for (Map<String, Object> change : (List<Map<String, Object>>) body.get("changes")) {
            if (code.equals(change.get("code"))) {
                return change;
            }
        }
        throw new AssertionError("Missing change " + code);
    }

    @Test
    void pendingCapacityIsNotCommittedByTimeAndUncertainBaseActivationRecoversExactlyOnce() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 1200));
        String deployment = run(LicenseManager.Action.DEPLOYMENT, null).getBody().get("deployment_id").toString();
        ObjectNode future = claims(deployment, 2, 1300, 1500);
        ((ObjectNode) future.get("limits")).put("max_fe_nodes", 6).put("max_be_nodes", 9);
        run(LicenseManager.Action.IMPORT, sign(future, "issuer", "massdb-license+jws", issuer));
        time.advance(250_000);
        Assertions.assertEquals("EXPIRED", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        time.advance(51_000);
        Assertions.assertEquals("EXPIRING", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(5, manager.getSnapshot().getBaseMaxBeNodes());
        Assertions.assertEquals(3, manager.getAppliedVersion());

        host.throwAfterWrite = true;
        manager.maintenance();
        Assertions.assertEquals(3, manager.getAppliedVersion());
        Assertions.assertEquals(3, manager.getSnapshot().getBaseMaxFeNodes());
        LicensePersistRecord durable = host.records.get(host.records.size() - 1);
        Assertions.assertEquals(LicensePersistRecord.BASE, durable.getOperation());
        host.throwAfterWrite = false;
        manager.replay(durable);
        manager.replay(durable);
        Assertions.assertEquals(4, manager.getAppliedVersion());
        Assertions.assertEquals(6, manager.getSnapshot().getBaseMaxFeNodes());
        Assertions.assertEquals(9, manager.getSnapshot().getBaseMaxBeNodes());
        Assertions.assertEquals("EXPIRING", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(image(manager)));
            restored.onReplayComplete();
            time.advance(300_000);
            Assertions.assertEquals("EXPIRED", restored.execute(LicenseManager.Action.STATUS,
                    null, "admin", true).getBody().get("status"));
            Assertions.assertEquals(6, restored.getSnapshot().getBaseMaxFeNodes());
            Assertions.assertEquals(4, restored.getAppliedVersion());
        }
    }

    @Test
    void issuedClockChallengeCannotSurviveLeadershipChangeRestartOrIts24HourDeadline() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        ObjectNode challenge = JSON.valueToTree(run(LicenseManager.Action.CLOCK_CHALLENGE, null)
                .getBody().get("challenge"));
        String beforeElection = repairTicket(challenge);
        manager.onNonMaster();
        manager.onMasterStart(false);
        byte[] afterElection = image(manager);
        Assertions.assertEquals("LICENSE_CHALLENGE_REQUIRED", Assertions.assertThrows(
                LicenseManagementException.class, () -> run(LicenseManager.Action.CLOCK_REPAIR,
                        beforeElection)).getReason());
        Assertions.assertArrayEquals(afterElection, image(manager));

        ObjectNode beforeRestart = JSON.valueToTree(run(LicenseManager.Action.CLOCK_CHALLENGE, null)
                .getBody().get("challenge"));
        String oldTicket = repairTicket(beforeRestart);
        byte[] image = image(manager);
        manager.onNonMaster();
        try (LicenseManager restored = new LicenseManager(host, false, time)) {
            restored.loadImage(input(image));
            restored.onReplayComplete();
            restored.onMasterStart(false);
            Assertions.assertEquals("LICENSE_CHALLENGE_REQUIRED", Assertions.assertThrows(
                    LicenseManagementException.class, () -> restored.execute(LicenseManager.Action.CLOCK_REPAIR,
                            oldTicket, "admin", true)).getReason());
            Assertions.assertArrayEquals(image, image(restored));
            ObjectNode fresh = JSON.valueToTree(restored.execute(LicenseManager.Action.CLOCK_CHALLENGE,
                    null, "admin-fresh", true).getBody().get("challenge"));
            String expires = repairTicket(fresh);
            time.advance(TimeUnit.HOURS.toMillis(24));
            byte[] beforeExpiredRequest = image(restored);
            Assertions.assertEquals("LICENSE_CHALLENGE_EXPIRED", Assertions.assertThrows(
                    LicenseManagementException.class, () -> restored.execute(LicenseManager.Action.CLOCK_REPAIR,
                            expires, "admin-expired", true)).getReason());
            Assertions.assertArrayEquals(beforeExpiredRequest, image(restored));
        }
    }

    /** Review L4: a commit refused before the journal write is not uncertain, so nothing is blocked. */
    @Test
    void commitRefusedBeforeTheJournalWriteIsNotUncertainAndTheNextRoundRetries() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        long applied = manager.getAppliedVersion();
        int written = host.records.size();
        host.rejectBeforeWrite = true;
        time.advance(LicenseManager.watermarkIntervalMillis());
        manager.maintenance();
        Assertions.assertEquals(written, host.records.size());
        Assertions.assertEquals(applied, manager.getAppliedVersion());
        LicenseQueryStatus afterRefusal = manager.queryStatus();
        Assertions.assertTrue(afterRefusal.permitsNewQuery(),
                "nothing reached the journal, so the commit is not uncertain; got " + afterRefusal);
        String renewal = certificate(2, 900, 3000);
        LicenseManagementException refused = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.IMPORT, renewal));
        Assertions.assertEquals("NOT_SUBMITTED", refused.getBody().get("submission_status"));
        Assertions.assertEquals(written, host.records.size());
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        host.rejectBeforeWrite = false;
        manager.maintenance();
        Assertions.assertEquals(applied + 1, manager.getAppliedVersion());
        Assertions.assertEquals(written + 1, host.records.size());
    }

    /**
     * Recheck F3: the clock challenge and the clock repair go through the same refused-before-write path as L4, so
     * they answer NOT_SUBMITTED instead of UNKNOWN and the same ticket can simply be sent again.
     */
    @Test
    void clockChallengeAndRepairRefusedBeforeTheJournalWriteAreNotSubmitted() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        time.wall -= 6_000;
        int written = host.records.size();
        host.rejectBeforeWrite = true;
        LicenseManagementException noChallenge = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.CLOCK_CHALLENGE, null));
        Assertions.assertEquals("NOT_SUBMITTED", noChallenge.getBody().get("submission_status"));
        Assertions.assertEquals("LICENSE_STORE_UNAVAILABLE", noChallenge.getReason());
        Assertions.assertEquals(503, noChallenge.getHttpStatus());
        host.rejectBeforeWrite = false;
        ObjectNode challenge = JSON.valueToTree(run(LicenseManager.Action.CLOCK_CHALLENGE, null)
                .getBody().get("challenge"));
        String repairId = UUID.randomUUID().toString();
        ObjectNode claims = JSON.createObjectNode().put("schema_version", 1).put("product", "MassDB SQL")
                .put("deployment_id", challenge.get("deployment_id").textValue()).put("repair_id", repairId)
                .put("nonce", challenge.get("nonce").textValue())
                .put("clock_epoch", challenge.get("clock_epoch").longValue())
                .put("repair_authorization_version", challenge.get("repair_authorization_version").longValue())
                .put("leader_term", challenge.get("leader_term").textValue())
                .put("issued_at", 1000).put("not_before", 900).put("expires_at", 1500);
        String ticket = sign(claims, "repair", LicenseClockRepairVerifier.TYPE, repairKey);
        written = host.records.size();
        long applied = manager.getAppliedVersion();
        host.rejectBeforeWrite = true;
        LicenseManagementException noRepair = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.CLOCK_REPAIR, ticket));
        Assertions.assertEquals("NOT_SUBMITTED", noRepair.getBody().get("submission_status"));
        Assertions.assertEquals("LICENSE_STORE_UNAVAILABLE", noRepair.getReason());
        Assertions.assertEquals(written, host.records.size());
        Assertions.assertEquals(applied, manager.getAppliedVersion());
        Assertions.assertEquals("CLOCK_SUSPECT", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
        // Nothing was written and the challenge is still the current one: the same ticket repairs the clock.
        host.rejectBeforeWrite = false;
        Map<String, Object> receipt = run(LicenseManager.Action.CLOCK_REPAIR, ticket).getBody();
        Assertions.assertEquals(repairId, receipt.get("repair_id"));
        Assertions.assertEquals(1L, receipt.get("clock_epoch"));
        Assertions.assertEquals("EXPIRING", run(LicenseManager.Action.STATUS, null).getBody().get("status"));
    }

    /** Review L2: a follower whose wall clock runs 48 h fast keeps serving; its own clock never confirms. */
    @Test
    void followerWallClockRunningFastNeverExpiresTheLicenseOnThatFollower() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 100_000));
        Assertions.assertTrue(manager.queryStatus().permitsNewQuery());
        manager.onNonMaster();
        host.master = false;
        time.wall += TimeUnit.HOURS.toMillis(48);
        manager.maintenance();
        time.advance(LicenseClock.ACCEPT_FORWARD_MILLIS);
        manager.maintenance();
        LicenseQueryStatus onFollower = manager.queryStatus();
        Assertions.assertTrue(onFollower.permitsNewQuery(),
                "a follower's wall clock must not move its trusted time; got " + onFollower);
    }

    /** Review L2: a promoted master starts the forward-jump confirmation from its own first observation. */
    @Test
    void promotedMasterDoesNotInheritAForwardJumpObservedWhileItWasAFollower() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 100_000));
        manager.onNonMaster();
        host.master = false;
        time.wall += TimeUnit.HOURS.toMillis(48);
        manager.maintenance();
        time.advance(TimeUnit.MINUTES.toMillis(50));
        manager.maintenance();
        host.master = true;
        manager.onMasterStart(false);
        awaitBackgroundMaintenance();
        time.advance(TimeUnit.MINUTES.toMillis(15));
        manager.maintenance();
        LicenseQueryStatus promoted = manager.queryStatus();
        Assertions.assertTrue(promoted.permitsNewQuery(),
                "65 min after the jump but 15 after promotion: not yet held for the acceptance bound; got " + promoted);
    }

    /** Review L14: a clock repair corrects time only; it never turns an expired license back into a valid one. */
    @Test
    void clockRepairNeverMakesAnExpiredLicenseValid() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 2000));
        time.advance(TimeUnit.SECONDS.toMillis(1100));
        Assertions.assertEquals(LicenseQueryStatus.EXPIRED, manager.queryStatus());
        ObjectNode challenge = JSON.valueToTree(run(LicenseManager.Action.CLOCK_CHALLENGE, null)
                .getBody().get("challenge"));
        LicenseManagementResult repaired = run(LicenseManager.Action.CLOCK_REPAIR,
                repairTicket(challenge, 2100, 2000, 3000));
        Assertions.assertEquals(200, repaired.getHttpStatus());
        Assertions.assertEquals(1L, run(LicenseManager.Action.STATUS, null).getBody().get("clock_epoch"));
        Assertions.assertEquals(LicenseQueryStatus.EXPIRED, manager.queryStatus());
    }

    private String repairTicket(ObjectNode challenge) throws Exception {
        return repairTicket(challenge, 1000, 900, 1500);
    }

    private String repairTicket(ObjectNode challenge, long issuedAt, long notBefore, long expiresAt)
            throws Exception {
        ObjectNode claims = JSON.createObjectNode().put("schema_version", 1).put("product", "MassDB SQL")
                .put("deployment_id", challenge.get("deployment_id").textValue())
                .put("repair_id", UUID.randomUUID().toString()).put("nonce", challenge.get("nonce").textValue())
                .put("clock_epoch", challenge.get("clock_epoch").longValue())
                .put("repair_authorization_version", challenge.get("repair_authorization_version").longValue())
                .put("leader_term", challenge.get("leader_term").textValue())
                .put("issued_at", issuedAt).put("not_before", notBefore).put("expires_at", expiresAt);
        return sign(claims, "repair", LicenseClockRepairVerifier.TYPE, repairKey);
    }

    private int importStatus(String candidate, String user) {
        try {
            return manager.execute(LicenseManager.Action.IMPORT, candidate, user, true).getHttpStatus();
        } catch (LicenseManagementException failure) {
            return failure.getHttpStatus();
        }
    }

    private static final class AsyncImport {
        private final Thread thread;
        private volatile Object result;

        AsyncImport(LicenseManager target, String candidate, String principal) {
            thread = new Thread(() -> {
                try {
                    result = target.execute(LicenseManager.Action.IMPORT, candidate, principal, true);
                } catch (Exception failure) {
                    result = failure;
                }
            }, "license-manager-test-" + principal);
            thread.start();
        }
    }

    private static void awaitWaiting(List<AsyncImport> calls) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        for (AsyncImport call : calls) {
            // A queued call waits with the bounded wait of review L7 (TIMED_WAITING), a started one without it.
            while (!waiting(call.thread) && call.result == null && System.nanoTime() < deadline) {
                Thread.sleep(2);
            }
            Assertions.assertTrue(waiting(call.thread),
                    "An accepted request must be waiting for a worker, not rejected or completed: "
                            + call.thread.getState());
        }
    }

    private static boolean waiting(Thread thread) {
        Thread.State state = thread.getState();
        return state == Thread.State.WAITING || state == Thread.State.TIMED_WAITING;
    }

    private static void awaitInitialized(LicenseManager target) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (target.getAppliedVersion() == 0 && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        Assertions.assertEquals(1, target.getAppliedVersion());
    }

    @Test
    void uncertainCommitClearsWhenSupersededByHigherCommittedRecordAfterFailover() throws Exception {
        start();
        String c1 = certificate(1, 900, 10_000_000);
        run(LicenseManager.Action.IMPORT, c1);
        Assertions.assertTrue(manager.isReadyForReads());

        // Simulate acknowledgement loss during commit on the old master.
        String c2 = certificate(2, 900, 20_000_000);
        host.throwAfterWrite = true;
        LicenseManagementException uncertain = Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.IMPORT, c2));
        Assertions.assertEquals("LICENSE_COMMIT_UNCERTAIN", uncertain.getReason());
        Assertions.assertFalse(manager.isReadyForReads());
        host.throwAfterWrite = false;

        // Lose leadership and replay a different record committed by a new master at the same or higher version.
        manager.onNonMaster();
        host.master = false;
        LicensePersistRecord committedBefore = (LicensePersistRecord) managerField("committed");
        LicensePersistRecord superseding = committedBefore.withClockCleared();
        Assertions.assertTrue(superseding.getVersion() >= committedBefore.getVersion() + 1);
        manager.replay(superseding);
        Assertions.assertTrue(manager.isReadyForReads());
        Assertions.assertEquals(LicenseQueryStatus.VALID, manager.queryStatus());
    }

    @Test
    void unconfirmedStartupBootJumpDoesNotPrematurelyActivatePendingRenewal() throws Exception {
        start();
        // Active certificate valid [900, 5000), pending renewal valid [4000, 20000).
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 5_000));
        run(LicenseManager.Action.IMPORT, certificate(2, 4_000, 20_000));
        byte[] saved = image(manager);

        // Restart FE with a broken RTC far in the future (10_000 s > pending.not_before=4000), still in settling.
        Config.massdb_license_clock_settling_seconds = 600;
        FakeClock brokenRtc = new FakeClock();
        brokenRtc.wall = 10_000_000L;
        Host restartedHost = new Host(host.path, host.root);
        try (LicenseManager restarted = new LicenseManager(restartedHost, false, brokenRtc)) {
            restarted.loadImage(input(saved));
            restarted.onReplayComplete();
            restarted.onMasterStart(false);
            // Trigger one maintenance tick while the boot jump is still unconfirmed.
            java.lang.reflect.Method maintenance = LicenseManager.class.getDeclaredMethod("maintenance",
                    Class.forName("org.apache.doris.massdb.license.LicenseManager$InitializationProof"));
            maintenance.setAccessible(true);
            maintenance.invoke(restarted, new Object[] {null});
            // Pending must NOT have been durably promoted to active over the 2026 certificate.
            Assertions.assertTrue(restartedHost.records.isEmpty(),
                    "Unconfirmed startup boot clock must not promote pending renewal");
            java.lang.reflect.Field importsField = LicenseManager.class.getDeclaredField("imports");
            importsField.setAccessible(true);
            LicenseImportState state = (LicenseImportState) importsField.get(restarted);
            Assertions.assertEquals(1, state.getActive().getDocument().getSequence());
            Assertions.assertEquals(2, state.getPending().getDocument().getSequence());
        }
    }

    @Test
    void backgroundMaintenanceSkipsUnchangedMembershipReadsUntilChangedOrReconciled() throws Exception {
        start();
        run(LicenseManager.Action.IMPORT, certificate(1, 900, 5_000));
        java.lang.reflect.Method bgMaintenance = LicenseManager.class.getDeclaredMethod("maintenance",
                Class.forName("org.apache.doris.massdb.license.LicenseManager$InitializationProof"));
        bgMaintenance.setAccessible(true);
        bgMaintenance.invoke(manager, new Object[] {null});
        int baselineReads = host.membershipReads.get();

        // Five 1-second background ticks with unchanged membership and no pending renewal do zero membership reads.
        for (int i = 0; i < 5; i++) {
            time.advance(1_000);
            bgMaintenance.invoke(manager, new Object[] {null});
        }
        Assertions.assertEquals(baselineReads, host.membershipReads.get());

        // Event-driven membership change publishes immediately.
        host.beNodes = 1;
        host.membershipVersion = 2;
        manager.onMembershipChanged();
        Assertions.assertEquals(baselineReads + 1, host.membershipReads.get());
        Assertions.assertEquals(1, manager.getSnapshot().getRegisteredBe());

        // Advancing past the 30-second fallback reconciliation interval triggers one reconciliation read.
        time.advance(31_000);
        bgMaintenance.invoke(manager, new Object[] {null});
        Assertions.assertEquals(baselineReads + 2, host.membershipReads.get());
    }

    @Test
    void promotionAfterFullReplayClearsAbortedPreTermUncertainCommit() throws Exception {
        start();
        String cert = certificate(1, 500, 1_000_000_000L);
        // Simulate an aborted BDBJE commit: journal throws before committing (record not in quorum tail).
        host.throwAfterWrite = true;
        int journalSizeBefore = host.records.size();
        Assertions.assertThrows(LicenseManagementException.class,
                () -> run(LicenseManager.Action.IMPORT, cert));
        // Drop the simulated record to model an aborted pre-promotion write absent from quorum replay.
        while (host.records.size() > journalSizeBefore) {
            host.records.remove(host.records.size() - 1);
        }
        host.throwAfterWrite = false;
        Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());

        // Step down and re-promote after full BDBJE quorum tail replay: aborted uncertainCommit must clear.
        manager.onNonMaster();
        manager.onMasterStart(false);
        awaitBackgroundMaintenance();
        Assertions.assertNotEquals(LicenseQueryStatus.LICENSE_NOT_READY, manager.queryStatus());

        // Subsequent import succeeds cleanly without JVM restart.
        LicenseManagementResult result = run(LicenseManager.Action.IMPORT, cert);
        Assertions.assertEquals(200, result.getHttpStatus());
        Assertions.assertEquals(LicenseQueryStatus.VALID, manager.queryStatus());
    }

    private void start() throws Exception {
        manager.onMasterStart(true);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (manager.getAppliedVersion() == 0 && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        Assertions.assertEquals(1, manager.getAppliedVersion());
        awaitMaintenance();
    }

    private void awaitMaintenance() throws Exception {
        // Serialize behind startup initialization via a real management call once available.
        Thread.sleep(30);
    }

    private void awaitBackgroundMaintenance() throws Exception {
        java.lang.reflect.Field field = LicenseManager.class.getDeclaredField("maintenancePending");
        field.setAccessible(true);
        AtomicBoolean pending = (AtomicBoolean) field.get(manager);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (pending.get() && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        Assertions.assertFalse(pending.get(), "Background initialization did not finish");
    }

    private LicenseManagementResult run(LicenseManager.Action action, String payload) throws Exception {
        return manager.execute(action, payload, "admin-" + principal++, true);
    }

    private String certificate(long sequence, long notBefore, long expiresAt) throws Exception {
        String deployment = run(LicenseManager.Action.DEPLOYMENT, null).getBody().get("deployment_id").toString();
        return sign(claims(deployment, sequence, notBefore, expiresAt), "issuer", "massdb-license+jws", issuer);
    }

    private String certificateWithLimits(long sequence, long notBefore, long expiresAt, int maxFe, int maxBe)
            throws Exception {
        String deployment = run(LicenseManager.Action.DEPLOYMENT, null).getBody().get("deployment_id").toString();
        ObjectNode value = claims(deployment, sequence, notBefore, expiresAt);
        ((ObjectNode) value.get("limits")).put("max_fe_nodes", maxFe).put("max_be_nodes", maxBe);
        return sign(value, "issuer", "massdb-license+jws", issuer);
    }

    private static ObjectNode claims(String deployment, long sequence, long notBefore, long expiresAt) {
        ObjectNode claims = JSON.createObjectNode().put("schema_version", 1).put("policy_version", 1)
                .put("product", "MassDB SQL").put("deployment_id", deployment)
                .put("license_id", "license-" + sequence).put("issuer", "test issuer")
                .put("customer_id", "customer").put("edition", "enterprise").put("issued_at", 900)
                .put("not_before", notBefore).put("expires_at", expiresAt).put("sequence", sequence);
        claims.putArray("features").add("DATA_QUERY");
        claims.putObject("limits").put("max_fe_nodes", 3).put("max_be_nodes", 5);
        return claims;
    }

    private static String sign(ObjectNode claims, String kid, String type, KeyPair key) throws Exception {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        ObjectNode header = JSON.createObjectNode().put("alg", "Ed25519").put("typ", type).put("kid", kid);
        String input = encoder.encodeToString(JSON.writeValueAsBytes(header)) + "."
                + encoder.encodeToString(JSON.writeValueAsBytes(claims));
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(key.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + encoder.encodeToString(signer.sign());
    }

    private static ObjectNode key(String kid, String purpose, KeyPair key) {
        return JSON.createObjectNode().put("kid", kid).put("purpose", purpose).put("public_key_spki",
                Base64.getUrlEncoder().withoutPadding().encodeToString(key.getPublic().getEncoded()));
    }

    private static byte[] image(LicenseManager manager) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        manager.saveImage(new DataOutputStream(bytes));
        return bytes.toByteArray();
    }

    private static DataInputStream input(byte[] bytes) {
        return new DataInputStream(new ByteArrayInputStream(bytes));
    }

    private static ObjectNode imageJson(byte[] bytes) throws Exception {
        DataInputStream input = input(bytes);
        input.readBoolean();
        input.readBoolean();
        byte[] json = new byte[input.readInt()];
        input.readFully(json);
        return (ObjectNode) JSON.readTree(json);
    }

    private static LicensePersistRecord recordFromEnvelope(ObjectNode envelope) throws Exception {
        try (DataInputStream bytes = input(rewriteImage(envelope))) {
            bytes.readBoolean();
            bytes.readBoolean();
            return LicensePersistRecord.read(bytes);
        }
    }

    private static LicensePersistRecord watermark(LicensePersistRecord record) throws Exception {
        LicenseClockRepair.State before = record.clockState();
        LicenseClock.Facts old = before.getFacts();
        LicenseClock.Facts next = new LicenseClock.Facts(old.getVersion() + 1, old.getClockEpoch(),
                old.getHighWaterMillis() + 60_000, old.getRepairAuthorizationVersion());
        return record.withClock(LicensePersistRecord.WATERMARK,
                new LicenseClockRepair.State(record.getDeploymentId(), next, before.getReceipts()));
    }

    /** Hold management verification workers inside certificate verification; commit-thread replays never wait. */
    private void holdVerification(CountDownLatch entered, CountDownLatch release) throws Exception {
        java.lang.reflect.Field field = LicenseManager.class.getDeclaredField("verifier");
        field.setAccessible(true);
        LicenseVerifier held = Mockito.spy((LicenseVerifier) field.get(manager));
        Mockito.doAnswer(invocation -> {
            if (Thread.currentThread().getName().startsWith("license-verification")) {
                entered.countDown();
                Assertions.assertTrue(release.await(10, TimeUnit.SECONDS));
            }
            return invocation.callRealMethod();
        }).when(held).verify(Mockito.anyString());
        field.set(manager, held);
    }

    private void assertFutureReductionRejected(String certificate) throws Exception {
        byte[] before = image(manager);
        int records = host.records.size();
        for (LicenseManager.Action action : new LicenseManager.Action[] {
                LicenseManager.Action.VALIDATE, LicenseManager.Action.IMPORT}) {
            LicenseManagementException failure = Assertions.assertThrows(LicenseManagementException.class,
                    () -> run(action, certificate));
            Assertions.assertEquals("LICENSE_RENEWAL_REDUCTION", failure.getReason());
            Assertions.assertEquals(400, failure.getHttpStatus());
            Assertions.assertEquals(6201, failure.getSqlErrorCode());
            Assertions.assertEquals("NOT_SUBMITTED", failure.getBody().get("submission_status"));
            Assertions.assertArrayEquals(before, image(manager));
            Assertions.assertEquals(records, host.records.size());
        }
    }

    /** Replay a lower future pending exactly as a 2026-09-30..10-15 FE would have journaled it. */
    private void replayLegacyPending(long sequence, long notBefore, long expiresAt, int maxFe, int maxBe)
            throws Exception {
        String compact = certificateWithLimits(sequence, notBefore, expiresAt, maxFe, maxBe);
        LicenseImportState current = (LicenseImportState) managerField("imports");
        long version = current.getLicenseVersion() + 1;
        List<LicenseImportState.Receipt> receipts = new ArrayList<>(current.getReceipts());
        receipts.add(new LicenseImportState.Receipt(LicenseVerifier.fingerprint(compact), "license-" + sequence,
                sequence, version));
        LicenseImportState legacy = LicenseImportState.restore(current.getDeploymentId(), current.getActive(),
                LicenseImportState.Slot.verify(compact, version, (LicenseVerifier) managerField("verifier")),
                current.getEffectiveBase(), sequence, version, receipts);
        LicensePersistRecord next = ((LicensePersistRecord) managerField("committed"))
                .withImports(LicensePersistRecord.ACCEPT, legacy, true);
        host.records.add(next);
        manager.replay(next);
        Assertions.assertEquals(sequence, ((LicenseImportState) managerField("imports")).getPending()
                .getDocument().getSequence());
    }

    private Object managerField(String name) throws Exception {
        java.lang.reflect.Field field = LicenseManager.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(manager);
    }

    private static void installVerifier(LicenseManager target, LicenseVerifier verifier) throws Exception {
        java.lang.reflect.Field field = LicenseManager.class.getDeclaredField("verifier");
        field.setAccessible(true);
        field.set(target, verifier);
    }

    private static byte[] rewriteImage(ObjectNode value) throws Exception {
        byte[] json = JSON.writeValueAsBytes(value);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        output.writeBoolean(false);
        output.writeBoolean(true);
        output.writeInt(json.length);
        output.write(json);
        output.write(MessageDigest.getInstance("SHA-256").digest(json));
        return bytes.toByteArray();
    }

    private static final class FakeClock implements LicenseClock.TimeSource {
        private long wall = 1_000_000;
        private long nanos;

        @Override
        public long wallTimeMillis() {
            return wall;
        }

        @Override
        public long monotonicNanos() {
            return nanos;
        }

        void advance(long millis) {
            wall += millis;
            nanos += TimeUnit.MILLISECONDS.toNanos(millis);
        }
    }

    private static final class InjectedProbeError extends Error {
        InjectedProbeError() {
            super("Injected probe error");
        }
    }

    private static final class Host implements LicenseManager.Host {
        private final String path;
        private final List<LicensePersistRecord> records = Collections.synchronizedList(new ArrayList<>());
        private volatile boolean compatible = true;
        private volatile boolean master = true;
        private boolean throwAfterWrite;
        /** Refuses like EnvLicenseHost.commit does before logLicense: nothing reaches the journal (review L4). */
        private boolean rejectBeforeWrite;
        private boolean retainLatestOnly;
        private boolean failPublicationAfterCommit;
        private final AtomicBoolean publicationFailure = new AtomicBoolean();
        private long frontendVersion = 1;
        private volatile int feNodes = 1;
        private volatile int beNodes;
        private volatile long membershipVersion = 1;
        private volatile CountDownLatch probeEntered;
        private volatile CountDownLatch probeRelease;
        /** The all-FE probe fails with an Error such as NoClassDefFoundError (review L5). */
        private volatile boolean probeError;
        private final AtomicInteger membershipReads = new AtomicInteger();
        private final AtomicInteger activationProbes = new AtomicInteger();

        private final LicenseTrustStore root;

        Host(String path, LicenseTrustStore root) {
            this.path = path;
            this.root = root;
        }

        @Override
        public String signedTrustManifestPath() {
            return path;
        }

        @Override
        public LicenseTrustStore builtInTrust() {
            return root;
        }

        @Override
        public boolean isMaster() {
            return master;
        }

        @Override
        public LicenseManager.Membership membership() {
            membershipReads.incrementAndGet();
            if (publicationFailure.compareAndSet(true, false)) {
                throw new IllegalStateException("Injected snapshot publication failure after durable commit");
            }
            return new LicenseManager.Membership(feNodes, beNodes, membershipVersion);
        }

        void changeMembers(int frontends, int backends) {
            feNodes = frontends;
            beNodes = backends;
            membershipVersion++;
        }

        @Override
        public long frontendVersion() {
            return frontendVersion;
        }

        @Override
        public void commit(short operation, LicensePersistRecord record) throws IOException {
            if (rejectBeforeWrite) {
                throw new LicenseManager.NotCommittedException("License commits require the current serving master");
            }
            if (retainLatestOnly) {
                records.clear();
            }
            records.add(record);
            if (failPublicationAfterCommit) {
                failPublicationAfterCommit = false;
                publicationFailure.set(true);
            }
            if (throwAfterWrite) {
                throw new IOException("Simulated acknowledgement loss");
            }
        }

        @Override
        public boolean activationReady() {
            activationProbes.incrementAndGet();
            if (probeError) {
                throw new InjectedProbeError();
            }
            if (probeEntered != null) {
                probeEntered.countDown();
                try {
                    if (!probeRelease.await(10, TimeUnit.SECONDS)) {
                        return false;
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return compatible;
        }

        @Override
        public String trustStorePath() {
            return "";
        }

        @Override
        public Map<String, Object> localCapability(String digest) {
            Map<String, Object> result = new java.util.LinkedHashMap<>();
            result.put("trust_sha256", digest);
            result.put("package_sha256", "0000000000000000000000000000000000000000000000000000000000000001");
            return result;
        }
    }
}
