// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import org.apache.doris.common.Config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Deterministic randomized property-based and fault-injection tests for LicenseClock and multi-FE
 * LicenseManager clusters under failovers, clock jumps, stale peer verdicts, network partitions,
 * dropped journals, and clock repairs.
 */
class LicenseFaultInjectionPropertyTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    private long previousRollback;
    private long previousStartup;
    private long previousSettling;

    @BeforeEach
    void saveConfig() {
        previousRollback = Config.massdb_license_clock_rollback_tolerance_seconds;
        previousStartup = Config.massdb_license_clock_startup_tolerance_seconds;
        previousSettling = Config.massdb_license_clock_settling_seconds;
        Config.massdb_license_clock_rollback_tolerance_seconds = 300;
        Config.massdb_license_clock_startup_tolerance_seconds = 30;
        Config.massdb_license_clock_settling_seconds = 120;
    }

    @AfterEach
    void restoreConfig() {
        Config.massdb_license_clock_rollback_tolerance_seconds = previousRollback;
        Config.massdb_license_clock_startup_tolerance_seconds = previousStartup;
        Config.massdb_license_clock_settling_seconds = previousSettling;
    }

    @Test
    void randomizedClockTransitionInvariantsHoldAcross100Seeds() {
        LicenseClock.Settings settings = new LicenseClock.Settings(
                TimeUnit.MINUTES.toMillis(5), TimeUnit.SECONDS.toMillis(30), TimeUnit.MINUTES.toMillis(2));
        for (long seed = 1; seed <= 100; seed++) {
            Random rng = new Random(seed * 0x9E3779B97F4A7C15L);
            MutableTimeSource time = new MutableTimeSource(1_700_000_000_000L);
            long epoch = 0;
            long version = 1;
            long authVersion = 0;
            long highWater = time.wall;
            LicenseClock clock = new LicenseClock(
                    new LicenseClock.Facts(version, epoch, highWater, authVersion), time, settings);
            boolean enforced = rng.nextBoolean();
            clock.setEnforced(enforced);

            long lastEpoch = epoch;
            long lastConfirmed = clock.confirmedNowMillis();
            long stalePendingGen = clock.currentPendingGeneration();

            for (int step = 0; step < 80; step++) {
                int action = rng.nextInt(8);
                switch (action) {
                    case 0:
                        // Normal monotonic + wall progression
                        long deltaMs = 1_000L + rng.nextInt(120_000);
                        time.advanceBoth(deltaMs);
                        break;
                    case 1:
                        // Sudden forward wall jump
                        time.wall += 5_000L + rng.nextInt(7_200_000);
                        stalePendingGen = clock.currentPendingGeneration();
                        break;
                    case 2:
                        // Sudden backward wall jump
                        long backMs = 5_000L + rng.nextInt(3_600_000);
                        time.wall = Math.max(0L, time.wall - backMs);
                        break;
                    case 3:
                        // Role transition (master <-> follower)
                        enforced = !enforced;
                        clock.setEnforced(enforced);
                        break;
                    case 4:
                        // Delayed stale peer verdict MUST be ignored when pendingGeneration moved
                        long currentGen = clock.currentPendingGeneration();
                        if (stalePendingGen != currentGen) {
                            Assertions.assertFalse(
                                    clock.setPeerVerdictIfCurrent(LicenseClock.PeerVerdict.AGREE, stalePendingGen),
                                    "seed=" + seed + " step=" + step);
                        } else {
                            LicenseClock.PeerVerdict verdict = LicenseClock.PeerVerdict.values()[rng.nextInt(3)];
                            clock.setPeerVerdictIfCurrent(verdict, currentGen);
                        }
                        break;
                    case 5:
                        // Replicate a monotonically higher watermark in the same epoch
                        version++;
                        highWater = Math.max(highWater, clock.confirmedNowMillis()) + rng.nextInt(60_000);
                        clock.applyCommitted(new LicenseClock.Facts(version, epoch, highWater, authVersion));
                        break;
                    case 6:
                        // Authorized clock repair (new epoch): follower with broken wall clock must anchor on facts
                        version++;
                        epoch++;
                        authVersion++;
                        long repairedMillis = 1_690_000_000_000L + rng.nextInt(50_000_000);
                        highWater = repairedMillis;
                        if (!enforced) {
                            // Skew follower wall clock wildly before repair arrives
                            time.wall = repairedMillis + (rng.nextBoolean() ? 3_600_000L : -3_600_000L);
                        }
                        clock.applyCommitted(new LicenseClock.Facts(version, epoch, highWater, authVersion));
                        if (!enforced) {
                            Assertions.assertEquals(repairedMillis, clock.confirmedNowMillis(),
                                    "Follower repair must anchor strictly on committed highWaterMillis (seed="
                                            + seed + ", step=" + step + ")");
                        }
                        break;
                    default:
                        // Committed suspicion flag toggle
                        clock.setCommittedSuspect(rng.nextBoolean());
                        break;
                }

                clock.observe();
                LicenseClock.Reading confirmed = clock.readConfirmed();
                LicenseClock.Reading live = clock.read();

                // Invariant 1: confirmed time is monotonically non-decreasing within the same clock epoch.
                if (confirmed.getClockEpoch() == lastEpoch) {
                    Assertions.assertTrue(confirmed.getTrustedMillis() >= lastConfirmed,
                            "Confirmed time regressed within epoch " + lastEpoch
                                    + " (seed=" + seed + ", step=" + step + "): "
                                    + confirmed.getTrustedMillis() + " < " + lastConfirmed);
                }
                lastEpoch = confirmed.getClockEpoch();
                lastConfirmed = confirmed.getTrustedMillis();

                // Invariant 2: live admission time is never behind confirmed time within the same epoch.
                if (live.getClockEpoch() == confirmed.getClockEpoch()) {
                    Assertions.assertTrue(live.getTrustedMillis() >= confirmed.getTrustedMillis(),
                            "Live admission time fell behind confirmed time (seed=" + seed + ", step=" + step + ")");
                }
                Assertions.assertTrue(confirmed.getTrustedMillis() >= 0
                        && confirmed.getTrustedMillis() <= LicenseClock.MAX_MILLIS);
            }
        }
    }

    @Test
    void multiFeClusterConvergesAndPreservesInvariantsUnderRandomizedFaults() throws Exception {
        KeyPair licenseKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair repairKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        LicenseTrustStore trustRoot = buildTrustStore(licenseKey, repairKey);

        for (long seed = 1; seed <= 25; seed++) {
            Random rng = new Random(seed * 0x517CC1B727220A95L);
            ClusterSimulator cluster = new ClusterSimulator(trustRoot, licenseKey, repairKey, rng);
            try {
                cluster.bootstrap();
                for (int step = 0; step < 50; step++) {
                    cluster.randomStep(seed, step);
                    cluster.assertInvariants(seed, step);
                }
                cluster.healAndAssertConvergence(seed);
            } finally {
                cluster.close();
            }
        }
    }

    private static LicenseTrustStore buildTrustStore(KeyPair licenseKey, KeyPair repairKey) throws Exception {
        ObjectNode root = JSON.createObjectNode().put("schema_version", 1);
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        root.putArray("keys")
                .add(JSON.createObjectNode()
                        .put("kid", "prop-license")
                        .put("purpose", "license")
                        .put("public_key_spki", encoder.encodeToString(licenseKey.getPublic().getEncoded())))
                .add(JSON.createObjectNode()
                        .put("kid", "prop-repair")
                        .put("purpose", "time_repair")
                        .put("public_key_spki", encoder.encodeToString(repairKey.getPublic().getEncoded())));
        return LicenseTrustStore.parse(JSON.writeValueAsBytes(root));
    }

    private static final class MutableTimeSource implements LicenseClock.TimeSource {
        long wall;
        long nanos;

        MutableTimeSource(long initialWallMillis) {
            this.wall = initialWallMillis;
        }

        void advanceBoth(long millis) {
            wall += millis;
            nanos += TimeUnit.MILLISECONDS.toNanos(millis);
        }

        @Override
        public long wallTimeMillis() {
            return wall;
        }

        @Override
        public long monotonicNanos() {
            return nanos;
        }
    }

    private static final class ClusterSimulator implements AutoCloseable {
        private final LicenseTrustStore trustRoot;
        private final KeyPair licenseKey;
        private final KeyPair repairKey;
        private final Random rng;
        private final List<LicensePersistRecord> journal = new ArrayList<>();
        private final Node[] nodes = new Node[3];
        private long realClusterMillis = 1_700_000_000_000L;
        private int masterIndex = 0;
        private long nextSequence = 1;

        ClusterSimulator(LicenseTrustStore trustRoot, KeyPair licenseKey, KeyPair repairKey, Random rng) {
            this.trustRoot = trustRoot;
            this.licenseKey = licenseKey;
            this.repairKey = repairKey;
            this.rng = rng;
            for (int i = 0; i < nodes.length; i++) {
                nodes[i] = new Node(i, this);
            }
        }

        void bootstrap() throws Exception {
            nodes[0].promoteMaster(true);
            nodes[0].manager.maintenance();
            Assertions.assertFalse(journal.isEmpty(), "Bootstrap master must initialize deployment record");
            deliverLatestToAll();
            // Import initial valid certificate covering [realClusterSec - 1000, realClusterSec + 1_000_000).
            long nowSec = realClusterMillis / 1000;
            importOnMaster(nowSec - 1000, nowSec + 1_000_000);
            deliverLatestToAll();
        }

        void randomStep(long seed, int step) throws Exception {
            int op = rng.nextInt(10);
            switch (op) {
                case 0:
                case 1:
                    // Advance real time on all non-skewed nodes
                    long delta = 5_000L + rng.nextInt(90_000);
                    realClusterMillis += delta;
                    for (Node node : nodes) {
                        node.time.advanceBoth(delta);
                    }
                    break;
                case 2:
                    // Forward or backward clock jump on a random node
                    Node target = nodes[rng.nextInt(nodes.length)];
                    if (rng.nextBoolean()) {
                        target.time.wall += 60_000L + rng.nextInt(600_000);
                    } else {
                        target.time.wall = Math.max(0L, target.time.wall - (60_000L + rng.nextInt(600_000)));
                    }
                    break;
                case 3:
                    // Heal a node's wall clock back to real cluster time
                    nodes[rng.nextInt(nodes.length)].time.wall = realClusterMillis;
                    break;
                case 4:
                    // Partition or unpartition a random follower from live journal replication
                    int follower = (masterIndex + 1 + rng.nextInt(2)) % nodes.length;
                    nodes[follower].partitioned = !nodes[follower].partitioned;
                    break;
                case 5:
                    // Failover to another node (first sync journal as BDBJE leader election requires quorum)
                    int nextMaster = (masterIndex + 1 + rng.nextInt(2)) % nodes.length;
                    nodes[masterIndex].demote();
                    nodes[nextMaster].partitioned = false;
                    nodes[nextMaster].catchUpToLatest();
                    nodes[nextMaster].promoteMaster(false);
                    masterIndex = nextMaster;
                    break;
                case 6:
                    // Restart a follower from checkpoint image with a broken future RTC (+1 day)
                    int restartIdx = (masterIndex + 1 + rng.nextInt(2)) % nodes.length;
                    long brokenBootWall = realClusterMillis + TimeUnit.DAYS.toMillis(1);
                    nodes[restartIdx].restartFromImage(brokenBootWall);
                    break;
                case 7:
                    // Import a future pending renewal far ahead of confirmed time
                    long confirmedSec = nodes[masterIndex].clock().readConfirmed().getTrustedMillis() / 1000;
                    long futureNotBefore = confirmedSec + 300_000L;
                    long futureExpires = futureNotBefore + 2_000_000L;
                    try {
                        importOnMaster(futureNotBefore, futureExpires);
                    } catch (LicenseManagementException expectedUnderFault) {
                        // Denied if master clock is currently suspect or busy; still must preserve invariants.
                    }
                    break;
                case 8:
                    // Authorized clock repair on master (when not suspect-blocked or even when clock jumped)
                    try {
                        repairOnMaster();
                    } catch (LicenseManagementException expectedUnderFault) {
                        // Valid rejection when master state is unavailable.
                    }
                    break;
                default:
                    // Run maintenance tick on all nodes
                    for (Node node : nodes) {
                        node.manager.maintenance();
                    }
                    break;
            }
            // Also run maintenance on the active master so watermarks/base activation are continuously exercised.
            nodes[masterIndex].manager.maintenance();
        }

        void assertInvariants(long seed, int step) throws Exception {
            for (Node node : nodes) {
                LicenseClock clock = node.clock();
                Assertions.assertNotNull(clock, "Clock missing on node " + node.id);
                LicenseClock.Reading confirmed = clock.readConfirmed();
                if (node.lastSeenEpoch == confirmed.getClockEpoch()) {
                    Assertions.assertTrue(confirmed.getTrustedMillis() >= node.lastConfirmedMillis,
                            "seed=" + seed + " step=" + step + " node=" + node.id
                                    + " confirmed time regressed: "
                                    + confirmed.getTrustedMillis() + " < " + node.lastConfirmedMillis);
                }
                node.lastSeenEpoch = confirmed.getClockEpoch();
                node.lastConfirmedMillis = confirmed.getTrustedMillis();

                // Query status never throws and must respect readiness & suspicion.
                LicenseQueryStatus status = node.manager.queryStatus();
                Assertions.assertNotNull(status);
                if (!node.manager.isReadyForReads()) {
                    Assertions.assertEquals(LicenseQueryStatus.LICENSE_NOT_READY, status,
                            "seed=" + seed + " step=" + step + " node=" + node.id);
                } else if (clock.isSuspect()) {
                    Assertions.assertFalse(status.permitsNewQuery(),
                            "Suspect clock must never permit new query (seed=" + seed + ", step=" + step
                                    + ", node=" + node.id + ", status=" + status + ")");
                }

                // A pending renewal whose not_before is beyond confirmed time must never have been promoted.
                LicenseImportState state = node.imports();
                if (state != null && state.getPending() != null) {
                    long pendingNotBefore = state.getPending().getDocument().getNotBefore();
                    if (confirmed.getTrustedMillis() / 1000 < pendingNotBefore) {
                        Assertions.assertNotEquals(state.getPending().getDocument().getSequence(),
                                state.getActive() == null ? -1 : state.getActive().getDocument().getSequence(),
                                "Unconfirmed clock must not promote future pending (seed=" + seed
                                        + ", step=" + step + ", node=" + node.id + ")");
                    }
                }
            }
        }

        void healAndAssertConvergence(long seed) throws Exception {
            for (Node node : nodes) {
                node.partitioned = false;
                node.time.wall = realClusterMillis;
                node.catchUpToLatest();
                node.manager.maintenance();
            }
            LicensePersistRecord expected = journal.get(journal.size() - 1);
            for (Node node : nodes) {
                Assertions.assertEquals(expected.getVersion(), node.manager.getAppliedVersion(),
                        "Node " + node.id + " failed to converge version (seed=" + seed + ")");
                Assertions.assertTrue(node.manager.isReadyForReads(),
                        "Node " + node.id + " not ready after heal (seed=" + seed + ")");
                Assertions.assertEquals(expected.clockState().getFacts().getClockEpoch(),
                        node.clock().getClockEpoch(),
                        "Node " + node.id + " epoch diverged (seed=" + seed + ")");
            }
        }

        private void importOnMaster(long notBeforeSec, long expiresAtSec) throws Exception {
            Node master = nodes[masterIndex];
            UUID deploymentId = journal.get(0).getDeploymentId();
            long seq = nextSequence++;
            long issuedAt = Math.min(notBeforeSec, master.clock().readConfirmed().getTrustedMillis() / 1000);
            String compact = signLicense(deploymentId, seq, issuedAt, notBeforeSec, expiresAtSec);
            master.manager.execute(LicenseManager.Action.IMPORT, compact, "root@%", true);
        }

        @SuppressWarnings("unchecked")
        private void repairOnMaster() throws Exception {
            Node master = nodes[masterIndex];
            LicenseManagementResult challengeResult = master.manager.execute(
                    LicenseManager.Action.CLOCK_CHALLENGE, null, "root@%", true);
            Map<String, Object> challenge = (Map<String, Object>) challengeResult.getBody().get("challenge");
            long nowSec = realClusterMillis / 1000;
            String ticket = signRepairTicket(challenge, nowSec - 60, nowSec - 60, nowSec + 3600);
            master.manager.execute(LicenseManager.Action.CLOCK_REPAIR, ticket, "root@%", true);
        }

        private String signLicense(UUID deploymentId, long sequence, long issuedAt, long notBefore, long expiresAt)
                throws Exception {
            ObjectNode header = JSON.createObjectNode()
                    .put("alg", "Ed25519")
                    .put("typ", "massdb-license+jws")
                    .put("kid", "prop-license");
            ObjectNode claims = JSON.createObjectNode()
                    .put("schema_version", 1)
                    .put("policy_version", 1)
                    .put("product", "MassDB SQL")
                    .put("deployment_id", deploymentId.toString())
                    .put("license_id", "prop-lic-" + sequence)
                    .put("issuer", "Prop Issuer")
                    .put("customer_id", "Prop Customer")
                    .put("edition", "Enterprise")
                    .put("issued_at", issuedAt)
                    .put("not_before", notBefore)
                    .put("expires_at", expiresAt)
                    .put("sequence", sequence);
            claims.putArray("features").add("DATA_QUERY");
            claims.putObject("limits").put("max_fe_nodes", 5).put("max_be_nodes", 10);
            return signJws(header, claims, licenseKey);
        }

        private String signRepairTicket(Map<String, Object> challenge, long issuedAt, long notBefore, long expiresAt)
                throws Exception {
            ObjectNode header = JSON.createObjectNode()
                    .put("alg", "Ed25519")
                    .put("typ", LicenseClockRepairVerifier.TYPE)
                    .put("kid", "prop-repair");
            ObjectNode claims = JSON.createObjectNode()
                    .put("schema_version", 1)
                    .put("product", "MassDB SQL")
                    .put("deployment_id", challenge.get("deployment_id").toString())
                    .put("repair_id", UUID.randomUUID().toString())
                    .put("nonce", challenge.get("nonce").toString())
                    .put("clock_epoch", ((Number) challenge.get("clock_epoch")).longValue())
                    .put("repair_authorization_version",
                            ((Number) challenge.get("repair_authorization_version")).longValue())
                    .put("leader_term", challenge.get("leader_term").toString())
                    .put("issued_at", issuedAt)
                    .put("not_before", notBefore)
                    .put("expires_at", expiresAt);
            return signJws(header, claims, repairKey);
        }

        private static String signJws(ObjectNode header, ObjectNode claims, KeyPair key) throws Exception {
            Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
            String input = encoder.encodeToString(JSON.writeValueAsBytes(header))
                    + "." + encoder.encodeToString(JSON.writeValueAsBytes(claims));
            Signature sig = Signature.getInstance("Ed25519");
            sig.initSign(key.getPrivate());
            sig.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + encoder.encodeToString(sig.sign());
        }

        void onCommit(int sourceNodeId, LicensePersistRecord record) throws IOException {
            journal.add(record);
            for (Node node : nodes) {
                if (node.id != sourceNodeId && !node.partitioned) {
                    // Occasionally simulate a dropped intermediate record; later records supersede gaps.
                    if (rng.nextInt(10) != 0) {
                        node.manager.replay(record);
                    }
                }
            }
        }

        void deliverLatestToAll() throws IOException {
            LicensePersistRecord latest = journal.get(journal.size() - 1);
            for (Node node : nodes) {
                node.manager.replay(latest);
            }
        }

        @Override
        public void close() {
            for (Node node : nodes) {
                if (node != null && node.manager != null) {
                    node.manager.close();
                }
            }
        }
    }

    private static final class Node {
        final int id;
        final ClusterSimulator cluster;
        final MutableTimeSource time;
        final SimHost host;
        LicenseManager manager;
        boolean partitioned;
        long lastSeenEpoch = -1;
        long lastConfirmedMillis = 0;

        Node(int id, ClusterSimulator cluster) {
            this.id = id;
            this.cluster = cluster;
            this.time = new MutableTimeSource(cluster.realClusterMillis);
            this.host = new SimHost(this);
            this.manager = new LicenseManager(host, false, time);
            this.manager.onReplayComplete();
        }

        void promoteMaster(boolean pristine) throws Exception {
            host.master = true;
            manager.onMasterStart(pristine);
            awaitBackgroundMaintenance();
        }

        void awaitBackgroundMaintenance() throws Exception {
            Field f = LicenseManager.class.getDeclaredField("maintenancePending");
            f.setAccessible(true);
            java.util.concurrent.atomic.AtomicBoolean pending =
                    (java.util.concurrent.atomic.AtomicBoolean) f.get(manager);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (pending.get() && System.nanoTime() - deadline < 0) {
                Thread.sleep(1);
            }
        }

        void demote() {
            host.master = false;
            manager.onNonMaster();
        }

        void catchUpToLatest() throws IOException {
            if (!cluster.journal.isEmpty()) {
                manager.replay(cluster.journal.get(cluster.journal.size() - 1));
            }
        }

        void restartFromImage(long bootWallMillis) throws IOException {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            manager.saveImage(new DataOutputStream(bytes));
            manager.close();
            time.wall = bootWallMillis;
            host.master = false;
            manager = new LicenseManager(host, false, time);
            manager.loadImage(new DataInputStream(new ByteArrayInputStream(bytes.toByteArray())));
            manager.onReplayComplete();
            lastSeenEpoch = -1;
            lastConfirmedMillis = 0;
        }

        LicenseClock clock() throws Exception {
            Field f = LicenseManager.class.getDeclaredField("clock");
            f.setAccessible(true);
            return (LicenseClock) f.get(manager);
        }

        LicenseImportState imports() throws Exception {
            Field f = LicenseManager.class.getDeclaredField("imports");
            f.setAccessible(true);
            return (LicenseImportState) f.get(manager);
        }
    }

    private static final class SimHost implements LicenseManager.Host {
        private final Node node;
        volatile boolean master;

        SimHost(Node node) {
            this.node = node;
        }

        @Override
        public boolean isMaster() {
            return master;
        }

        @Override
        public LicenseManager.Membership membership() {
            return new LicenseManager.Membership(3, 3, 1);
        }

        @Override
        public void commit(short operation, LicensePersistRecord record) throws IOException {
            if (!master) {
                throw new LicenseManager.NotCommittedException("Not master");
            }
            node.cluster.onCommit(node.id, record);
        }

        @Override
        public boolean activationReady() {
            return true;
        }

        @Override
        public String trustStorePath() {
            return "";
        }

        @Override
        public String signedTrustManifestPath() {
            return "";
        }

        @Override
        public LicenseTrustStore builtInTrust() {
            return node.cluster.trustRoot;
        }

        @Override
        public Map<String, Object> localCapability(String trustDigest) {
            return Collections.emptyMap();
        }
    }
}
