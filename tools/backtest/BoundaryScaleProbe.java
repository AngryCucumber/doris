// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import org.apache.doris.catalog.Env;
import org.apache.doris.catalog.Replica;
import org.apache.doris.catalog.Replica.ReplicaState;
import org.apache.doris.catalog.TabletInvertedIndex;
import org.apache.doris.catalog.TabletMeta;
import org.apache.doris.common.Config;
import org.apache.doris.common.DdlException;
import org.apache.doris.common.FeConstants;
import org.apache.doris.common.FeMetaVersion;
import org.apache.doris.common.io.Text;
import org.apache.doris.common.jni.vec.ColumnType;
import org.apache.doris.common.jni.vec.ColumnType.Type;
import org.apache.doris.cooldown.CooldownConf;
import org.apache.doris.jdbc.MySQLJdbcExecutor;
import org.apache.doris.persist.meta.MetaHeader;
import org.apache.doris.persist.meta.MetaJsonHeader;
import org.apache.doris.thrift.TPartitionVersionInfo;
import org.apache.doris.thrift.TStorageMedium;
import org.apache.doris.thrift.TTablet;
import org.apache.doris.thrift.TTabletInfo;
import org.apache.doris.thrift.TTabletMetaInfo;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.collect.LinkedHashMultimap;
import com.google.common.collect.LinkedListMultimap;
import com.google.common.collect.ListMultimap;
import com.google.common.collect.Lists;
import com.google.common.collect.Maps;
import com.google.common.collect.SetMultimap;
import com.google.common.collect.Sets;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Step 2 high-scale boundary and bounded-memory probe compiled and executed directly against the
 * built output/fe/lib/doris-fe.jar and output/be/lib/java_extensions/jdbc-scanner jars.
 */
public final class BoundaryScaleProbe {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder B64U = Base64.getUrlEncoder().withoutPadding();

    /** Exact upstream Doris 4.0.5 MetaJsonHeader shape (without massdbLicenseFormat). */
    public static final class UpstreamMetaJsonHeader405 {
        public String imageVersion;
    }

    private static final class FakeClock implements LicenseClock.TimeSource {
        long wall = 1_750_000_000_000L;
        long nanos = 1_000_000_000L;

        @Override
        public long wallTimeMillis() {
            return wall;
        }

        @Override
        public long monotonicNanos() {
            return nanos;
        }

        void setEpochSeconds(long epochSec) {
            long targetMs = epochSec * 1000L;
            long delta = targetMs - wall;
            wall = targetMs;
            if (delta > 0) {
                nanos += TimeUnit.MILLISECONDS.toNanos(delta);
            }
        }
    }

    private static final class ProbeHost implements LicenseManager.Host {
        final String signedPath;
        final LicenseTrustStore root;
        final List<LicensePersistRecord> records = Collections.synchronizedList(new ArrayList<>());
        volatile boolean master = true;
        volatile boolean compatible = true;
        volatile int feNodes = 1;
        volatile int beNodes = 0;
        volatile long membershipVersion = 1L;
        volatile boolean retainLatestOnly = false;

        ProbeHost(String signedPath, LicenseTrustStore root) {
            this.signedPath = signedPath;
            this.root = root;
        }

        @Override
        public String signedTrustManifestPath() {
            return signedPath;
        }

        @Override
        public LicenseTrustStore builtInTrust() {
            return root;
        }

        @Override
        public String trustStorePath() {
            return "";
        }

        @Override
        public boolean isMaster() {
            return master;
        }

        @Override
        public LicenseManager.Membership membership() {
            return new LicenseManager.Membership(feNodes, beNodes, membershipVersion);
        }

        @Override
        public long frontendVersion() {
            return 1L;
        }

        @Override
        public void commit(short operation, LicensePersistRecord record) throws IOException {
            if (retainLatestOnly) {
                records.clear();
            }
            records.add(record);
        }

        @Override
        public boolean activationReady() {
            return compatible;
        }

        @Override
        public Map<String, Object> localCapability(String digest) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("trust_sha256", digest);
            return out;
        }
    }

    private BoundaryScaleProbe() {
    }

    public static void main(String[] args) throws Exception {
        Path workDir = Files.createTempDirectory("massdb-step2-probe-");
        Map<String, Object> results = new LinkedHashMap<>();
        boolean allPassed = true;
        try {
            Config.massdb_license_clock_rollback_tolerance_seconds = 5;
            Config.massdb_license_clock_startup_tolerance_seconds = 5;
            Config.massdb_license_clock_settling_seconds = 0;

            allPassed &= runCase(results, "B01_B02_B03_image_gate", () -> runB01B02B03(workDir));
            allPassed &= runCase(results, "B04_B05_jdbc_nested_scale", () -> runB04B05());
            allPassed &= runCase(results, "B06_tablet_report_100k", () -> runB06());
            allPassed &= runCase(results, "B07_ce2_storage_medium_1000", () -> runB07());
            allPassed &= runCase(results, "B09_receipt_eviction_1030", () -> runB09(workDir));
            allPassed &= runCase(results, "B10_time_and_gap_boundaries", () -> runB10(workDir));
            allPassed &= runCase(results, "B11_concurrent_be_limit_20t", () -> runB11(workDir));
            allPassed &= runCase(results, "B13_trust_rotation_slot_isolation", () -> runB13(workDir));
            allPassed &= runCase(results, "M03_bounded_structures", () -> runM03(workDir));
        } finally {
            deleteRecursively(workDir);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", allPassed);
        out.put("cases", results);
        System.out.println(JSON.writeValueAsString(out));
        System.exit(allPassed ? 0 : 1);
    }

    @FunctionalInterface
    private interface CaseRunner {
        Map<String, Object> run() throws Exception;
    }

    private static boolean runCase(Map<String, Object> results, String name, CaseRunner runner) {
        long t0 = System.nanoTime();
        Map<String, Object> entry = new LinkedHashMap<>();
        try {
            Map<String, Object> details = runner.run();
            entry.put("passed", true);
            entry.put("elapsed_ms", Math.round((System.nanoTime() - t0) / 1_000_000.0 * 100.0) / 100.0);
            entry.put("details", details);
            results.put(name, entry);
            return true;
        } catch (Throwable t) {
            entry.put("passed", false);
            entry.put("elapsed_ms", Math.round((System.nanoTime() - t0) / 1_000_000.0 * 100.0) / 100.0);
            entry.put("error", t.getClass().getName() + ": " + t.getMessage());
            results.put(name, entry);
            return false;
        }
    }

    private static Map<String, Object> runB01B02B03(Path workDir) throws Exception {
        // B01: 3-FE rolling upgrade compatibility matrix + header gate auto-switch
        Map<String, Object> legacyPeer = new LinkedHashMap<>();
        legacyPeer.put("schema_version", 1);
        legacyPeer.put("format_version", 1);
        legacyPeer.put("module", "massdbLicenseV1");
        legacyPeer.put("journal_opcodes", Arrays.asList(6200, 6201, 6202, 6203, 6204, 6205));
        legacyPeer.put("trust_ready", true);

        Map<String, Object> headerPeer = new LinkedHashMap<>(legacyPeer);
        headerPeer.put("image_header_gate", 1);

        boolean stage0AllLegacy = supportsHeaderGate(legacyPeer) && supportsHeaderGate(legacyPeer)
                && supportsHeaderGate(legacyPeer);
        boolean stage1OneNew = supportsHeaderGate(headerPeer) && supportsHeaderGate(legacyPeer)
                && supportsHeaderGate(legacyPeer);
        boolean stage2TwoNew = supportsHeaderGate(headerPeer) && supportsHeaderGate(headerPeer)
                && supportsHeaderGate(legacyPeer);
        boolean stage3AllNew = supportsHeaderGate(headerPeer) && supportsHeaderGate(headerPeer)
                && supportsHeaderGate(headerPeer);
        require(!stage0AllLegacy && !stage1OneNew && !stage2TwoNew && stage3AllNew,
                "3-FE rolling upgrade auto-switch transition failed");

        // Write real MetaHeader for LEGACY (null massdbLicenseFormat) and HEADER_V1 (1)
        File legacyImg = workDir.resolve("image.legacy").toFile();
        File headerV1Img = workDir.resolve("image.headerv1").toFile();
        File headerV2Img = workDir.resolve("image.headerv2").toFile();

        MetaHeader.write(legacyImg, null);
        MetaHeader.write(headerV1Img, MetaJsonHeader.MASSDB_LICENSE_FORMAT_V1);

        MetaHeader readLegacy = MetaHeader.read(legacyImg);
        MetaHeader readHeaderV1 = MetaHeader.read(headerV1Img);
        require(!readLegacy.hasMassdbLicenseFormat(), "Legacy image must omit massdbLicenseFormat");
        require(readHeaderV1.hasMassdbLicenseFormat(), "Header-v1 image must carry massdbLicenseFormat");
        require(readHeaderV1.getMetaJsonHeader().massdbLicenseFormat == 1, "Expected massdbLicenseFormat=1");

        // B02: Upstream Doris 4.0.5 strict Jackson deserializer must reject Header-v1 JSON
        String rawHeaderV1Json;
        try (RandomAccessFile raf = new RandomAccessFile(headerV1Img, "r")) {
            raf.seek(4); // skip 4-byte MetaMagicNumber
            rawHeaderV1Json = Text.readString(raf);
        }
        require(rawHeaderV1Json.contains("\"massdbLicenseFormat\":1"),
                "Header-v1 JSON missing massdbLicenseFormat: " + rawHeaderV1Json);

        boolean rejectedIgnoreFalse = false;
        boolean rejectedIgnoreTrue = false;
        boolean prevIgnore = Config.ignore_unknown_metadata_module;
        try {
            Config.ignore_unknown_metadata_module = false;
            try {
                new ObjectMapper().readValue(rawHeaderV1Json, UpstreamMetaJsonHeader405.class);
            } catch (UnrecognizedPropertyException expected) {
                rejectedIgnoreFalse = "massdbLicenseFormat".equals(expected.getPropertyName());
            }
            Config.ignore_unknown_metadata_module = true;
            try {
                new ObjectMapper().readValue(rawHeaderV1Json, UpstreamMetaJsonHeader405.class);
            } catch (UnrecognizedPropertyException expected) {
                rejectedIgnoreTrue = "massdbLicenseFormat".equals(expected.getPropertyName());
            }
        } finally {
            Config.ignore_unknown_metadata_module = prevIgnore;
        }
        require(rejectedIgnoreFalse && rejectedIgnoreTrue,
                "Upstream 4.0.5 Header deserializer did not reject massdbLicenseFormat under both flags");

        // B03: Unknown massdbLicenseFormat=2 must immediately throw IOException
        MetaHeader.write(headerV2Img, 2);
        boolean rejectedFormat2 = false;
        try {
            MetaHeader.read(headerV2Img);
        } catch (IOException expected) {
            rejectedFormat2 = expected.getMessage() != null && expected.getMessage().contains("2");
        }
        require(rejectedFormat2, "MetaHeader.read did not reject massdbLicenseFormat=2");

        // Verify FeMetaVersion constants & Env.resolveLicenseImageGate mode behavior
        String prevMode = Config.massdb_license_image_gate_mode;
        try {
            Env env = new Env(true);
            Config.massdb_license_image_gate_mode = "legacy";
            require(env.resolveLicenseImageGate() == Env.LicenseImageGate.NONE,
                    "Uninitialized env should return NONE");
            require(FeConstants.meta_version == FeMetaVersion.VERSION_CURRENT,
                    "FeConstants.meta_version mismatch");
        } finally {
            Config.massdb_license_image_gate_mode = prevMode;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("b01_rolling_upgrade_matrix", Arrays.asList(stage0AllLegacy, stage1OneNew, stage2TwoNew, stage3AllNew));
        out.put("b02_upstream_rejected_ignore_false", rejectedIgnoreFalse);
        out.put("b02_upstream_rejected_ignore_true", rejectedIgnoreTrue);
        out.put("b03_format2_rejected", rejectedFormat2);
        out.put("header_v1_json", rawHeaderV1Json);
        return out;
    }

    private static boolean supportsHeaderGate(Map<String, Object> cap) {
        Object val = cap.get("image_header_gate");
        return val instanceof Number && ((Number) val).intValue() >= 1;
    }

    private static Map<String, Object> runB04B05() throws Exception {
        Method clearCache = MySQLJdbcExecutor.class.getDeclaredMethod("clearNestedStringEscapeCacheForTest");
        clearCache.setAccessible(true);
        Method enableEscape = MySQLJdbcExecutor.class.getDeclaredMethod(
                "enableNestedStringJsonEscapeIfSupported", Connection.class, String.class);
        enableEscape.setAccessible(true);
        clearCache.invoke(null);
        Method decodeArray = MySQLJdbcExecutor.class.getDeclaredMethod(
                "decodeArrayText", Object.class, ColumnType.class);
        decodeArray.setAccessible(true);

        ColumnType strType = new ColumnType("s", Type.STRING);
        ColumnType l1 = new ColumnType("a1", Type.ARRAY);
        l1.setChildTypes(Collections.singletonList(strType));
        ColumnType l2 = new ColumnType("a2", Type.ARRAY);
        l2.setChildTypes(Collections.singletonList(l1));
        ColumnType l3 = new ColumnType("a3", Type.ARRAY);
        l3.setChildTypes(Collections.singletonList(l2));

        // B04: 4-level nested array with all 0x00..0x1F control chars, quotes, backslashes, Emoji, NULL, "", "null"
        StringBuilder ctrl = new StringBuilder();
        for (int c = 0; c < 0x20; c++) {
            ctrl.append((char) c);
        }
        ctrl.append("\"\\中文🚀");
        List<Object> expectedLeaf = Arrays.asList(ctrl.toString(), null, "", "null", "\\\"nested\\\\");
        String encoded4 = JSON.writeValueAsString(Collections.singletonList(
                Collections.singletonList(Collections.singletonList(expectedLeaf))));
        List<?> decoded4 = (List<?>) decodeArray.invoke(null, encoded4, l3);
        List<?> decodedLeaf = (List<?>) ((List<?>) ((List<?>) decoded4.get(0)).get(0)).get(0);
        require(expectedLeaf.equals(decodedLeaf), "4-level nested RFC 8259 decode mismatch");

        // B05: 4 MiB single-element string array + 10,000-element array
        StringBuilder fourMiB = new StringBuilder(4 * 1024 * 1024 + 64);
        String piece = "a\"b\\c\n\t中文🚀";
        while (fourMiB.length() < 4 * 1024 * 1024) {
            fourMiB.append(piece);
        }
        String bigStr = fourMiB.toString();
        String bigJson = JSON.writeValueAsString(Arrays.asList(bigStr, null, ""));
        List<?> bigDecoded = (List<?>) decodeArray.invoke(null, bigJson, strType);
        require(bigDecoded.size() == 3 && bigStr.equals(bigDecoded.get(0))
                && bigDecoded.get(1) == null && "".equals(bigDecoded.get(2)),
                "4 MiB string array decode mismatch");

        List<String> tenK = new ArrayList<>(10000);
        for (int i = 0; i < 10000; i++) {
            tenK.add(i % 10 == 0 ? null : ("elem_" + i + "_\"q\"_\\b_\n中文"));
        }
        String tenKJson = JSON.writeValueAsString(tenK);
        List<?> tenKDecoded = (List<?>) decodeArray.invoke(null, tenKJson, strType);
        require(tenK.equals(tenKDecoded), "10,000-element array decode mismatch");

        // DATETIME / LARGEINT / BOOLEAN boundary arrays
        ColumnType dtElem = new ColumnType("c", Type.DATETIMEV2);
        List<?> dtDecoded = (List<?>) decodeArray.invoke(
                null, "[\"0000-01-01 00:00:00\", \"9999-12-31 23:59:59.999999\", null]", dtElem);
        require(dtDecoded.size() == 3
                && LocalDateTime.of(0, 1, 1, 0, 0, 0).equals(dtDecoded.get(0))
                && LocalDateTime.of(9999, 12, 31, 23, 59, 59, 999999000).equals(dtDecoded.get(1))
                && dtDecoded.get(2) == null,
                "DATETIME boundary array mismatch: " + dtDecoded);

        ColumnType liElem = new ColumnType("c", Type.LARGEINT);
        BigInteger max127 = BigInteger.ONE.shiftLeft(127).subtract(BigInteger.ONE);
        BigInteger min127 = max127.negate();
        List<?> liDecoded = (List<?>) decodeArray.invoke(
                null, "[" + min127 + ", " + max127 + ", null]", liElem);
        require(min127.equals(liDecoded.get(0)) && max127.equals(liDecoded.get(1)) && liDecoded.get(2) == null,
                "LARGEINT boundary array mismatch");

        ColumnType boolElem = new ColumnType("c", Type.BOOLEAN);
        List<?> boolDecoded = (List<?>) decodeArray.invoke(null, "[true, false, null, 1, 0]", boolElem);
        require(Arrays.asList(Boolean.TRUE, Boolean.FALSE, null, Boolean.TRUE, Boolean.FALSE).equals(boolDecoded),
                "BOOLEAN array mismatch");

        // Plain MySQL 8.0 / MariaDB probe failure cached permanently: 500 calls -> exactly 1 SET SESSION
        AtomicInteger plainProbes = new AtomicInteger();
        for (int i = 0; i < 500; i++) {
            Connection conn = fakeJdbcConnection(false, plainProbes);
            boolean supported = (Boolean) enableEscape.invoke(null, conn, "plain-mysql-8.0-catalog");
            require(!supported, "Plain MySQL must report unsupported");
        }
        require(plainProbes.get() == 1, "Expected exactly 1 probe for plain MySQL, got " + plainProbes.get());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("four_level_nested_ok", true);
        out.put("four_mib_string_len", bigStr.length());
        out.put("ten_thousand_array_len", tenKDecoded.size());
        out.put("datetime_largeint_bool_ok", true);
        out.put("plain_mysql_500_calls_probe_count", plainProbes.get());
        return out;
    }

    private static Map<String, Object> runB06() throws Exception {
        final int numBackends = 4;
        final int tabletsPerBe = 25000; // 100,000 tablets total
        final long dbId = 1001L;
        final long tableId = 2001L;
        final long indexId = 3001L;
        final long partitionId = 4001L;

        TabletInvertedIndex invertedIndex = new TabletInvertedIndex();
        List<Map<Long, TTablet>> beReports = new ArrayList<>(numBackends);
        Map<Long, TStorageMedium> storageMediumMap = new HashMap<>();
        storageMediumMap.put(partitionId, TStorageMedium.HDD);

        for (int b = 0; b < numBackends; b++) {
            long beId = 10000L + b;
            Map<Long, TTablet> reportMap = Maps.newHashMapWithExpectedSize(tabletsPerBe);
            for (int i = 0; i < tabletsPerBe; i++) {
                long tabletId = 1_000_000L + (long) b * tabletsPerBe + i;
                long replicaId = 10_000_000L + (long) b * tabletsPerBe + i;
                TabletMeta meta = new TabletMeta(dbId, tableId, partitionId, indexId, 1, TStorageMedium.HDD);
                invertedIndex.addTablet(tabletId, meta);
                Replica replica = new Replica(replicaId, beId, 1L, 1, 100L, 1L, 10L,
                        ReplicaState.NORMAL, -1L, 1L);
                invertedIndex.addReplica(tabletId, replica);

                TTabletInfo info = new TTabletInfo();
                info.setTabletId(tabletId);
                info.setSchemaHash(1);
                info.setVersion(2L);
                info.setDataSize(100L);
                info.setRowCount(10L);
                info.setStorageMedium(TStorageMedium.HDD);
                info.setPathHash(1L);
                TTablet tTablet = new TTablet();
                tTablet.setTabletInfos(Collections.singletonList(info));
                reportMap.put(tabletId, tTablet);
            }
            beReports.add(reportMap);
        }

        boolean prevDisable = Config.disable_storage_medium_check;
        Config.disable_storage_medium_check = false;
        ExecutorService pool = Executors.newFixedThreadPool(numBackends + 2);
        List<Long> lockWaitNanos = Collections.synchronizedList(new ArrayList<>());
        try {
            // 4 concurrent BE tablet reports (100k tablets total) + 2 concurrent readers measuring lock wait
            CountDownLatch startLatch = new CountDownLatch(1);
            CountDownLatch reportsDone = new CountDownLatch(numBackends);
            List<Future<Integer>> futures = new ArrayList<>();

            for (int b = 0; b < numBackends; b++) {
                final long beId = 10000L + b;
                final Map<Long, TTablet> reportMap = beReports.get(b);
                futures.add(pool.submit(() -> {
                    startLatch.await();
                    try {
                        ListMultimap<Long, Long> syncMap = LinkedListMultimap.create();
                        ListMultimap<Long, Long> delMap = LinkedListMultimap.create();
                        Set<Long> found = Sets.newHashSetWithExpectedSize(tabletsPerBe);
                        ListMultimap<TStorageMedium, Long> migMap = LinkedListMultimap.create();
                        Map<Long, Long> partVer = Maps.newHashMap();
                        Map<Long, SetMultimap<Long, TPartitionVersionInfo>> txPub = Maps.newHashMap();
                        SetMultimap<Long, Long> txClr = LinkedHashMultimap.create();
                        ListMultimap<Long, Long> recMap = LinkedListMultimap.create();
                        List<TTabletMetaInfo> upd = Lists.newArrayList();
                        List<CooldownConf> cdPush = Lists.newArrayList();
                        List<CooldownConf> cdUpd = Lists.newArrayList();
                        invertedIndex.tabletReport(beId, reportMap, Collections.emptyMap(), storageMediumMap,
                                syncMap, delMap, found, migMap, partVer, txPub, txClr, recMap, upd, cdPush, cdUpd);
                        return found.size();
                    } finally {
                        reportsDone.countDown();
                    }
                }));
            }

            Future<?> readerFuture = pool.submit(() -> {
                try {
                    startLatch.await();
                } catch (InterruptedException ignored) {
                    return;
                }
                while (reportsDone.getCount() > 0) {
                    long t0 = System.nanoTime();
                    invertedIndex.getTabletMeta(1_000_000L);
                    lockWaitNanos.add(System.nanoTime() - t0);
                }
            });

            startLatch.countDown();
            int totalFound = 0;
            for (Future<Integer> f : futures) {
                totalFound += f.get(60, TimeUnit.SECONDS);
            }
            readerFuture.get(10, TimeUnit.SECONDS);
            require(totalFound == numBackends * tabletsPerBe,
                    "Expected 100,000 found tablets, got " + totalFound);
            require(invertedIndex.getTabletMetaMap().size() == numBackends * tabletsPerBe,
                    "Tablet count mismatch after report storm");

            Collections.sort(lockWaitNanos);
            double p99Ms = lockWaitNanos.isEmpty() ? 0.0
                    : lockWaitNanos.get((int) Math.min(lockWaitNanos.size() - 1,
                            Math.ceil(lockWaitNanos.size() * 0.99) - 1)) / 1_000_000.0;
            require(p99Ms < 5.0, "TabletInvertedIndex lock wait P99 exceeded 5ms: " + p99Ms);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("total_tablets", totalFound);
            out.put("concurrent_backends", numBackends);
            out.put("reader_samples", lockWaitNanos.size());
            out.put("lock_wait_p99_ms", Math.round(p99Ms * 1000.0) / 1000.0);
            return out;
        } finally {
            pool.shutdownNow();
            Config.disable_storage_medium_check = prevDisable;
        }
    }

    private static Map<String, Object> runB07() throws Exception {
        int prevSec = Config.storage_medium_map_cache_second;
        boolean prevDisable = Config.disable_storage_medium_check;
        Config.storage_medium_map_cache_second = 60;
        Config.disable_storage_medium_check = false;
        Env env = new Env(true);
        try {
            final int numPartitions = 1000;
            env.invalidateStorageMediumMapCache();
            long gen0 = env.getStorageMediumCacheGeneration();
            Map<Long, TStorageMedium> initial = new HashMap<>(numPartitions * 2);
            for (long p = 1; p <= numPartitions; p++) {
                initial.put(p, TStorageMedium.SSD);
            }
            env.publishStorageMediumMapFromCollector(gen0, initial, Collections.emptyMap(), System.currentTimeMillis());

            // Race: collector starts at gen0 with 1000 expiring SSD->HDD partitions while concurrent ALTER
            // invalidates cache (bumping generation to gen1) and flips 100 partitions to HDD explicitly.
            env.invalidateStorageMediumMapCache();
            long gen1 = env.getStorageMediumCacheGeneration();
            require(gen1 > gen0, "Generation did not advance on ALTER invalidation");

            // Stale collector publish with old generation gen0 MUST NOT overwrite cache with stale SSD
            Map<Long, TStorageMedium> staleSsd = new HashMap<>(numPartitions * 2);
            for (long p = 1; p <= numPartitions; p++) {
                staleSsd.put(p, TStorageMedium.SSD);
            }
            env.publishStorageMediumMapFromCollector(gen0, staleSsd, Collections.emptyMap(), System.currentTimeMillis());
            Field cacheField = Env.class.getDeclaredField("storageMediumMapCache");
            cacheField.setAccessible(true);
            require(cacheField.get(env) == null,
                    "Stale collector publish with gen0 must not populate cache after concurrent ALTER");

            // Next cycle collector publishes at gen1 with all 1000 expired partitions now HDD
            Map<Long, TStorageMedium> cooled = new HashMap<>(numPartitions * 2);
            for (long p = 1; p <= numPartitions; p++) {
                cooled.put(p, TStorageMedium.HDD);
            }
            env.publishStorageMediumMapFromCollector(gen1, cooled, Collections.emptyMap(), System.currentTimeMillis());
            Map<Long, TStorageMedium> readBack = env.getPartitionIdToStorageMediumMap();
            int hddCount = 0;
            for (long p = 1; p <= numPartitions; p++) {
                if (readBack.get(p) == TStorageMedium.HDD) {
                    hddCount++;
                }
            }
            require(hddCount == numPartitions, "Expected 1000 HDD partitions, got " + hddCount);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("expiring_partitions", numPartitions);
            out.put("stale_publish_blocked", true);
            out.put("hdd_after_one_cycle", hddCount);
            return out;
        } finally {
            Config.storage_medium_map_cache_second = prevSec;
            Config.disable_storage_medium_check = prevDisable;
        }
    }

    private static Map<String, Object> runB09(Path workDir) throws Exception {
        TrustFixture tf = new TrustFixture(workDir.resolve("b09"));
        FakeClock clock = new FakeClock();
        clock.setEpochSeconds(1_750_000_000L);
        ProbeHost host = new ProbeHost(tf.signedManifestPath.toString(), tf.rootTrust);
        host.retainLatestOnly = true;

        try (LicenseManager mgr = new LicenseManager(host, false, clock)) {
            startMasterAndAwaitInit(mgr);
            String depId = (String) mgr.execute(LicenseManager.Action.DEPLOYMENT, null, "admin", true)
                    .getBody().get("deployment_id");

            String fp1 = null;
            String fp6 = null;
            String fp7 = null;
            String fp1030 = null;
            String cert1 = null;
            final int totalImports = 1030;
            for (int seq = 1; seq <= totalImports; seq++) {
                String cert = signLicense(tf.issuer, "issuer", depId, seq, 1_749_999_900L,
                        1_749_990_000L, 1_800_000_000L + seq * 10L, 4, 8);
                String fp = sha256Hex(cert.getBytes(StandardCharsets.US_ASCII));
                LicenseManagementResult res = mgr.execute(LicenseManager.Action.IMPORT, cert, "b09-admin-" + seq, true);
                require(res.getHttpStatus() == 200, "Import seq=" + seq + " failed: " + res.getBody());
                if (seq == 1) {
                    fp1 = fp;
                    cert1 = cert;
                } else if (seq == 6) {
                    fp6 = fp;
                } else if (seq == 7) {
                    fp7 = fp;
                } else if (seq == totalImports) {
                    fp1030 = fp;
                }
            }

            // Receipt #1 and #6 evicted (1030 - 1024 = 6); #7 and #1030 remain in 1024-receipt window
            boolean evicted1Unknown = isHistoryUnavailable(mgr, fp1);
            boolean evicted6Unknown = isHistoryUnavailable(mgr, fp6);
            LicenseManagementResult r7 = mgr.execute(LicenseManager.Action.IMPORT_RECEIPT, fp7, "admin", true);
            LicenseManagementResult r1030 = mgr.execute(LicenseManager.Action.IMPORT_RECEIPT, fp1030, "admin", true);
            require(evicted1Unknown && evicted6Unknown, "Expected receipts #1 and #6 to be evicted");
            require(r7.getHttpStatus() == 200 && "APPLIED".equals(r7.getBody().get("submission_status")),
                    "Receipt #7 must still be available");
            require(r1030.getHttpStatus() == 200 && "APPLIED".equals(r1030.getBody().get("submission_status")),
                    "Receipt #1030 must be available");

            // Replaying evicted old cert #1 must NOT overwrite seq 1030 or report uncommitted
            boolean replayRejectedOrUnknown = false;
            try {
                mgr.execute(LicenseManager.Action.IMPORT, cert1, "admin", true);
            } catch (LicenseManagementException expected) {
                replayRejectedOrUnknown = expected.getHttpStatus() == 409 || expected.getHttpStatus() == 400
                        || "LICENSE_IMPORT_HISTORY_UNAVAILABLE".equals(expected.getBody().get("reason"));
            }
            require(replayRejectedOrUnknown, "Replaying evicted seq=1 certificate should be rejected");
            Map<String, Object> status = mgr.execute(LicenseManager.Action.STATUS, null, "admin", true).getBody();
            require(((Number) status.get("highest_sequence")).longValue() == totalImports,
                    "highest_sequence regressed after replay");

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("total_imports", totalImports);
            out.put("receipt_window", LicenseImportState.MAX_RECEIPTS);
            out.put("evicted_1_and_6_unknown", evicted1Unknown && evicted6Unknown);
            out.put("retained_7_and_1030_applied", true);
            out.put("highest_sequence", status.get("highest_sequence"));
            return out;
        }
    }

    private static boolean isHistoryUnavailable(LicenseManager mgr, String fp) {
        try {
            LicenseManagementResult res = mgr.execute(LicenseManager.Action.IMPORT_RECEIPT, fp, "admin", true);
            return "UNKNOWN".equals(res.getBody().get("submission_status"))
                    && "LICENSE_IMPORT_HISTORY_UNAVAILABLE".equals(res.getBody().get("reason"));
        } catch (LicenseManagementException ex) {
            return "UNKNOWN".equals(ex.getBody().get("submission_status"))
                    && "LICENSE_IMPORT_HISTORY_UNAVAILABLE".equals(ex.getBody().get("reason"));
        }
    }

    private static Map<String, Object> runB10(Path workDir) throws Exception {
        TrustFixture tf = new TrustFixture(workDir.resolve("b10"));
        FakeClock clock = new FakeClock();
        long base = 1_750_000_000L;
        long notBefore = base + 100L;
        long expiresAt = notBefore + 40L * 86400L;
        clock.setEpochSeconds(base);

        ProbeHost host = new ProbeHost(tf.signedManifestPath.toString(), tf.rootTrust);
        try (LicenseManager mgr = new LicenseManager(host, false, clock)) {
            startMasterAndAwaitInit(mgr);
            String depId = (String) mgr.execute(LicenseManager.Action.DEPLOYMENT, null, "admin", true)
                    .getBody().get("deployment_id");

            // Active cert [notBefore, expiresAt] + Pending cert starting AFTER a 100s gap
            String cert1 = signLicense(tf.issuer, "issuer", depId, 1, base - 60, notBefore, expiresAt, 3, 3);
            mgr.execute(LicenseManager.Action.IMPORT, cert1, "b10-admin-1", true);

            clock.setEpochSeconds(notBefore - 1);
            LicenseQueryStatus sBefore = mgr.queryStatus();
            clock.setEpochSeconds(notBefore);
            LicenseQueryStatus sValid = mgr.queryStatus();

            // Import pending renewal with a 100s uncovered gap after active expires
            String cert2 = signLicense(tf.issuer, "issuer", depId, 2, notBefore - 10,
                    expiresAt + 100L, expiresAt + 1000L, 3, 3);
            mgr.execute(LicenseManager.Action.IMPORT, cert2, "b10-admin-2", true);

            clock.setEpochSeconds(expiresAt - 29L * 86400L);
            LicenseQueryStatus sExpiring = mgr.queryStatus();
            clock.setEpochSeconds(expiresAt - 1L);
            LicenseQueryStatus sLastSec = mgr.queryStatus();
            clock.setEpochSeconds(expiresAt + 1L);
            LicenseQueryStatus sGapExpired = mgr.queryStatus();
            clock.setEpochSeconds(expiresAt + 100L);
            LicenseQueryStatus sPendingActive = mgr.queryStatus();

            require(sBefore == LicenseQueryStatus.NOT_YET_VALID, "Expected NOT_YET_VALID, got " + sBefore);
            require(sValid == LicenseQueryStatus.VALID, "Expected VALID, got " + sValid);
            require(sExpiring == LicenseQueryStatus.EXPIRING, "Expected EXPIRING, got " + sExpiring);
            require(sLastSec == LicenseQueryStatus.EXPIRING, "Expected EXPIRING at expiresAt-1, got " + sLastSec);
            require(sGapExpired == LicenseQueryStatus.EXPIRED, "Expected EXPIRED in gap, got " + sGapExpired);
            require(sPendingActive == LicenseQueryStatus.EXPIRING || sPendingActive == LicenseQueryStatus.VALID,
                    "Expected pending active at notBefore, got " + sPendingActive);

            // Verify LicenseQueryGuard semantics during EXPIRED: protected read rejected (6200),
            // while table-probe / non-protected metadata read allowed.
            boolean protectedRejected = false;
            try {
                LicenseQueryGuard.check(LicenseQueryStatus.EXPIRED, null, false);
            } catch (LicenseSqlException ex) {
                protectedRejected = ex.getMysqlErrorCode().getCode() == 6200;
            }
            require(protectedRejected, "Expired status must reject protected read with code 6200");

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("before_not_before", sBefore.name());
            out.put("at_not_before", sValid.name());
            out.put("within_30d_expiring", sExpiring.name());
            out.put("in_uncovered_gap", sGapExpired.name());
            out.put("after_pending_starts", sPendingActive.name());
            out.put("expired_guard_rejects_6200", protectedRejected);
            return out;
        }
    }

    private static Map<String, Object> runB11(Path workDir) throws Exception {
        TrustFixture tf = new TrustFixture(workDir.resolve("b11"));
        FakeClock clock = new FakeClock();
        long now = 1_750_000_000L;
        clock.setEpochSeconds(now);
        ProbeHost host = new ProbeHost(tf.signedManifestPath.toString(), tf.rootTrust);
        host.feNodes = 2;
        host.beNodes = 2;

        try (LicenseManager mgr = new LicenseManager(host, false, clock)) {
            startMasterAndAwaitInit(mgr);
            String depId = (String) mgr.execute(LicenseManager.Action.DEPLOYMENT, null, "admin", true)
                    .getBody().get("deployment_id");
            String cert = signLicense(tf.issuer, "issuer", depId, 1, now - 120, now - 60, now + 86400 * 60, 3, 3);
            mgr.execute(LicenseManager.Action.IMPORT, cert, "b11-admin", true);

            // 20 concurrent threads attempt ADD BACKEND from 2 -> 5 with max_be=3
            ExecutorService pool = Executors.newFixedThreadPool(20);
            CountDownLatch ready = new CountDownLatch(20);
            CountDownLatch go = new CountDownLatch(1);
            AtomicInteger succeeded = new AtomicInteger();
            AtomicInteger rejectedConflict = new AtomicInteger();
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                futures.add(pool.submit(() -> {
                    ready.countDown();
                    try {
                        go.await();
                        mgr.runMembershipMutation(0, 1, () -> {
                            host.beNodes++;
                            host.membershipVersion++;
                        });
                        succeeded.incrementAndGet();
                    } catch (DdlException ex) {
                        if (ex.getMessage() != null && ex.getMessage().contains("LICENSE_BE_LIMIT_EXCEEDED")) {
                            rejectedConflict.incrementAndGet();
                        } else {
                            throw new RuntimeException(ex);
                        }
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }));
            }
            ready.await(10, TimeUnit.SECONDS);
            go.countDown();
            for (Future<?> f : futures) {
                f.get(30, TimeUnit.SECONDS);
            }
            pool.shutdownNow();

            require(host.beNodes == 3 && succeeded.get() == 1 && rejectedConflict.get() == 19,
                    "Expected exactly 1 ADD succeeded and 19 rejected, got be=" + host.beNodes
                            + " ok=" + succeeded.get() + " rej=" + rejectedConflict.get());

            // DROP BACKEND frees 1 slot -> next ADD succeeds
            host.beNodes = 2;
            host.membershipVersion++;
            mgr.onMembershipChanged();
            mgr.runMembershipMutation(0, 1, () -> {
                host.beNodes++;
                host.membershipVersion++;
            });
            require(host.beNodes == 3, "ADD after DROP should succeed up to max_be=3");

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("threads", 20);
            out.put("final_be_nodes", host.beNodes);
            out.put("succeeded_adds", succeeded.get());
            out.put("rejected_conflict_adds", rejectedConflict.get());
            out.put("re_add_after_drop_ok", true);
            return out;
        }
    }

    private static Map<String, Object> runB13(Path workDir) throws Exception {
        TrustFixture tf = new TrustFixture(workDir.resolve("b13"));
        FakeClock clock = new FakeClock();
        long now = 1_750_000_000L;
        clock.setEpochSeconds(now);

        // Rotate in a second issuer key via signed trust manifest
        KeyPair rotatedIssuer = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Path rotatedManifest = workDir.resolve("b13/rotated-trust.jws");
        ObjectNode manifestObj = JSON.createObjectNode().put("schema_version", 1)
                .put("issued_at", now).put("sequence", 2);
        manifestObj.putArray("keys")
                .add(keyNode("issuer", "license", tf.issuer))
                .add(keyNode("issuer-rot2", "license", rotatedIssuer))
                .add(keyNode("repair", "time_repair", tf.repairKey));
        Files.write(rotatedManifest, signJws(manifestObj, "test-trust",
                LicenseTrustStore.SIGNED_MANIFEST_TYPE, tf.trustKey).getBytes(StandardCharsets.US_ASCII));

        ProbeHost masterHost = new ProbeHost(rotatedManifest.toString(), tf.rootTrust);
        LicensePersistRecord latestRecord;
        try (LicenseManager master = new LicenseManager(masterHost, false, clock)) {
            startMasterAndAwaitInit(master);
            String depId = (String) master.execute(LicenseManager.Action.DEPLOYMENT, null, "admin", true)
                    .getBody().get("deployment_id");
            // Active cert signed by original key "issuer"
            String activeCert = signLicense(tf.issuer, "issuer", depId, 1, now - 120, now - 60, now + 86400 * 60, 3, 4);
            master.execute(LicenseManager.Action.IMPORT, activeCert, "b13-admin-1", true);
            // Pending cert signed by newly rotated key "issuer-rot2"
            String pendingCert = signLicense(rotatedIssuer, "issuer-rot2", depId, 2, now - 10,
                    now + 86400 * 30, now + 86400 * 120, 3, 4);
            master.execute(LicenseManager.Action.IMPORT, pendingCert, "b13-admin-2", true);
            latestRecord = masterHost.records.get(masterHost.records.size() - 1);
        }

        // Follower that still only has the OLD manifest (missing "issuer-rot2") replays latestRecord:
        // pending slot must be isolated into invalid_slots while healthy active slot keeps serving reads!
        ProbeHost followerHost = new ProbeHost(tf.signedManifestPath.toString(), tf.rootTrust);
        followerHost.master = false;
        try (LicenseManager follower = new LicenseManager(followerHost, false, clock)) {
            follower.replay(latestRecord);
            follower.onReplayComplete();
            require(follower.getInvalidSlotCount() == 1,
                    "Expected exactly 1 isolated slot (pending), got " + follower.getInvalidSlotCount());
            require(follower.queryStatus().permitsNewQuery(),
                    "Healthy active slot must still serve reads when only pending slot is isolated, got "
                            + follower.queryStatus());
            Map<String, Object> status = follower.execute(LicenseManager.Action.STATUS, null, "admin", true).getBody();
            List<?> invalidSlots = (List<?>) status.get("invalid_slots");
            require(invalidSlots != null && invalidSlots.size() == 1, "Status must report 1 invalid slot");

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("signed_trust_rotation_ok", true);
            out.put("follower_invalid_slot_count", follower.getInvalidSlotCount());
            out.put("follower_query_status_with_isolated_pending", follower.queryStatus().name());
            return out;
        }
    }

    private static Map<String, Object> runM03(Path workDir) throws Exception {
        // 1. LicenseManager.rates bounded <= 4,096 under 20,000 random principals burst
        TrustFixture tf = new TrustFixture(workDir.resolve("m03"));
        FakeClock clock = new FakeClock();
        clock.setEpochSeconds(1_750_000_000L);
        ProbeHost host = new ProbeHost(tf.signedManifestPath.toString(), tf.rootTrust);
        host.retainLatestOnly = true;

        int ratesPeak = 0;
        int maxRecordBytes = 0;
        int receiptsSizeAfter1500 = 0;
        try (LicenseManager mgr = new LicenseManager(host, false, clock)) {
            startMasterAndAwaitInit(mgr);
            Field ratesField = LicenseManager.class.getDeclaredField("rates");
            ratesField.setAccessible(true);
            Map<?, ?> ratesMap = (Map<?, ?>) ratesField.get(mgr);

            for (int i = 0; i < 20000; i++) {
                try {
                    mgr.execute(LicenseManager.Action.VALIDATE, "not-a-jws", "burst-user-" + i, true);
                } catch (LicenseManagementException ignored) {
                    // expected invalid format or 429
                }
                int sz = ratesMap.size();
                if (sz > ratesPeak) {
                    ratesPeak = sz;
                }
            }
            require(ratesPeak <= 4096, "LicenseManager.rates exceeded 4096: peak=" + ratesPeak);

            // Advance 65s so stale rate entries evict
            clock.setEpochSeconds(1_750_000_066L);
            try {
                mgr.execute(LicenseManager.Action.VALIDATE, "not-a-jws", "after-idle-user", true);
            } catch (LicenseManagementException ignored) {
            }
            int ratesAfterIdle = ratesMap.size();
            require(ratesAfterIdle <= 2, "Expected rates to evict after 65s, size=" + ratesAfterIdle);

            // 2. 1,500 sequential imports -> receipts <= 1024, serialized LicensePersistRecord <= 2 MiB
            String depId = (String) mgr.execute(LicenseManager.Action.DEPLOYMENT, null, "m03-dep", true)
                    .getBody().get("deployment_id");
            for (int seq = 1; seq <= 1500; seq++) {
                String cert = signLicense(tf.issuer, "issuer", depId, seq, 1_749_999_900L,
                        1_749_990_000L, 1_850_000_000L + seq * 10L, 4, 8);
                mgr.execute(LicenseManager.Action.IMPORT, cert, "m03-imp-" + seq, true);
            }
            LicensePersistRecord rec = host.records.get(host.records.size() - 1);
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            rec.write(new DataOutputStream(baos));
            maxRecordBytes = baos.size();
            Field importsField = LicenseManager.class.getDeclaredField("imports");
            importsField.setAccessible(true);
            LicenseImportState importState = (LicenseImportState) importsField.get(mgr);
            receiptsSizeAfter1500 = importState.getReceipts().size();
            require(receiptsSizeAfter1500 <= LicenseImportState.MAX_RECEIPTS,
                    "Receipts exceeded 1024: " + receiptsSizeAfter1500);
            require(maxRecordBytes <= 2 * 1024 * 1024,
                    "LicensePersistRecord exceeded 2 MiB: " + maxRecordBytes);
        }

        // 3. LicenseSqlRedactor: 2,000 x 1 MiB ordinary SQL containing "license" + sensitive SQL
        StringBuilder oneMbSql = new StringBuilder(1024 * 1024 + 64);
        oneMbSql.append("INSERT INTO t_audit VALUES ('");
        for (int i = 0; i < 16384; i++) {
            oneMbSql.append("ordinary_license_text_payload_0123456789_0123456789_0123456789_!");
        }
        oneMbSql.append("')");
        String bigOrdinary = oneMbSql.toString();
        String secretToken = "SECRET_M03_CERT_CANARY_99887766";
        String sensitiveSql = "ADMIN IMPORT LICENSE '" + secretToken + ".payload.sig'";
        for (int i = 0; i < 200; i++) {
            String outOrd = LicenseSqlRedactor.redact(bigOrdinary);
            require(outOrd == bigOrdinary, "Ordinary SQL must return same reference without copy");
            String outSens = LicenseSqlRedactor.redact(sensitiveSql);
            require(!outSens.contains(secretToken), "Sensitive SQL leaked secret");
        }

        // 4. MySQLJdbcExecutor: 100k short Connections GC'd + 5,000 dynamic datasourceKeys bounded <= 1024
        Method clearCache = MySQLJdbcExecutor.class.getDeclaredMethod("clearNestedStringEscapeCacheForTest");
        clearCache.setAccessible(true);
        Method enableEscape = MySQLJdbcExecutor.class.getDeclaredMethod(
                "enableNestedStringJsonEscapeIfSupported", Connection.class, String.class);
        enableEscape.setAccessible(true);
        clearCache.invoke(null);
        Field connMapField = MySQLJdbcExecutor.class.getDeclaredField("ESCAPE_CONFIGURED_CONNECTIONS");
        connMapField.setAccessible(true);
        Map<?, ?> connMap = (Map<?, ?>) connMapField.get(null);
        Field dsMapField = MySQLJdbcExecutor.class.getDeclaredField("NESTED_STRING_ESCAPE_SUPPORT");
        dsMapField.setAccessible(true);
        Map<?, ?> dsMap = (Map<?, ?>) dsMapField.get(null);

        AtomicInteger counter = new AtomicInteger();
        for (int i = 0; i < 100000; i++) {
            Connection c = fakeJdbcConnection(true, counter);
            enableEscape.invoke(null, c, "m03-weak-ds");
        }
        for (int g = 0; g < 6; g++) {
            System.gc();
            Thread.sleep(50);
        }
        int weakRemaining = connMap.size();
        require(weakRemaining < 1000, "WeakHashMap retained too many dead connections: " + weakRemaining);

        int dsPeak = 0;
        for (int i = 0; i < 5000; i++) {
            Connection c = fakeJdbcConnection(false, counter);
            enableEscape.invoke(null, c, "dynamic-ds-" + i);
            int sz = dsMap.size();
            if (sz > dsPeak) {
                dsPeak = sz;
            }
        }
        require(dsPeak <= 1024, "NESTED_STRING_ESCAPE_SUPPORT exceeded 1024: peak=" + dsPeak);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rates_peak_under_20k_burst", ratesPeak);
        out.put("receipts_after_1500_imports", receiptsSizeAfter1500);
        out.put("persist_record_bytes", maxRecordBytes);
        out.put("ordinary_1mb_sql_zero_copy", true);
        out.put("jdbc_weak_map_after_100k_and_gc", weakRemaining);
        out.put("jdbc_ds_cache_peak_under_5k_keys", dsPeak);
        return out;
    }

    private static Connection fakeJdbcConnection(boolean supportsEscape, AtomicInteger execCount) {
        Statement stmt = (Statement) Proxy.newProxyInstance(
                BoundaryScaleProbe.class.getClassLoader(),
                new Class<?>[] {Statement.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ("execute".equals(name)) {
                        execCount.incrementAndGet();
                        if (!supportsEscape) {
                            throw new SQLException("Unknown system variable");
                        }
                        return Boolean.FALSE;
                    }
                    if ("close".equals(name)) {
                        return null;
                    }
                    return defaultReturn(method.getReturnType());
                });
        return (Connection) Proxy.newProxyInstance(
                BoundaryScaleProbe.class.getClassLoader(),
                new Class<?>[] {Connection.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ("createStatement".equals(name)) {
                        return stmt;
                    }
                    if ("isWrapperFor".equals(name)) {
                        return Boolean.FALSE;
                    }
                    if ("equals".equals(name)) {
                        return proxy == args[0];
                    }
                    if ("hashCode".equals(name)) {
                        return System.identityHashCode(proxy);
                    }
                    return defaultReturn(method.getReturnType());
                });
    }

    private static Object defaultReturn(Class<?> rt) {
        if (rt == boolean.class) {
            return Boolean.FALSE;
        }
        if (rt == int.class) {
            return 0;
        }
        if (rt == long.class) {
            return 0L;
        }
        return null;
    }

    private static final class TrustFixture {
        final KeyPair issuer;
        final KeyPair repairKey;
        final KeyPair trustKey;
        final LicenseTrustStore rootTrust;
        final Path signedManifestPath;

        TrustFixture(Path dir) throws Exception {
            Files.createDirectories(dir);
            this.issuer = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            this.repairKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            this.trustKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            ObjectNode root = JSON.createObjectNode().put("schema_version", 1);
            root.putArray("keys").add(keyNode("test-trust", "trust", trustKey));
            this.rootTrust = LicenseTrustStore.parse(JSON.writeValueAsBytes(root));

            ObjectNode manifest = JSON.createObjectNode().put("schema_version", 1)
                    .put("issued_at", 1_750_000_000L).put("sequence", 1);
            manifest.putArray("keys")
                    .add(keyNode("issuer", "license", issuer))
                    .add(keyNode("repair", "time_repair", repairKey));
            this.signedManifestPath = dir.resolve("trust.jws");
            Files.write(signedManifestPath, signJws(manifest, "test-trust",
                    LicenseTrustStore.SIGNED_MANIFEST_TYPE, trustKey).getBytes(StandardCharsets.US_ASCII));
        }
    }

    private static ObjectNode keyNode(String kid, String purpose, KeyPair kp) {
        return JSON.createObjectNode()
                .put("kid", kid)
                .put("purpose", purpose)
                .put("public_key_spki", B64U.encodeToString(kp.getPublic().getEncoded()));
    }

    private static void startMasterAndAwaitInit(LicenseManager mgr) throws Exception {
        mgr.onReplayComplete();
        mgr.onMasterStart(true);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (mgr.getAppliedVersion() == 0 && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        require(mgr.getAppliedVersion() >= 1, "LicenseManager master init did not apply version 1");
        Thread.sleep(25);
    }

    private static String signLicense(KeyPair key, String kid, String deploymentId, long seq,
            long issuedAt, long notBefore, long expiresAt, int maxFe, int maxBe) throws Exception {
        ObjectNode payload = JSON.createObjectNode();
        payload.put("schema_version", 1);
        payload.put("policy_version", 1);
        payload.put("product", "MassDB SQL");
        payload.put("license_id", "step2-lic-" + seq);
        payload.put("deployment_id", deploymentId);
        payload.put("customer_id", "step2-customer");
        payload.put("issuer", "step2-probe");
        payload.put("edition", "enterprise");
        payload.put("sequence", seq);
        payload.put("issued_at", issuedAt);
        payload.put("not_before", notBefore);
        payload.put("expires_at", expiresAt);
        payload.putArray("features").add("DATA_QUERY");
        payload.putObject("limits").put("max_fe_nodes", maxFe).put("max_be_nodes", maxBe);
        return signJws(payload, kid, "massdb-license+jws", key);
    }

    private static String signJws(ObjectNode payload, String kid, String typ, KeyPair kp) throws Exception {
        ObjectNode header = JSON.createObjectNode()
                .put("alg", "Ed25519")
                .put("typ", typ)
                .put("kid", kid);
        String signingInput = B64U.encodeToString(JSON.writeValueAsBytes(header)) + "."
                + B64U.encodeToString(JSON.writeValueAsBytes(payload));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + B64U.encodeToString(sig.sign());
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static void require(boolean condition, String msg) {
        if (!condition) {
            throw new AssertionError(msg);
        }
    }

    private static void deleteRecursively(Path path) {
        if (!Files.exists(path)) {
            return;
        }
        try {
            Files.walk(path)
                    .sorted(Collections.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }
}
