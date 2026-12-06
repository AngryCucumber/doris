// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.jdbc;

import org.apache.doris.common.jni.vec.ColumnType;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Multi-threaded JDBC soak workload driver for MassDB SQL Step 4 (T3.2 + M01/M05/M06/M09/M10).
 *
 * Runs sustained point lookups (paced to target RPS) concurrently with multi-segment 3VL SEARCH(),
 * RFC 8259 nested ARRAY<ARRAY<STRING>> MySQLJdbcExecutor decoding, WeakHashMap short-connection
 * churn, and full-table aggregation Oracle checks, emitting per-window latency/error telemetry.
 */
public final class SoakWorkloadDriver {
    private static final int POINT_TABLE_ROWS = 20_000;
    private static final long EXPECTED_POINT_SUM = (long) POINT_TABLE_ROWS * (POINT_TABLE_ROWS + 1) / 2L;
    private static final long CHAOS_GRACE_MS = 5_000L;

    private static final List<List<String>> EXPECTED_NESTED = Arrays.asList(
            Arrays.asList("hello \"world\"", "slash\\path", "line1\nline2\ttab\u0001ctrl"),
            Arrays.asList("中文测试", "", null, "null")
    );

    private static final class WindowBucket {
        final List<Double> pointLatMs = new ArrayList<>(4096);
        final List<Double> analyticLatMs = new ArrayList<>(1024);
        long pointOk;
        long pointSteadyErr;
        long pointChaosErr;
        long pointNonChaosGt5s;
        long analyticOk;
        long analyticSteadyErr;
        long analyticChaosErr;
        long analyticNonChaosGt5s;
        long searchOracleOk;
        long jdbcNestedOk;
        long aggOracleOk;
        long shortConnChurnOk;
        long oracleMismatches;
        boolean sawChaos;
    }

    private static final Object BUCKET_LOCK = new Object();
    private static WindowBucket currentBucket = new WindowBucket();
    private static final AtomicLong LAST_CHAOS_SEEN_MS = new AtomicLong(0L);
    private static final AtomicLong TOTAL_POINT_OK = new AtomicLong(0L);
    private static final AtomicLong TOTAL_POINT_STEADY_ERR = new AtomicLong(0L);
    private static final AtomicLong TOTAL_POINT_CHAOS_ERR = new AtomicLong(0L);
    private static final AtomicLong TOTAL_POINT_NON_CHAOS_GT5S = new AtomicLong(0L);
    private static final AtomicLong TOTAL_ANALYTIC_OK = new AtomicLong(0L);
    private static final AtomicLong TOTAL_ANALYTIC_STEADY_ERR = new AtomicLong(0L);
    private static final AtomicLong TOTAL_ANALYTIC_CHAOS_ERR = new AtomicLong(0L);
    private static final AtomicLong TOTAL_ANALYTIC_NON_CHAOS_GT5S = new AtomicLong(0L);
    private static final AtomicLong TOTAL_SEARCH_ORACLE_OK = new AtomicLong(0L);
    private static final AtomicLong TOTAL_JDBC_NESTED_OK = new AtomicLong(0L);
    private static final AtomicLong TOTAL_AGG_ORACLE_OK = new AtomicLong(0L);
    private static final AtomicLong TOTAL_SHORT_CONN_CHURN_OK = new AtomicLong(0L);
    private static final AtomicLong TOTAL_ORACLE_MISMATCHES = new AtomicLong(0L);
    private static final AtomicLong SAMPLE_ORACLE_LOGGED = new AtomicLong(0L);

    public static void main(String[] args) throws Exception {
        String endpointsArg = null;
        String db = "soak_db";
        int pointThreads = 12;
        int analyticThreads = 10;
        double targetPointRps = 300.0;
        int windowSec = 60;
        String outDirPath = null;
        String stopFilePath = null;
        String chaosFlagPath = null;
        int queryTimeoutSec = 0;
        long[] searchExpected = new long[]{400L, 600L, 400L, 200L};

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--fe-endpoints":
                    endpointsArg = args[++i];
                    break;
                case "--db":
                    db = args[++i];
                    break;
                case "--point-threads":
                    pointThreads = Integer.parseInt(args[++i]);
                    break;
                case "--analytic-threads":
                    analyticThreads = Integer.parseInt(args[++i]);
                    break;
                case "--target-point-rps":
                    targetPointRps = Double.parseDouble(args[++i]);
                    break;
                case "--window-sec":
                    windowSec = Integer.parseInt(args[++i]);
                    break;
                case "--out-dir":
                    outDirPath = args[++i];
                    break;
                case "--stop-file":
                    stopFilePath = args[++i];
                    break;
                case "--chaos-flag":
                    chaosFlagPath = args[++i];
                    break;
                case "--query-timeout-sec":
                    queryTimeoutSec = Integer.parseInt(args[++i]);
                    break;
                case "--search-expected":
                    String[] parts = args[++i].split(",");
                    searchExpected = new long[parts.length];
                    for (int j = 0; j < parts.length; j++) {
                        searchExpected[j] = Long.parseLong(parts[j].trim());
                    }
                    break;
                default:
                    throw new IllegalArgumentException("Unknown argument: " + args[i]);
            }
        }
        if (endpointsArg == null || outDirPath == null || stopFilePath == null || chaosFlagPath == null) {
            throw new IllegalArgumentException("Missing required arguments");
        }

        final String[] endpoints = endpointsArg.split(",");
        final File outDir = new File(outDirPath);
        if (!outDir.exists() && !outDir.mkdirs()) {
            throw new IllegalStateException("Failed to create out-dir: " + outDir);
        }
        final File stopFile = new File(stopFilePath);
        final File chaosFlag = new File(chaosFlagPath);
        final File windowsFile = new File(outDir, "workload-windows.jsonl");
        final File summaryFile = new File(outDir, "workload-summary.json");
        final String database = db;
        final int sessionQueryTimeoutSec = queryTimeoutSec;
        final long[] expectedSearchCounts = searchExpected;
        final double perThreadRps = Math.max(1.0, targetPointRps / Math.max(1, pointThreads));
        final long perThreadIntervalNanos = (long) (1_000_000_000.0 / perThreadRps);

        final ColumnType nestedElemType = new ColumnType("outer_arr", ColumnType.Type.ARRAY);
        nestedElemType.setChildTypes(Collections.singletonList(new ColumnType("inner_str", ColumnType.Type.STRING)));

        final AtomicBoolean running = new AtomicBoolean(true);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> running.set(false)));

        List<Thread> workers = new ArrayList<>();
        for (int t = 0; t < pointThreads; t++) {
            final int tid = t;
            Thread th = new Thread(() -> runPointWorker(
                    tid, endpoints, database, perThreadIntervalNanos, sessionQueryTimeoutSec, running, stopFile, chaosFlag),
                    "soak-point-" + tid);
            th.setDaemon(true);
            th.start();
            workers.add(th);
        }
        for (int t = 0; t < analyticThreads; t++) {
            final int tid = t;
            Thread th = new Thread(() -> runAnalyticWorker(
                    tid, endpoints, database, nestedElemType, expectedSearchCounts, sessionQueryTimeoutSec, running, stopFile, chaosFlag),
                    "soak-analytic-" + tid);
            th.setDaemon(true);
            th.start();
            workers.add(th);
        }

        long startEpochMs = System.currentTimeMillis();
        long windowIdx = 0L;
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(windowsFile, false), StandardCharsets.UTF_8))) {
            while (running.get() && !stopFile.exists()) {
                long sleepEnd = System.nanoTime() + (long) windowSec * 1_000_000_000L;
                while (running.get() && !stopFile.exists() && System.nanoTime() < sleepEnd) {
                    if (chaosFlag.exists()) {
                        LAST_CHAOS_SEEN_MS.set(System.currentTimeMillis());
                        synchronized (BUCKET_LOCK) {
                            currentBucket.sawChaos = true;
                        }
                    }
                    Thread.sleep(250L);
                }
                WindowBucket flushed;
                synchronized (BUCKET_LOCK) {
                    flushed = currentBucket;
                    currentBucket = new WindowBucket();
                }
                windowIdx++;
                writeWindowLine(writer, flushed, windowIdx, windowSec);
            }
        }

        running.set(false);
        for (Thread th : workers) {
            th.join(10_000L);
        }

        // Flush any remaining partial window stats if non-empty
        WindowBucket tail;
        synchronized (BUCKET_LOCK) {
            tail = currentBucket;
            currentBucket = new WindowBucket();
        }
        if (tail.pointOk > 0 || tail.analyticOk > 0 || tail.pointSteadyErr > 0 || tail.analyticSteadyErr > 0) {
            try (BufferedWriter writer = new BufferedWriter(
                    new OutputStreamWriter(new FileOutputStream(windowsFile, true), StandardCharsets.UTF_8))) {
                windowIdx++;
                writeWindowLine(writer, tail, windowIdx, Math.max(1, windowSec));
            }
        }

        long endEpochMs = System.currentTimeMillis();
        double elapsedSec = Math.max(0.001, (endEpochMs - startEpochMs) / 1000.0);
        String summaryJson = String.format(
                Locale.ROOT,
                "{\n"
                        + "  \"started_epoch_ms\": %d,\n"
                        + "  \"finished_epoch_ms\": %d,\n"
                        + "  \"elapsed_seconds\": %.2f,\n"
                        + "  \"window_count\": %d,\n"
                        + "  \"point_ok\": %d,\n"
                        + "  \"point_avg_rps\": %.2f,\n"
                        + "  \"point_steady_err\": %d,\n"
                        + "  \"point_chaos_err\": %d,\n"
                        + "  \"point_non_chaos_gt5s\": %d,\n"
                        + "  \"analytic_ok\": %d,\n"
                        + "  \"analytic_steady_err\": %d,\n"
                        + "  \"analytic_chaos_err\": %d,\n"
                        + "  \"analytic_non_chaos_gt5s\": %d,\n"
                        + "  \"search_oracle_ok\": %d,\n"
                        + "  \"jdbc_nested_ok\": %d,\n"
                        + "  \"agg_oracle_ok\": %d,\n"
                        + "  \"short_conn_churn_ok\": %d,\n"
                        + "  \"oracle_mismatches\": %d\n"
                        + "}\n",
                startEpochMs,
                endEpochMs,
                elapsedSec,
                windowIdx,
                TOTAL_POINT_OK.get(),
                TOTAL_POINT_OK.get() / elapsedSec,
                TOTAL_POINT_STEADY_ERR.get(),
                TOTAL_POINT_CHAOS_ERR.get(),
                TOTAL_POINT_NON_CHAOS_GT5S.get(),
                TOTAL_ANALYTIC_OK.get(),
                TOTAL_ANALYTIC_STEADY_ERR.get(),
                TOTAL_ANALYTIC_CHAOS_ERR.get(),
                TOTAL_ANALYTIC_NON_CHAOS_GT5S.get(),
                TOTAL_SEARCH_ORACLE_OK.get(),
                TOTAL_JDBC_NESTED_OK.get(),
                TOTAL_AGG_ORACLE_OK.get(),
                TOTAL_SHORT_CONN_CHURN_OK.get(),
                TOTAL_ORACLE_MISMATCHES.get()
        );
        try (FileOutputStream fos = new FileOutputStream(summaryFile, false)) {
            fos.write(summaryJson.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static boolean isChaosActive(File chaosFlag) {
        if (chaosFlag.exists()) {
            LAST_CHAOS_SEEN_MS.set(System.currentTimeMillis());
            return true;
        }
        return (System.currentTimeMillis() - LAST_CHAOS_SEEN_MS.get()) <= CHAOS_GRACE_MS;
    }

    private static Connection openConn(String endpoint, String db, int queryTimeoutSec) throws SQLException {
        String url = "jdbc:mysql://" + endpoint + "/" + db
                + "?useSSL=false&allowPublicKeyRetrieval=true&useUnicode=true&characterEncoding=UTF-8"
                + "&connectTimeout=5000&socketTimeout=15000";
        Connection conn = DriverManager.getConnection(url, "root", "");
        if (queryTimeoutSec > 0) {
            try (Statement st = conn.createStatement()) {
                st.execute("SET SESSION query_timeout = " + queryTimeoutSec);
            }
        }
        return conn;
    }

    private static void closeQuietly(AutoCloseable c) {
        if (c != null) {
            try {
                c.close();
            } catch (Exception ignored) {
                // Ignore cleanup error
            }
        }
    }

    private static void runPointWorker(
            int tid,
            String[] endpoints,
            String db,
            long intervalNanos,
            int queryTimeoutSec,
            AtomicBoolean running,
            File stopFile,
            File chaosFlag) {
        int epIdx = tid % endpoints.length;
        Connection conn = null;
        PreparedStatement ps = null;
        long nextTick = System.nanoTime() + (long) tid * (intervalNanos / 12L + 1L);
        try {
            while (running.get() && !stopFile.exists()) {
                long now = System.nanoTime();
                if (now < nextTick) {
                    long waitMs = (nextTick - now) / 1_000_000L;
                    if (waitMs > 0) {
                        try {
                            Thread.sleep(Math.min(waitMs, 50L));
                        } catch (InterruptedException ie) {
                            break;
                        }
                        continue;
                    }
                }
                nextTick = Math.max(nextTick + intervalNanos, System.nanoTime());

                boolean chaosBefore = isChaosActive(chaosFlag);
                long qStart = System.nanoTime();
                try {
                    if (conn == null || conn.isClosed()) {
                        closeQuietly(ps);
                        closeQuietly(conn);
                        ps = null;
                        conn = openConn(endpoints[epIdx % endpoints.length], db, queryTimeoutSec);
                        ps = conn.prepareStatement("SELECT v FROM t_point WHERE k = ?");
                    }
                    int key = ThreadLocalRandom.current().nextInt(1, POINT_TABLE_ROWS + 1);
                    ps.setInt(1, key);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (!rs.next() || !("val_" + key).equals(rs.getString(1))) {
                            recordOracleMismatch("point_lookup k=" + key);
                        }
                    }
                    double latMs = (System.nanoTime() - qStart) / 1_000_000.0;
                    boolean chaosNow = chaosBefore || isChaosActive(chaosFlag);
                    TOTAL_POINT_OK.incrementAndGet();
                    synchronized (BUCKET_LOCK) {
                        currentBucket.pointOk++;
                        currentBucket.pointLatMs.add(latMs);
                        if (chaosNow) {
                            currentBucket.sawChaos = true;
                        } else if (latMs > 5_000.0) {
                            currentBucket.pointNonChaosGt5s++;
                            TOTAL_POINT_NON_CHAOS_GT5S.incrementAndGet();
                        }
                    }
                } catch (SQLException ex) {
                    boolean chaosNow = chaosBefore || isChaosActive(chaosFlag);
                    closeQuietly(ps);
                    closeQuietly(conn);
                    ps = null;
                    conn = null;
                    epIdx++;
                    synchronized (BUCKET_LOCK) {
                        if (chaosNow) {
                            currentBucket.sawChaos = true;
                            currentBucket.pointChaosErr++;
                            TOTAL_POINT_CHAOS_ERR.incrementAndGet();
                        } else {
                            currentBucket.pointSteadyErr++;
                            TOTAL_POINT_STEADY_ERR.incrementAndGet();
                        }
                    }
                    try {
                        Thread.sleep(200L);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        } finally {
            closeQuietly(ps);
            closeQuietly(conn);
        }
    }

    private static void runAnalyticWorker(
            int tid,
            String[] endpoints,
            String db,
            ColumnType nestedElemType,
            long[] expectedSearchCounts,
            int queryTimeoutSec,
            AtomicBoolean running,
            File stopFile,
            File chaosFlag) {
        final String[] searchQueries = new String[]{
                "SELECT count(*) FROM t_search WHERE SEARCH('a:alpha AND b:beta')",
                "SELECT count(*) FROM t_search WHERE SEARCH('a:alpha OR b:beta')",
                "SELECT count(*) FROM t_search WHERE SEARCH('NOT a:alpha')",
                "SELECT count(*) FROM t_search WHERE SEARCH('a:alpha AND NOT b:beta')"
        };
        int epIdx = tid % endpoints.length;
        Connection conn = null;
        String connUrl = null;
        long iter = 0L;
        try {
            while (running.get() && !stopFile.exists()) {
                boolean chaosBefore = isChaosActive(chaosFlag);
                long qStart = System.nanoTime();
                try {
                    if (conn == null || conn.isClosed()) {
                        closeQuietly(conn);
                        String ep = endpoints[epIdx % endpoints.length];
                        connUrl = "jdbc:mysql://" + ep + "/" + db
                                + "?useSSL=false&allowPublicKeyRetrieval=true&useUnicode=true&characterEncoding=UTF-8"
                                + "&connectTimeout=5000&socketTimeout=15000";
                        conn = DriverManager.getConnection(connUrl, "root", "");
                        if (queryTimeoutSec > 0) {
                            try (Statement qst = conn.createStatement()) {
                                qst.execute("SET SESSION query_timeout = " + queryTimeoutSec);
                            }
                        }
                    }
                    int mode = (int) (iter % 4L);
                    if (mode == 0 || mode == 1) {
                        int qIdx = (int) ((iter + tid) % searchQueries.length);
                        try (Statement st = conn.createStatement();
                             ResultSet rs = st.executeQuery(searchQueries[qIdx])) {
                            long got = rs.next() ? rs.getLong(1) : -1L;
                            if (got != expectedSearchCounts[qIdx]) {
                                recordOracleMismatch("search[" + qIdx + "] expected="
                                        + expectedSearchCounts[qIdx] + " got=" + got);
                            } else {
                                TOTAL_SEARCH_ORACLE_OK.incrementAndGet();
                                synchronized (BUCKET_LOCK) {
                                    currentBucket.searchOracleOk++;
                                }
                            }
                        }
                    } else if (mode == 2) {
                        boolean shortConn = (iter % 28L == 2L);
                        Connection target = conn;
                        String targetUrl = connUrl;
                        String dsKey = "soak-nested-" + endpoints[epIdx % endpoints.length];
                        if (shortConn) {
                            target = openConn(endpoints[epIdx % endpoints.length], db, queryTimeoutSec);
                        }
                        try {
                            boolean enabled = MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(
                                    target, dsKey, targetUrl);
                            if (!enabled) {
                                recordOracleMismatch("nested_escape_enable_returned_false");
                            }
                            try (Statement st = target.createStatement();
                                 ResultSet rs = st.executeQuery("SELECT nested_arr FROM t_nested WHERE id = 1")) {
                                if (!rs.next()) {
                                    recordOracleMismatch("nested_row_missing");
                                } else {
                                    String raw = rs.getString(1);
                                    Object decoded = MySQLJdbcExecutor.decodeArrayText(raw, nestedElemType);
                                    if (!EXPECTED_NESTED.equals(decoded)) {
                                        recordOracleMismatch("nested_decode_mismatch raw=" + raw);
                                    } else {
                                        TOTAL_JDBC_NESTED_OK.incrementAndGet();
                                        synchronized (BUCKET_LOCK) {
                                            currentBucket.jdbcNestedOk++;
                                        }
                                        if (shortConn) {
                                            TOTAL_SHORT_CONN_CHURN_OK.incrementAndGet();
                                            synchronized (BUCKET_LOCK) {
                                                currentBucket.shortConnChurnOk++;
                                            }
                                        }
                                    }
                                }
                            }
                        } finally {
                            if (shortConn) {
                                closeQuietly(target);
                            }
                        }
                    } else {
                        try (Statement st = conn.createStatement();
                             ResultSet rs = st.executeQuery("SELECT count(*), sum(k) FROM t_point")) {
                            if (!rs.next() || rs.getLong(1) != POINT_TABLE_ROWS
                                    || rs.getLong(2) != EXPECTED_POINT_SUM) {
                                recordOracleMismatch("agg_point_mismatch");
                            } else {
                                TOTAL_AGG_ORACLE_OK.incrementAndGet();
                                synchronized (BUCKET_LOCK) {
                                    currentBucket.aggOracleOk++;
                                }
                            }
                        }
                    }

                    double latMs = (System.nanoTime() - qStart) / 1_000_000.0;
                    boolean chaosNow = chaosBefore || isChaosActive(chaosFlag);
                    TOTAL_ANALYTIC_OK.incrementAndGet();
                    synchronized (BUCKET_LOCK) {
                        currentBucket.analyticOk++;
                        currentBucket.analyticLatMs.add(latMs);
                        if (chaosNow) {
                            currentBucket.sawChaos = true;
                        } else if (latMs > 5_000.0) {
                            currentBucket.analyticNonChaosGt5s++;
                            TOTAL_ANALYTIC_NON_CHAOS_GT5S.incrementAndGet();
                        }
                    }
                    iter++;
                    try {
                        Thread.sleep(60L);
                    } catch (InterruptedException ie) {
                        break;
                    }
                } catch (SQLException ex) {
                    boolean chaosNow = chaosBefore || isChaosActive(chaosFlag);
                    closeQuietly(conn);
                    conn = null;
                    epIdx++;
                    synchronized (BUCKET_LOCK) {
                        if (chaosNow) {
                            currentBucket.sawChaos = true;
                            currentBucket.analyticChaosErr++;
                            TOTAL_ANALYTIC_CHAOS_ERR.incrementAndGet();
                        } else {
                            currentBucket.analyticSteadyErr++;
                            TOTAL_ANALYTIC_STEADY_ERR.incrementAndGet();
                        }
                    }
                    try {
                        Thread.sleep(300L);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        } finally {
            closeQuietly(conn);
        }
    }

    private static void recordOracleMismatch(String detail) {
        TOTAL_ORACLE_MISMATCHES.incrementAndGet();
        synchronized (BUCKET_LOCK) {
            currentBucket.oracleMismatches++;
        }
        if (SAMPLE_ORACLE_LOGGED.incrementAndGet() <= 10L) {
            System.err.println("[ORACLE_MISMATCH] " + detail);
        }
    }

    private static double percentile(List<Double> values, double pct) {
        if (values.isEmpty()) {
            return 0.0;
        }
        Collections.sort(values);
        int idx = (int) Math.ceil((pct / 100.0) * values.size()) - 1;
        idx = Math.max(0, Math.min(values.size() - 1, idx));
        return values.get(idx);
    }

    private static void writeWindowLine(
            BufferedWriter writer, WindowBucket b, long windowIdx, int windowSec) throws Exception {
        double p50 = percentile(b.pointLatMs, 50.0);
        double p95 = percentile(b.pointLatMs, 95.0);
        double p99 = percentile(b.pointLatMs, 99.0);
        double pMax = b.pointLatMs.isEmpty() ? 0.0 : b.pointLatMs.get(b.pointLatMs.size() - 1);
        double a95 = percentile(b.analyticLatMs, 95.0);
        double a99 = percentile(b.analyticLatMs, 99.0);
        double rps = b.pointOk / Math.max(1.0, (double) windowSec);

        String line = String.format(
                Locale.ROOT,
                "{\"ts\":%.3f,\"window\":%d,\"chaos_active\":%s,"
                        + "\"point_ok\":%d,\"point_rps\":%.2f,\"point_steady_err\":%d,\"point_chaos_err\":%d,"
                        + "\"point_p50_ms\":%.3f,\"point_p95_ms\":%.3f,\"point_p99_ms\":%.3f,\"point_max_ms\":%.3f,"
                        + "\"point_non_chaos_gt5s\":%d,"
                        + "\"analytic_ok\":%d,\"analytic_steady_err\":%d,\"analytic_chaos_err\":%d,"
                        + "\"analytic_p95_ms\":%.3f,\"analytic_p99_ms\":%.3f,\"analytic_non_chaos_gt5s\":%d,"
                        + "\"search_oracle_ok\":%d,\"jdbc_nested_ok\":%d,\"agg_oracle_ok\":%d,"
                        + "\"short_conn_churn_ok\":%d,\"oracle_mismatches\":%d}\n",
                System.currentTimeMillis() / 1000.0,
                windowIdx,
                b.sawChaos ? "true" : "false",
                b.pointOk,
                rps,
                b.pointSteadyErr,
                b.pointChaosErr,
                p50,
                p95,
                p99,
                pMax,
                b.pointNonChaosGt5s,
                b.analyticOk,
                b.analyticSteadyErr,
                b.analyticChaosErr,
                a95,
                a99,
                b.analyticNonChaosGt5s,
                b.searchOracleOk,
                b.jdbcNestedOk,
                b.aggOracleOk,
                b.shortConnChurnOk,
                b.oracleMismatches
        );
        writer.write(line);
        writer.flush();
    }
}
