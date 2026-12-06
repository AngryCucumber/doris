// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.jdbc;

import org.apache.doris.common.jni.vec.ColumnType;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * T3.1 single-machine alternating A/A and A/B benchmark driver.
 *
 * Supports two modes:
 *   --mode proof : Captures anti-cheat execution path proofs for LP001 (SHORT-CIRCUIT),
 *                  LP002 (ServerPreparedStatement), LP003 (PhysicalSqlCache + Is Cached: Yes),
 *                  LP004 (CacheSourceOperator HitCache: 1 + Is Cached: No), LP_NESTED_JDBC
 *                  (MySQLJdbcExecutor decode path + control-char Oracle), and LP_SEARCH
 *                  (11-segment SEARCH() + 3VL NOT+NULL Oracle).
 *   --mode run   : Runs full warmup across all workloads, then isolated timed measurement slices
 *                  with exact primitive nanosecond latency histograms, 100% Oracle verification,
 *                  and per-workload /proc/<pid>/stat FE & BE CPU utilization accounting.
 */
public final class AbBenchmarkDriver {
    private static final int POINT_ROWS = 100_000;
    private static final long CACHE_EXPECTED_SUM = 5_000_050_000L; // sum(1..100000)
    private static final int CACHE_EXPECTED_GROUPS = 1024;
    private static final int NESTED_ROWS = 200;
    private static final int NESTED_BATCH = 10;
    private static final long SEARCH_APPLES_TO_APPLES_EXPECTED = 400L;
    private static final long SEARCH_3VL_NOT_NULL_EXPECTED = 200L;

    private static final String[] WORKLOAD_ORDER = new String[] {
            "LP001", "LP002", "LP003", "LP004", "LP_NESTED_JDBC", "LP_SEARCH"
    };

    private static final Pattern HIT_CACHE_POSITIVE = Pattern.compile("HitCache:\\s*[1-9]\\d*");

    private static final List<List<String>> EXPECTED_CTRL_NESTED = Arrays.asList(
            Arrays.asList("hello \"world\"", "slash\\path", "line1\nline2\ttab\u0001ctrl"),
            Arrays.asList("中文测试", "", null, "null")
    );

    private static final class PrimitiveLongList {
        private long[] data;
        private int size;

        PrimitiveLongList(int initialCapacity) {
            this.data = new long[Math.max(64, initialCapacity)];
            this.size = 0;
        }

        void add(long value) {
            if (size == data.length) {
                data = Arrays.copyOf(data, data.length * 2);
            }
            data[size++] = value;
        }

        int size() {
            return size;
        }

        void copyInto(long[] dst, int offset) {
            System.arraycopy(data, 0, dst, offset, size);
        }
    }

    private static final class ArrayDecoderBridge {
        final String implName;
        private final Object receiver;
        private final Method method;

        private ArrayDecoderBridge(String implName, Object receiver, Method method) {
            this.implName = implName;
            this.receiver = receiver;
            this.method = method;
        }

        static ArrayDecoderBridge create() throws Exception {
            Class<?> cls = MySQLJdbcExecutor.class;
            try {
                Method decode = cls.getDeclaredMethod("decodeArrayText", Object.class, ColumnType.class);
                decode.setAccessible(true);
                return new ArrayDecoderBridge("massdb_streaming_decodeArrayText", null, decode);
            } catch (NoSuchMethodException ignored) {
                // Upstream Doris 4.0.5 uses private instance method convertArray(Object, ColumnType).
            }
            Method convert = cls.getDeclaredMethod("convertArray", Object.class, ColumnType.class);
            convert.setAccessible(true);
            Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
            Field theUnsafe = unsafeClass.getDeclaredField("theUnsafe");
            theUnsafe.setAccessible(true);
            Object unsafe = theUnsafe.get(null);
            Method allocateInstance = unsafeClass.getMethod("allocateInstance", Class.class);
            Object instance = allocateInstance.invoke(unsafe, cls);
            return new ArrayDecoderBridge("upstream_gson_convertArray", instance, convert);
        }

        Object decode(String rawJson, ColumnType elementType) throws Exception {
            return method.invoke(receiver, rawJson, elementType);
        }
    }

    private static final class WorkerOutcome {
        final PrimitiveLongList latenciesNanos = new PrimitiveLongList(16384);
        long okCount;
        long errorCount;
        long oracleMismatches;
        String firstError;
    }

    private static final class SliceResult {
        String workload;
        int threads;
        double wallSec;
        long okCount;
        long errorCount;
        long oracleMismatches;
        double qps;
        double meanMs;
        double p50Ms;
        double p95Ms;
        double p99Ms;
        double p999Ms;
        double maxMs;
        double feCpuSec;
        double beCpuSec;
        double feCpuCores;
        double beCpuCores;
        double feCpuMsPerKq;
        double beCpuMsPerKq;
        String firstError;
    }

    public static void main(String[] args) throws Exception {
        String mode = "run";
        String armLabel = "unknown";
        String feHost = "127.0.0.1";
        int fePort = 9030;
        int feHttpPort = 8030;
        String db = "ab_bench_db";
        int threads = 16;
        int warmupPerWorkloadSec = 20;
        int measurePerWorkloadSec = 50;
        int settleSec = 2;
        int fePid = -1;
        int bePid = -1;
        long clkTck = 100L;
        boolean enableNestedEscape = false;
        String outJsonPath = null;
        String artifactsDirPath = null;
        String workloadsArg = null;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--mode":
                    mode = args[++i];
                    break;
                case "--arm-label":
                    armLabel = args[++i];
                    break;
                case "--fe-host":
                    feHost = args[++i];
                    break;
                case "--fe-port":
                    fePort = Integer.parseInt(args[++i]);
                    break;
                case "--fe-http-port":
                    feHttpPort = Integer.parseInt(args[++i]);
                    break;
                case "--db":
                    db = args[++i];
                    break;
                case "--threads":
                    threads = Integer.parseInt(args[++i]);
                    break;
                case "--warmup-per-workload-sec":
                    warmupPerWorkloadSec = Integer.parseInt(args[++i]);
                    break;
                case "--measure-per-workload-sec":
                    measurePerWorkloadSec = Integer.parseInt(args[++i]);
                    break;
                case "--settle-sec":
                    settleSec = Integer.parseInt(args[++i]);
                    break;
                case "--fe-pid":
                    fePid = Integer.parseInt(args[++i]);
                    break;
                case "--be-pid":
                    bePid = Integer.parseInt(args[++i]);
                    break;
                case "--clk-tck":
                    clkTck = Long.parseLong(args[++i]);
                    break;
                case "--enable-nested-escape":
                    enableNestedEscape = Boolean.parseBoolean(args[++i]);
                    break;
                case "--out-json":
                    outJsonPath = args[++i];
                    break;
                case "--artifacts-dir":
                    artifactsDirPath = args[++i];
                    break;
                case "--workloads":
                    workloadsArg = args[++i];
                    break;
                default:
                    throw new IllegalArgumentException("Unknown argument: " + args[i]);
            }
        }
        if (outJsonPath == null) {
            throw new IllegalArgumentException("--out-json is required");
        }

        String[] selectedWorkloads = workloadsArg == null || workloadsArg.trim().isEmpty()
                ? WORKLOAD_ORDER
                : Arrays.stream(workloadsArg.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toArray(String[]::new);

        ArrayDecoderBridge decoder = ArrayDecoderBridge.create();
        ColumnType nestedElemType = buildNestedElementType();

        if ("proof".equalsIgnoreCase(mode)) {
            File artDir = artifactsDirPath != null
                    ? new File(artifactsDirPath)
                    : new File(new File(outJsonPath).getParentFile(), "proof-artifacts");
            if (!artDir.exists() && !artDir.mkdirs()) {
                throw new IllegalStateException("Failed to create artifacts dir: " + artDir);
            }
            String json = runProofMode(armLabel, feHost, fePort, feHttpPort, db,
                    enableNestedEscape, decoder, nestedElemType, artDir);
            writeUtf8(new File(outJsonPath), json);
            return;
        }

        if ("run".equalsIgnoreCase(mode)) {
            String json = runBenchmarkMode(
                    armLabel, feHost, fePort, db, selectedWorkloads, threads,
                    warmupPerWorkloadSec, measurePerWorkloadSec, settleSec,
                    fePid, bePid, clkTck, enableNestedEscape, decoder, nestedElemType);
            writeUtf8(new File(outJsonPath), json);
            return;
        }

        throw new IllegalArgumentException("Unsupported --mode: " + mode);
    }

    private static ColumnType buildNestedElementType() {
        // Element type of ARRAY<ARRAY<STRING>> is ARRAY<STRING>.
        ColumnType elemType = new ColumnType("inner_arr", ColumnType.Type.ARRAY);
        elemType.setChildTypes(Collections.singletonList(new ColumnType("inner_str", ColumnType.Type.STRING)));
        return elemType;
    }

    private static Connection openConn(String feHost, int fePort, String db, boolean serverPrep)
            throws SQLException {
        StringBuilder sb = new StringBuilder();
        sb.append("jdbc:mysql://").append(feHost).append(":").append(fePort).append("/").append(db)
                .append("?useSSL=false&allowPublicKeyRetrieval=true&useUnicode=true&characterEncoding=UTF-8")
                .append("&connectTimeout=5000&socketTimeout=30000");
        if (serverPrep) {
            sb.append("&useServerPrepStmts=true&cachePrepStmts=true&prepStmtCacheSize=64&prepStmtCacheSqlLimit=2048");
        } else {
            sb.append("&useServerPrepStmts=false");
        }
        return DriverManager.getConnection(sb.toString(), "root", "");
    }

    private static void execSet(Connection conn, String sql) throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute(sql);
        }
    }

    private static void configureSession(Connection conn, String workload, boolean enableNestedEscape)
            throws SQLException {
        execSet(conn, "SET enable_profile = false");
        switch (workload) {
            case "LP001":
            case "LP002":
                execSet(conn, "SET enable_short_circuit_query = true");
                execSet(conn, "SET enable_sql_cache = false");
                execSet(conn, "SET enable_query_cache = false");
                break;
            case "LP003":
                execSet(conn, "SET enable_sql_cache = true");
                execSet(conn, "SET enable_query_cache = false");
                break;
            case "LP004":
                execSet(conn, "SET enable_sql_cache = false");
                execSet(conn, "SET enable_query_cache = true");
                execSet(conn, "SET query_cache_force_refresh = false");
                break;
            case "LP_NESTED_JDBC":
                execSet(conn, "SET enable_sql_cache = false");
                execSet(conn, "SET enable_query_cache = false");
                if (enableNestedEscape) {
                    execSet(conn, "SET enable_mysql_nested_string_json_escape = true");
                }
                break;
            case "LP_SEARCH":
                execSet(conn, "SET enable_sql_cache = false");
                execSet(conn, "SET enable_query_cache = false");
                break;
            default:
                throw new IllegalArgumentException("Unknown workload: " + workload);
        }
    }

    private static String fetchSingleText(Connection conn, String sql) throws SQLException {
        StringBuilder out = new StringBuilder();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            int cols = rs.getMetaData().getColumnCount();
            while (rs.next()) {
                for (int c = 1; c <= cols; c++) {
                    if (c > 1) {
                        out.append('\t');
                    }
                    String val = rs.getString(c);
                    out.append(val == null ? "NULL" : val);
                }
                out.append('\n');
            }
        }
        return out.toString();
    }

    private static String fetchProfileText(
            String feHost, int feHttpPort, String queryId, String requiredMarker, long timeoutMs)
            throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        String auth = Base64.getEncoder().encodeToString("root:".getBytes(StandardCharsets.UTF_8));
        String lastBody = "";
        while (System.currentTimeMillis() < deadline) {
            URL url = new URL("http://" + feHost + ":" + feHttpPort + "/api/profile/text?query_id=" + queryId);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection(java.net.Proxy.NO_PROXY);
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("Authorization", "Basic " + auth);
            int code = conn.getResponseCode();
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            StringBuilder sb = new StringBuilder();
            if (is != null) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        sb.append(line).append('\n');
                    }
                }
            }
            conn.disconnect();
            lastBody = sb.toString();
            if (code == 200
                    && !lastBody.contains("not found")
                    && (requiredMarker == null || lastBody.contains(requiredMarker))) {
                return lastBody;
            }
            Thread.sleep(200L);
        }
        return lastBody;
    }

    private static String runProofMode(
            String armLabel,
            String feHost,
            int fePort,
            int feHttpPort,
            String db,
            boolean enableNestedEscape,
            ArrayDecoderBridge decoder,
            ColumnType nestedElemType,
            File artDir) throws Exception {
        // LP001 proof
        String showCreatePoint;
        String lp001Explain;
        boolean lp001OracleOk = false;
        try (Connection conn = openConn(feHost, fePort, db, false)) {
            configureSession(conn, "LP001", enableNestedEscape);
            showCreatePoint = fetchSingleText(conn, "SHOW CREATE TABLE t_point_sc");
            lp001Explain = fetchSingleText(conn, "EXPLAIN SELECT k, v, payload FROM t_point_sc WHERE k = 42");
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT k, v, payload FROM t_point_sc WHERE k = 42")) {
                if (rs.next()) {
                    lp001OracleOk = rs.getInt(1) == 42
                            && rs.getLong(2) == 42L * 7L
                            && "row_42".equals(rs.getString(3))
                            && !rs.next();
                }
            }
        }
        writeUtf8(new File(artDir, "lp001_show_create.txt"), showCreatePoint);
        writeUtf8(new File(artDir, "lp001_explain.txt"), lp001Explain);
        boolean lp001PropsOk = showCreatePoint.contains("\"enable_unique_key_merge_on_write\" = \"true\"")
                && showCreatePoint.contains("\"store_row_column\" = \"true\"")
                && showCreatePoint.contains("\"light_schema_change\" = \"true\"");
        boolean lp001ShortCircuitOk = lp001Explain.contains("SHORT-CIRCUIT");
        boolean lp001Passed = lp001PropsOk && lp001ShortCircuitOk && lp001OracleOk;

        // LP002 proof (binary ServerPreparedStatement reusing same PreparedStatement across 42, 43, 44)
        String psClassName = "";
        boolean lp002OracleOk = true;
        try (Connection conn = openConn(feHost, fePort, db, true)) {
            configureSession(conn, "LP002", enableNestedEscape);
            try (PreparedStatement ps = conn.prepareStatement("SELECT k, v, payload FROM t_point_sc WHERE k = ?")) {
                psClassName = ps.getClass().getName();
                for (int k : new int[] {42, 43, 44}) {
                    ps.setInt(1, k);
                    try (ResultSet rs = ps.executeQuery()) {
                        boolean rowOk = rs.next()
                                && rs.getInt(1) == k
                                && rs.getLong(2) == (long) k * 7L
                                && ("row_" + k).equals(rs.getString(3))
                                && !rs.next();
                        if (!rowOk) {
                            lp002OracleOk = false;
                        }
                    }
                }
            }
        }
        boolean lp002ServerPrepOk = "com.mysql.cj.jdbc.ServerPreparedStatement".equals(psClassName);
        boolean lp002Passed = lp001PropsOk && lp001ShortCircuitOk && lp002ServerPrepOk && lp002OracleOk;

        // LP003 proof (FE SQL Cache: PhysicalSqlCache + Profile Is Cached: Yes)
        String lp003Explain;
        String lp003QueryId = "";
        String lp003Profile = "";
        long lp003Sum1 = -1L;
        long lp003Sum2 = -1L;
        try (Connection conn = openConn(feHost, fePort, db, false)) {
            configureSession(conn, "LP003", enableNestedEscape);
            // Prime SQL cache (miss -> fill)
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT SUM(v) FROM t_cache")) {
                if (rs.next()) {
                    lp003Sum1 = rs.getLong(1);
                }
            }
            lp003Explain = fetchSingleText(conn, "EXPLAIN PHYSICAL PLAN SELECT SUM(v) FROM t_cache");
            execSet(conn, "SET enable_profile = true");
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT SUM(v) FROM t_cache")) {
                if (rs.next()) {
                    lp003Sum2 = rs.getLong(1);
                }
            }
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT last_query_id()")) {
                if (rs.next()) {
                    lp003QueryId = rs.getString(1);
                }
            }
            execSet(conn, "SET enable_profile = false");
        }
        if (lp003QueryId != null && !lp003QueryId.isEmpty()) {
            lp003Profile = fetchProfileText(feHost, feHttpPort, lp003QueryId, "Is Cached:", 5000L);
        }
        writeUtf8(new File(artDir, "lp003_explain_physical.txt"), lp003Explain);
        writeUtf8(new File(artDir, "lp003_profile.txt"), lp003Profile);
        boolean lp003PhysicalCacheOk = lp003Explain.contains("PhysicalSqlCache");
        boolean lp003ProfileCachedOk = lp003Profile.contains("Is Cached: Yes");
        boolean lp003OracleOk = lp003Sum1 == CACHE_EXPECTED_SUM && lp003Sum2 == CACHE_EXPECTED_SUM;
        boolean lp003Passed = lp003PhysicalCacheOk && lp003ProfileCachedOk && lp003OracleOk;

        // LP004 proof (BE Query Cache: CacheSourceOperator HitCache: 1 + Is Cached: No)
        String lp004QueryId = "";
        String lp004Profile = "";
        int lp004Groups1 = 0;
        long lp004Sum1 = 0L;
        int lp004Groups2 = 0;
        long lp004Sum2 = 0L;
        try (Connection conn = openConn(feHost, fePort, db, false)) {
            configureSession(conn, "LP004", enableNestedEscape);
            // Prime BE query cache
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT grp, SUM(v) FROM t_cache GROUP BY grp")) {
                while (rs.next()) {
                    lp004Groups1++;
                    lp004Sum1 += rs.getLong(2);
                }
            }
            execSet(conn, "SET enable_profile = true");
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT grp, SUM(v) FROM t_cache GROUP BY grp")) {
                while (rs.next()) {
                    lp004Groups2++;
                    lp004Sum2 += rs.getLong(2);
                }
            }
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT last_query_id()")) {
                if (rs.next()) {
                    lp004QueryId = rs.getString(1);
                }
            }
            execSet(conn, "SET enable_profile = false");
        }
        if (lp004QueryId != null && !lp004QueryId.isEmpty()) {
            lp004Profile = fetchProfileText(feHost, feHttpPort, lp004QueryId, "CACHE_SOURCE_OPERATOR", 5000L);
        }
        writeUtf8(new File(artDir, "lp004_profile.txt"), lp004Profile);
        boolean lp004CacheSourceOk = (lp004Profile.contains("CACHE_SOURCE_OPERATOR")
                || lp004Profile.contains("CacheSourceOperator"))
                && lp004Profile.contains("CacheTabletId:");
        boolean lp004HitCacheOk = HIT_CACHE_POSITIVE.matcher(lp004Profile).find();
        boolean lp004SqlNotCachedOk = lp004Profile.contains("Is Cached: No");
        boolean lp004OracleOk = lp004Groups1 == CACHE_EXPECTED_GROUPS
                && lp004Groups2 == CACHE_EXPECTED_GROUPS
                && lp004Sum1 == CACHE_EXPECTED_SUM
                && lp004Sum2 == CACHE_EXPECTED_SUM;
        boolean lp004Passed = lp004CacheSourceOk && lp004HitCacheOk && lp004SqlNotCachedOk && lp004OracleOk;

        // LP_NESTED_JDBC proof (benchmark table + RFC 8259 control-char probe table)
        boolean nestedBenchOracleOk = false;
        boolean nestedCtrlOracleOk = false;
        String nestedCtrlError = "";
        try (Connection conn = openConn(feHost, fePort, db, false)) {
            configureSession(conn, "LP_NESTED_JDBC", enableNestedEscape);
            nestedBenchOracleOk = verifyNestedBatch(conn, 1, decoder, nestedElemType);
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT arr FROM t_nested_ctrl WHERE id = 1")) {
                if (rs.next()) {
                    String raw = rs.getString(1);
                    Object decoded = decoder.decode(raw, nestedElemType);
                    nestedCtrlOracleOk = EXPECTED_CTRL_NESTED.equals(decoded);
                    if (!nestedCtrlOracleOk) {
                        nestedCtrlError = "decoded_mismatch";
                    }
                } else {
                    nestedCtrlError = "no_row";
                }
            } catch (Exception ex) {
                nestedCtrlOracleOk = false;
                nestedCtrlError = ex.getClass().getSimpleName() + ": " + ex.getMessage();
            }
        }
        boolean lpNestedPassed = nestedBenchOracleOk;

        // LP_SEARCH proof (apples-to-apples AND query + 3VL NOT+NULL correctness diagnostic)
        long searchAndCount = -1L;
        long searchNotNullCount = -1L;
        long searchSqlOracleCount = -1L;
        try (Connection conn = openConn(feHost, fePort, db, false)) {
            configureSession(conn, "LP_SEARCH", enableNestedEscape);
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "SELECT COUNT(*) FROM t_search WHERE SEARCH('a:apple AND b:banana')")) {
                if (rs.next()) {
                    searchAndCount = rs.getLong(1);
                }
            }
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "SELECT COUNT(*) FROM t_search WHERE SEARCH('a:apple AND NOT b:banana')")) {
                if (rs.next()) {
                    searchNotNullCount = rs.getLong(1);
                }
            }
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "SELECT COUNT(*) FROM t_search WHERE a = 'apple' AND NOT (b = 'banana')")) {
                if (rs.next()) {
                    searchSqlOracleCount = rs.getLong(1);
                }
            }
        }
        boolean lpSearchPassed = searchAndCount == SEARCH_APPLES_TO_APPLES_EXPECTED
                && searchSqlOracleCount == SEARCH_3VL_NOT_NULL_EXPECTED;
        boolean search3vlCorrect = searchNotNullCount == searchSqlOracleCount;

        boolean allPassed = lp001Passed && lp002Passed && lp003Passed && lp004Passed
                && lpNestedPassed && lpSearchPassed;

        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"arm_label\": ").append(jsonStr(armLabel)).append(",\n");
        json.append("  \"all_passed\": ").append(allPassed).append(",\n");
        json.append("  \"decoder_impl\": ").append(jsonStr(decoder.implName)).append(",\n");
        json.append("  \"enable_nested_escape\": ").append(enableNestedEscape).append(",\n");
        json.append("  \"LP001\": {\n");
        json.append("    \"passed\": ").append(lp001Passed).append(",\n");
        json.append("    \"table_properties_ok\": ").append(lp001PropsOk).append(",\n");
        json.append("    \"explain_has_short_circuit\": ").append(lp001ShortCircuitOk).append(",\n");
        json.append("    \"oracle_ok\": ").append(lp001OracleOk).append("\n");
        json.append("  },\n");
        json.append("  \"LP002\": {\n");
        json.append("    \"passed\": ").append(lp002Passed).append(",\n");
        json.append("    \"prepared_stmt_class\": ").append(jsonStr(psClassName)).append(",\n");
        json.append("    \"server_prepared_ok\": ").append(lp002ServerPrepOk).append(",\n");
        json.append("    \"explain_has_short_circuit\": ").append(lp001ShortCircuitOk).append(",\n");
        json.append("    \"oracle_ok\": ").append(lp002OracleOk).append("\n");
        json.append("  },\n");
        json.append("  \"LP003\": {\n");
        json.append("    \"passed\": ").append(lp003Passed).append(",\n");
        json.append("    \"explain_has_physical_sql_cache\": ").append(lp003PhysicalCacheOk).append(",\n");
        json.append("    \"profile_is_cached_yes\": ").append(lp003ProfileCachedOk).append(",\n");
        json.append("    \"query_id\": ").append(jsonStr(lp003QueryId)).append(",\n");
        json.append("    \"sum1\": ").append(lp003Sum1).append(",\n");
        json.append("    \"sum2\": ").append(lp003Sum2).append(",\n");
        json.append("    \"oracle_ok\": ").append(lp003OracleOk).append("\n");
        json.append("  },\n");
        json.append("  \"LP004\": {\n");
        json.append("    \"passed\": ").append(lp004Passed).append(",\n");
        json.append("    \"profile_has_cache_source_operator\": ").append(lp004CacheSourceOk).append(",\n");
        json.append("    \"profile_hit_cache_positive\": ").append(lp004HitCacheOk).append(",\n");
        json.append("    \"profile_sql_cache_is_no\": ").append(lp004SqlNotCachedOk).append(",\n");
        json.append("    \"query_id\": ").append(jsonStr(lp004QueryId)).append(",\n");
        json.append("    \"groups2\": ").append(lp004Groups2).append(",\n");
        json.append("    \"sum2\": ").append(lp004Sum2).append(",\n");
        json.append("    \"oracle_ok\": ").append(lp004OracleOk).append("\n");
        json.append("  },\n");
        json.append("  \"LP_NESTED_JDBC\": {\n");
        json.append("    \"passed\": ").append(lpNestedPassed).append(",\n");
        json.append("    \"decoder_impl\": ").append(jsonStr(decoder.implName)).append(",\n");
        json.append("    \"benchmark_oracle_ok\": ").append(nestedBenchOracleOk).append(",\n");
        json.append("    \"ctrl_char_oracle_ok\": ").append(nestedCtrlOracleOk).append(",\n");
        json.append("    \"ctrl_char_error\": ").append(jsonStr(nestedCtrlError)).append("\n");
        json.append("  },\n");
        json.append("  \"LP_SEARCH\": {\n");
        json.append("    \"passed\": ").append(lpSearchPassed).append(",\n");
        json.append("    \"and_count\": ").append(searchAndCount).append(",\n");
        json.append("    \"and_expected\": ").append(SEARCH_APPLES_TO_APPLES_EXPECTED).append(",\n");
        json.append("    \"not_null_search_count\": ").append(searchNotNullCount).append(",\n");
        json.append("    \"not_null_sql_oracle_count\": ").append(searchSqlOracleCount).append(",\n");
        json.append("    \"not_null_3vl_correct\": ").append(search3vlCorrect).append("\n");
        json.append("  }\n");
        json.append("}\n");
        return json.toString();
    }

    private static String runBenchmarkMode(
            String armLabel,
            String feHost,
            int fePort,
            String db,
            String[] workloads,
            int threads,
            int warmupPerWorkloadSec,
            int measurePerWorkloadSec,
            int settleSec,
            int fePid,
            int bePid,
            long clkTck,
            boolean enableNestedEscape,
            ArrayDecoderBridge decoder,
            ColumnType nestedElemType) throws Exception {
        long warmupStartMs = System.currentTimeMillis();
        // Phase 1: Full warmup across every workload so FE, BE, and driver JIT are uniformly hot.
        if (warmupPerWorkloadSec > 0) {
            for (String w : workloads) {
                executeSlice(
                        w, feHost, fePort, db, threads, warmupPerWorkloadSec, 0,
                        -1, -1, clkTck, enableNestedEscape, decoder, nestedElemType, false);
            }
        }
        long warmupEndMs = System.currentTimeMillis();

        // Phase 2: Dedicated timed slices with exact latency & /proc/<pid>/stat CPU measurement.
        Map<String, SliceResult> results = new LinkedHashMap<>();
        long totalMeasureQueries = 0L;
        long totalMeasureErrors = 0L;
        long totalOracleMismatches = 0L;
        long measureStartMs = System.currentTimeMillis();
        for (String w : workloads) {
            SliceResult res = executeSlice(
                    w, feHost, fePort, db, threads, measurePerWorkloadSec, settleSec,
                    fePid, bePid, clkTck, enableNestedEscape, decoder, nestedElemType, true);
            results.put(w, res);
            totalMeasureQueries += res.okCount;
            totalMeasureErrors += res.errorCount;
            totalOracleMismatches += res.oracleMismatches;
        }
        long measureEndMs = System.currentTimeMillis();

        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"arm_label\": ").append(jsonStr(armLabel)).append(",\n");
        json.append("  \"decoder_impl\": ").append(jsonStr(decoder.implName)).append(",\n");
        json.append("  \"enable_nested_escape\": ").append(enableNestedEscape).append(",\n");
        json.append("  \"threads\": ").append(threads).append(",\n");
        json.append("  \"warmup_per_workload_sec\": ").append(warmupPerWorkloadSec).append(",\n");
        json.append("  \"measure_per_workload_sec\": ").append(measurePerWorkloadSec).append(",\n");
        json.append("  \"warmup_elapsed_sec\": ")
                .append(String.format(Locale.ROOT, "%.2f", (warmupEndMs - warmupStartMs) / 1000.0)).append(",\n");
        json.append("  \"measure_elapsed_sec\": ")
                .append(String.format(Locale.ROOT, "%.2f", (measureEndMs - measureStartMs) / 1000.0)).append(",\n");
        json.append("  \"total_measure_ok\": ").append(totalMeasureQueries).append(",\n");
        json.append("  \"total_measure_errors\": ").append(totalMeasureErrors).append(",\n");
        json.append("  \"total_oracle_mismatches\": ").append(totalOracleMismatches).append(",\n");
        json.append("  \"workloads\": {\n");
        int idx = 0;
        for (Map.Entry<String, SliceResult> entry : results.entrySet()) {
            SliceResult r = entry.getValue();
            json.append("    ").append(jsonStr(entry.getKey())).append(": {\n");
            json.append("      \"threads\": ").append(r.threads).append(",\n");
            json.append("      \"wall_sec\": ").append(fmt(r.wallSec, 4)).append(",\n");
            json.append("      \"ok_count\": ").append(r.okCount).append(",\n");
            json.append("      \"error_count\": ").append(r.errorCount).append(",\n");
            json.append("      \"oracle_mismatches\": ").append(r.oracleMismatches).append(",\n");
            json.append("      \"qps\": ").append(fmt(r.qps, 3)).append(",\n");
            json.append("      \"mean_ms\": ").append(fmt(r.meanMs, 4)).append(",\n");
            json.append("      \"p50_ms\": ").append(fmt(r.p50Ms, 4)).append(",\n");
            json.append("      \"p95_ms\": ").append(fmt(r.p95Ms, 4)).append(",\n");
            json.append("      \"p99_ms\": ").append(fmt(r.p99Ms, 4)).append(",\n");
            json.append("      \"p999_ms\": ").append(fmt(r.p999Ms, 4)).append(",\n");
            json.append("      \"max_ms\": ").append(fmt(r.maxMs, 4)).append(",\n");
            json.append("      \"fe_cpu_sec\": ").append(fmt(r.feCpuSec, 4)).append(",\n");
            json.append("      \"be_cpu_sec\": ").append(fmt(r.beCpuSec, 4)).append(",\n");
            json.append("      \"fe_cpu_cores\": ").append(fmt(r.feCpuCores, 4)).append(",\n");
            json.append("      \"be_cpu_cores\": ").append(fmt(r.beCpuCores, 4)).append(",\n");
            json.append("      \"fe_cpu_ms_per_kq\": ").append(fmt(r.feCpuMsPerKq, 4)).append(",\n");
            json.append("      \"be_cpu_ms_per_kq\": ").append(fmt(r.beCpuMsPerKq, 4)).append(",\n");
            json.append("      \"first_error\": ").append(jsonStr(r.firstError == null ? "" : r.firstError)).append("\n");
            json.append("    }").append(++idx < results.size() ? ",\n" : "\n");
        }
        json.append("  }\n");
        json.append("}\n");
        return json.toString();
    }

    private static SliceResult executeSlice(
            String workload,
            String feHost,
            int fePort,
            String db,
            int threads,
            int durationSec,
            int settleSec,
            int fePid,
            int bePid,
            long clkTck,
            boolean enableNestedEscape,
            ArrayDecoderBridge decoder,
            ColumnType nestedElemType,
            boolean recordMetrics) throws Exception {
        final CountDownLatch readyLatch = new CountDownLatch(threads);
        final CountDownLatch startLatch = new CountDownLatch(1);
        final CountDownLatch doneLatch = new CountDownLatch(threads);
        final AtomicBoolean measuring = new AtomicBoolean(false);
        final AtomicBoolean stop = new AtomicBoolean(false);
        final WorkerOutcome[] outcomes = new WorkerOutcome[threads];
        final List<Thread> workers = new ArrayList<>(threads);

        for (int t = 0; t < threads; t++) {
            final int tid = t;
            final WorkerOutcome outcome = new WorkerOutcome();
            outcomes[t] = outcome;
            Thread th = new Thread(() -> runWorkerLoop(
                    tid, workload, feHost, fePort, db, enableNestedEscape, decoder, nestedElemType,
                    readyLatch, startLatch, doneLatch, measuring, stop, recordMetrics, outcome),
                    "ab-" + workload + "-" + tid);
            th.start();
            workers.add(th);
        }

        // Wait for every worker to open & initialize its JDBC connection.
        readyLatch.await();

        // Optional untimed settle so caches & thread pools are warm for this exact workload.
        startLatch.countDown();
        if (settleSec > 0) {
            Thread.sleep(settleSec * 1000L);
        }

        long feTicksStart = (recordMetrics && fePid > 0) ? readProcTotalTicks(fePid) : -1L;
        long beTicksStart = (recordMetrics && bePid > 0) ? readProcTotalTicks(bePid) : -1L;
        long startNanos = System.nanoTime();
        measuring.set(true);

        Thread.sleep(durationSec * 1000L);

        stop.set(true);
        doneLatch.await();
        measuring.set(false);
        long endNanos = System.nanoTime();
        long feTicksEnd = (recordMetrics && fePid > 0) ? readProcTotalTicks(fePid) : -1L;
        long beTicksEnd = (recordMetrics && bePid > 0) ? readProcTotalTicks(bePid) : -1L;

        for (Thread th : workers) {
            th.join(5000L);
        }

        SliceResult res = new SliceResult();
        res.workload = workload;
        res.threads = threads;
        res.wallSec = Math.max(0.001, (endNanos - startNanos) / 1_000_000_000.0);
        if (!recordMetrics) {
            return res;
        }

        int totalLatSamples = 0;
        for (WorkerOutcome o : outcomes) {
            res.okCount += o.okCount;
            res.errorCount += o.errorCount;
            res.oracleMismatches += o.oracleMismatches;
            totalLatSamples += o.latenciesNanos.size();
            if (res.firstError == null && o.firstError != null) {
                res.firstError = o.firstError;
            }
        }

        res.qps = res.okCount / res.wallSec;
        if (totalLatSamples > 0) {
            long[] allNanos = new long[totalLatSamples];
            int cursor = 0;
            long sumNanos = 0L;
            for (WorkerOutcome o : outcomes) {
                o.latenciesNanos.copyInto(allNanos, cursor);
                int n = o.latenciesNanos.size();
                for (int i = 0; i < n; i++) {
                    sumNanos += allNanos[cursor + i];
                }
                cursor += n;
            }
            Arrays.sort(allNanos);
            res.meanMs = (sumNanos / (double) totalLatSamples) / 1_000_000.0;
            res.p50Ms = percentileNanos(allNanos, 50.0) / 1_000_000.0;
            res.p95Ms = percentileNanos(allNanos, 95.0) / 1_000_000.0;
            res.p99Ms = percentileNanos(allNanos, 99.0) / 1_000_000.0;
            res.p999Ms = percentileNanos(allNanos, 99.9) / 1_000_000.0;
            res.maxMs = allNanos[allNanos.length - 1] / 1_000_000.0;
        }

        if (feTicksStart >= 0 && feTicksEnd >= feTicksStart && clkTck > 0) {
            res.feCpuSec = (feTicksEnd - feTicksStart) / (double) clkTck;
            res.feCpuCores = res.feCpuSec / res.wallSec;
            res.feCpuMsPerKq = res.okCount > 0 ? (res.feCpuSec * 1000.0) / (res.okCount / 1000.0) : 0.0;
        }
        if (beTicksStart >= 0 && beTicksEnd >= beTicksStart && clkTck > 0) {
            res.beCpuSec = (beTicksEnd - beTicksStart) / (double) clkTck;
            res.beCpuCores = res.beCpuSec / res.wallSec;
            res.beCpuMsPerKq = res.okCount > 0 ? (res.beCpuSec * 1000.0) / (res.okCount / 1000.0) : 0.0;
        }
        return res;
    }

    private static void runWorkerLoop(
            int tid,
            String workload,
            String feHost,
            int fePort,
            String db,
            boolean enableNestedEscape,
            ArrayDecoderBridge decoder,
            ColumnType nestedElemType,
            CountDownLatch readyLatch,
            CountDownLatch startLatch,
            CountDownLatch doneLatch,
            AtomicBoolean measuring,
            AtomicBoolean stop,
            boolean recordMetrics,
            WorkerOutcome outcome) {
        Connection conn = null;
        Statement st = null;
        PreparedStatement ps = null;
        boolean serverPrep = "LP002".equals(workload);
        try {
            conn = openConn(feHost, fePort, db, serverPrep);
            configureSession(conn, workload, enableNestedEscape);
            if (serverPrep) {
                ps = conn.prepareStatement("SELECT k, v, payload FROM t_point_sc WHERE k = ?");
            } else {
                st = conn.createStatement();
            }
        } catch (Exception ex) {
            outcome.errorCount++;
            outcome.firstError = "init:" + ex.getClass().getSimpleName() + ":" + ex.getMessage();
            readyLatch.countDown();
            doneLatch.countDown();
            closeQuietly(ps);
            closeQuietly(st);
            closeQuietly(conn);
            return;
        }

        readyLatch.countDown();
        try {
            startLatch.await();
            ThreadLocalRandom rng = ThreadLocalRandom.current();
            while (!stop.get()) {
                boolean rec = recordMetrics && measuring.get();
                long t0 = rec ? System.nanoTime() : 0L;
                boolean oracleOk;
                try {
                    oracleOk = executeOneOp(workload, st, ps, rng, decoder, nestedElemType);
                } catch (Exception ex) {
                    if (rec) {
                        outcome.errorCount++;
                        if (outcome.firstError == null) {
                            outcome.firstError = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                        }
                    }
                    continue;
                }
                if (rec) {
                    long dt = System.nanoTime() - t0;
                    if (oracleOk) {
                        outcome.okCount++;
                        outcome.latenciesNanos.add(dt);
                    } else {
                        outcome.oracleMismatches++;
                    }
                }
            }
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        } finally {
            doneLatch.countDown();
            closeQuietly(ps);
            closeQuietly(st);
            closeQuietly(conn);
        }
    }

    private static boolean executeOneOp(
            String workload,
            Statement st,
            PreparedStatement ps,
            ThreadLocalRandom rng,
            ArrayDecoderBridge decoder,
            ColumnType nestedElemType) throws Exception {
        switch (workload) {
            case "LP001": {
                int k = rng.nextInt(POINT_ROWS) + 1;
                try (ResultSet rs = st.executeQuery(
                        "SELECT k, v, payload FROM t_point_sc WHERE k = " + k)) {
                    return rs.next()
                            && rs.getInt(1) == k
                            && rs.getLong(2) == (long) k * 7L
                            && ("row_" + k).equals(rs.getString(3))
                            && !rs.next();
                }
            }
            case "LP002": {
                int k = rng.nextInt(POINT_ROWS) + 1;
                ps.setInt(1, k);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next()
                            && rs.getInt(1) == k
                            && rs.getLong(2) == (long) k * 7L
                            && ("row_" + k).equals(rs.getString(3))
                            && !rs.next();
                }
            }
            case "LP003": {
                try (ResultSet rs = st.executeQuery("SELECT SUM(v) FROM t_cache")) {
                    return rs.next() && rs.getLong(1) == CACHE_EXPECTED_SUM && !rs.next();
                }
            }
            case "LP004": {
                int groups = 0;
                long sum = 0L;
                try (ResultSet rs = st.executeQuery("SELECT grp, SUM(v) FROM t_cache GROUP BY grp")) {
                    while (rs.next()) {
                        groups++;
                        sum += rs.getLong(2);
                    }
                }
                return groups == CACHE_EXPECTED_GROUPS && sum == CACHE_EXPECTED_SUM;
            }
            case "LP_NESTED_JDBC": {
                int bucket = rng.nextInt(NESTED_ROWS / NESTED_BATCH);
                int lo = bucket * NESTED_BATCH + 1;
                return verifyNestedBatchWithStmt(st, lo, decoder, nestedElemType);
            }
            case "LP_SEARCH": {
                try (ResultSet rs = st.executeQuery(
                        "SELECT COUNT(*) FROM t_search WHERE SEARCH('a:apple AND b:banana')")) {
                    return rs.next() && rs.getLong(1) == SEARCH_APPLES_TO_APPLES_EXPECTED && !rs.next();
                }
            }
            default:
                throw new IllegalArgumentException("Unknown workload: " + workload);
        }
    }

    private static boolean verifyNestedBatch(
            Connection conn, int lo, ArrayDecoderBridge decoder, ColumnType nestedElemType) throws Exception {
        try (Statement st = conn.createStatement()) {
            return verifyNestedBatchWithStmt(st, lo, decoder, nestedElemType);
        }
    }

    @SuppressWarnings("unchecked")
    private static boolean verifyNestedBatchWithStmt(
            Statement st, int lo, ArrayDecoderBridge decoder, ColumnType nestedElemType) throws Exception {
        int hi = lo + NESTED_BATCH - 1;
        int rowCount = 0;
        try (ResultSet rs = st.executeQuery(
                "SELECT id, arr FROM t_nested WHERE id BETWEEN " + lo + " AND " + hi)) {
            while (rs.next()) {
                int id = rs.getInt(1);
                String raw = rs.getString(2);
                Object decodedObj = decoder.decode(raw, nestedElemType);
                if (!(decodedObj instanceof List<?>)) {
                    return false;
                }
                List<List<String>> outer = (List<List<String>>) decodedObj;
                if (outer.size() != 4) {
                    return false;
                }
                List<String> first = outer.get(0);
                List<String> last = outer.get(3);
                if (first == null || last == null || first.size() != 4 || last.size() != 4) {
                    return false;
                }
                if (!("r" + id + "_a0").equals(first.get(0)) || !("end_" + id).equals(last.get(3))) {
                    return false;
                }
                rowCount++;
            }
        }
        return rowCount == NESTED_BATCH;
    }

    private static long readProcTotalTicks(int pid) throws Exception {
        Path statPath = Paths.get("/proc", String.valueOf(pid), "stat");
        String raw = new String(Files.readAllBytes(statPath), StandardCharsets.UTF_8).trim();
        int rparen = raw.lastIndexOf(')');
        if (rparen < 0) {
            throw new IllegalStateException("Malformed /proc/" + pid + "/stat");
        }
        String[] fields = raw.substring(rparen + 2).split("\\s+");
        long utime = Long.parseLong(fields[11]);
        long stime = Long.parseLong(fields[12]);
        return utime + stime;
    }

    private static long percentileNanos(long[] sorted, double pct) {
        if (sorted.length == 0) {
            return 0L;
        }
        int idx = (int) Math.ceil((pct / 100.0) * sorted.length) - 1;
        idx = Math.max(0, Math.min(sorted.length - 1, idx));
        return sorted[idx];
    }

    private static void closeQuietly(AutoCloseable c) {
        if (c != null) {
            try {
                c.close();
            } catch (Exception ignored) {
                // Ignore close error during teardown.
            }
        }
    }

    private static String fmt(double val, int decimals) {
        return String.format(Locale.ROOT, "%." + decimals + "f", val);
    }

    private static String jsonStr(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static void writeUtf8(File file, String content) throws Exception {
        File parent = file.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IllegalStateException("Failed to create parent dir: " + parent);
        }
        try (FileOutputStream fos = new FileOutputStream(file, false)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }
}
