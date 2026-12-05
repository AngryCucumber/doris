// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.jdbc;

import org.apache.doris.common.jni.vec.ColumnType;
import org.apache.doris.common.jni.vec.ColumnType.Type;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;

public class MySQLJdbcExecutorTest {

    @Before
    public void setUp() {
        MySQLJdbcExecutor.clearNestedStringEscapeCacheForTest();
    }

    @Test
    public void testEnableNestedStringJsonEscapeCachesPerPhysicalConnection() {
        AtomicInteger executeCount = new AtomicInteger();
        List<String> executedSql = new ArrayList<>();
        Connection physical1 = mockConnection(null, true, executeCount, executedSql);
        Connection proxy1a = mockConnection(physical1, true, executeCount, executedSql);
        Connection proxy1b = mockConnection(physical1, true, executeCount, executedSql);
        Connection physical2 = mockConnection(null, true, executeCount, executedSql);

        String key = "massdb-catalog-1";
        Assert.assertTrue(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(proxy1a, key));
        Assert.assertEquals(1, executeCount.get());
        Assert.assertEquals(Collections.singletonList(MySQLJdbcExecutor.SET_NESTED_STRING_JSON_ESCAPE_SQL),
                executedSql);

        // Reused pooled wrapper around the same physical connection incurs zero extra SQL statements.
        Assert.assertTrue(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(proxy1b, key));
        Assert.assertEquals(1, executeCount.get());

        // A new physical connection from the pool still enables the session variable once.
        Assert.assertTrue(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(physical2, key));
        Assert.assertEquals(2, executeCount.get());
        Assert.assertTrue(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(physical2, key));
        Assert.assertEquals(2, executeCount.get());
    }

    @Test
    public void testEnableNestedStringJsonEscapeDegradesCleanlyForPlainMySQL() {
        AtomicInteger executeCount = new AtomicInteger();
        List<String> executedSql = new ArrayList<>();
        Connection mysqlConn1 = mockConnection(null, false, executeCount, executedSql);
        Connection mysqlConn2 = mockConnection(null, false, executeCount, executedSql);

        String key = "plain-mysql-catalog";
        Assert.assertFalse(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(mysqlConn1, key));
        Assert.assertEquals(1, executeCount.get());

        // Cached as unsupported so subsequent connections emit zero extra probe statements.
        Assert.assertFalse(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(mysqlConn2, key));
        Assert.assertEquals(1, executeCount.get());
    }

    @Test
    public void testTransparentReconnectBypassesPerConnectionCache() {
        AtomicInteger executeCount = new AtomicInteger();
        List<String> executedSql = new ArrayList<>();
        Connection physical = mockConnection(null, true, executeCount, executedSql);
        String reconnectUrl = "jdbc:mysql://127.0.0.1:9030/db?autoReconnect=true";
        String loadBalanceUrl = "jdbc:mysql:loadbalance://127.0.0.1:9030,127.0.0.2:9030/db";

        Assert.assertTrue(MySQLJdbcExecutor.hasTransparentReconnect(reconnectUrl));
        Assert.assertTrue(MySQLJdbcExecutor.hasTransparentReconnect(loadBalanceUrl));
        Assert.assertFalse(MySQLJdbcExecutor.hasTransparentReconnect("jdbc:mysql://127.0.0.1:9030/db"));

        // With autoReconnect=true, every READ re-applies SET SESSION even on the same physical Connection object.
        Assert.assertTrue(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(
                physical, "massdb-reconnect", reconnectUrl));
        Assert.assertTrue(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(
                physical, "massdb-reconnect", reconnectUrl));
        Assert.assertEquals(2, executeCount.get());

        // Plain MySQL still caches non-support even when autoReconnect=true is configured.
        AtomicInteger mysqlCount = new AtomicInteger();
        Connection plainMysql = mockConnection(null, false, mysqlCount, new ArrayList<>());
        Assert.assertFalse(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(
                plainMysql, "plain-mysql-reconnect", reconnectUrl));
        Assert.assertFalse(MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported(
                plainMysql, "plain-mysql-reconnect", reconnectUrl));
        Assert.assertEquals(1, mysqlCount.get());
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testPropertyRfc8259ArbitraryNestedArrayRoundTrip200Seeds() {
        ColumnType stringElem = new ColumnType("element", Type.STRING);
        ColumnType arrStr = new ColumnType("arr1", Type.ARRAY);
        arrStr.setChildTypes(Collections.singletonList(stringElem));
        ColumnType arr2Str = new ColumnType("arr2", Type.ARRAY);
        arr2Str.setChildTypes(Collections.singletonList(arrStr));
        ColumnType dtElem = new ColumnType("dt", Type.DATETIMEV2);
        ColumnType largeIntElem = new ColumnType("li", Type.LARGEINT);
        ColumnType boolElem = new ColumnType("b", Type.BOOLEAN);

        String[] utf8Pool = new String[] {"中文", "🚀", "é", "a\"b\\c", "\u0000\u0001\u001f", "\b\f\n\r\t"};
        for (long seed = 1; seed <= 200; seed++) {
            Random rng = new Random(seed * 0x9E3779B97F4A7C15L);
            // 1. Arbitrary 1-level & 2-level nested STRING arrays with control chars, quotes, UTF-8, nulls
            List<Object> expectedOuter = new ArrayList<>();
            int outerLen = rng.nextInt(5);
            for (int i = 0; i < outerLen; i++) {
                if (rng.nextInt(5) == 0) {
                    expectedOuter.add(null);
                    continue;
                }
                List<Object> inner = new ArrayList<>();
                int innerLen = rng.nextInt(6);
                for (int j = 0; j < innerLen; j++) {
                    if (rng.nextInt(5) == 0) {
                        inner.add(null);
                    } else {
                        inner.add(randomTrickyString(rng, utf8Pool));
                    }
                }
                expectedOuter.add(inner);
            }
            String json = encodeNestedJsonArray(expectedOuter);
            List<Object> actual = (List<Object>) MySQLJdbcExecutor.decodeArrayText(json, arrStr);
            Assert.assertEquals("seed=" + seed + " json=" + json, expectedOuter, actual);

            // 2. DATETIMEV2 spanning proleptic year 0000..9999 with 0..6 fractional digits
            int year = seed == 1 ? 0 : rng.nextInt(10000);
            int month = 1 + rng.nextInt(12);
            int day = 1 + rng.nextInt(28);
            int hour = rng.nextInt(24);
            int minute = rng.nextInt(60);
            int second = rng.nextInt(60);
            int micros = rng.nextBoolean() ? 0 : rng.nextInt(1_000_000);
            String dtStr = micros == 0
                    ? String.format("%04d-%02d-%02d %02d:%02d:%02d", year, month, day, hour, minute, second)
                    : String.format("%04d-%02d-%02d %02d:%02d:%02d.%06d",
                            year, month, day, hour, minute, second, micros);
            List<Object> dtDecoded = (List<Object>) MySQLJdbcExecutor.decodeArrayText(
                    "[\"" + dtStr + "\", null]", dtElem);
            Assert.assertEquals(Arrays.asList(
                    LocalDateTime.of(year, month, day, hour, minute, second, micros * 1000), null), dtDecoded);

            // 3. Full 128-bit LARGEINT precision (no Double rounding) & BOOLEAN (true/false/0/1)
            BigInteger bi = new BigInteger(126, rng).multiply(rng.nextBoolean() ? BigInteger.ONE : BigInteger.valueOf(-1));
            List<Object> biDecoded = (List<Object>) MySQLJdbcExecutor.decodeArrayText(
                    "[" + bi + ", \"" + bi + "\", null]", largeIntElem);
            Assert.assertEquals(Arrays.asList(bi, bi, null), biDecoded);

            List<Object> boolDecoded = (List<Object>) MySQLJdbcExecutor.decodeArrayText(
                    "[true, false, 1, 0, null]", boolElem);
            Assert.assertEquals(Arrays.asList(true, false, true, false, null), boolDecoded);
        }
    }

    private static String randomTrickyString(Random rng, String[] utf8Pool) {
        int len = rng.nextInt(12);
        StringBuilder sb = new StringBuilder(len * 2);
        for (int i = 0; i < len; i++) {
            int kind = rng.nextInt(4);
            if (kind == 0) {
                sb.append((char) rng.nextInt(0x20));
            } else if (kind == 1) {
                sb.append(rng.nextBoolean() ? '"' : '\\');
            } else if (kind == 2) {
                sb.append(utf8Pool[rng.nextInt(utf8Pool.length)]);
            } else {
                sb.append((char) (0x20 + rng.nextInt(95)));
            }
        }
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static String encodeNestedJsonArray(List<Object> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            Object elem = list.get(i);
            if (elem == null) {
                sb.append("null");
            } else if (elem instanceof List) {
                sb.append(encodeNestedJsonArray((List<Object>) elem));
            } else {
                sb.append('"');
                String s = (String) elem;
                for (int j = 0; j < s.length(); j++) {
                    char ch = s.charAt(j);
                    switch (ch) {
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
                            if (ch < 0x20) {
                                sb.append(String.format("\\u%04x", (int) ch));
                            } else {
                                sb.append(ch);
                            }
                            break;
                    }
                }
                sb.append('"');
            }
        }
        sb.append(']');
        return sb.toString();
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testDecodeArrayTextHandlesRfc8259EscapedStringsAndNestedArrays() {
        ColumnType stringElement = new ColumnType("element", Type.STRING);
        String payload = "[\"quote\\\"slash\\\\nl\\ncr\\rtab\\tbs\\bff\\f中文\", \"x\\u0000y\\u0001\\u001f\", \"\", null]";
        List<Object> decoded = (List<Object>) MySQLJdbcExecutor.decodeArrayText(payload, stringElement);
        Assert.assertEquals(Arrays.asList(
                "quote\"slash\\nl\ncr\rtab\tbs\bff\f中文",
                "x\u0000y\u0001\u001f",
                "",
                null), decoded);

        ColumnType innerArray = new ColumnType("inner", Type.ARRAY);
        innerArray.setChildTypes(Collections.singletonList(stringElement));
        String nestedPayload = "[[\"a\\\"b\", \"c\\\\d\"], null, [\"e\\nf\"]]";
        List<Object> nested = (List<Object>) MySQLJdbcExecutor.decodeArrayText(nestedPayload, innerArray);
        Assert.assertEquals(3, nested.size());
        Assert.assertEquals(Arrays.asList("a\"b", "c\\d"), nested.get(0));
        Assert.assertNull(nested.get(1));
        Assert.assertEquals(Collections.singletonList("e\nf"), nested.get(2));
    }

    private static Connection mockConnection(Connection unwrapped, boolean supportSetVar,
            AtomicInteger executeCount, List<String> executedSql) {
        Statement stmt = (Statement) Proxy.newProxyInstance(
                MySQLJdbcExecutorTest.class.getClassLoader(),
                new Class<?>[] {Statement.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "execute":
                            executeCount.incrementAndGet();
                            String sql = (String) args[0];
                            executedSql.add(sql);
                            if (!supportSetVar) {
                                throw new SQLException("Unknown system variable");
                            }
                            return false;
                        case "close":
                            return null;
                        default:
                            throw new UnsupportedOperationException(method.getName());
                    }
                });
        return (Connection) Proxy.newProxyInstance(
                MySQLJdbcExecutorTest.class.getClassLoader(),
                new Class<?>[] {Connection.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "isWrapperFor":
                            return unwrapped != null && args[0] == Connection.class;
                        case "unwrap":
                            return unwrapped != null ? unwrapped : proxy;
                        case "createStatement":
                            return stmt;
                        case "equals":
                            return proxy == args[0];
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "toString":
                            return "MockConnection@" + System.identityHashCode(proxy);
                        default:
                            throw new UnsupportedOperationException(method.getName());
                    }
                });
    }
}
