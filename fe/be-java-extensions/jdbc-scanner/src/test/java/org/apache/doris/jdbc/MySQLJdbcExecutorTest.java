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
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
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
