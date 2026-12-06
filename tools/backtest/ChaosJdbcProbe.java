// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.jdbc;

import org.apache.doris.common.jni.vec.ColumnType;

import java.lang.reflect.Method;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.List;

/**
 * Live Step 3 (F09 / CE-3) JDBC transparent-reconnect verification probe.
 *
 * Connects to a live MassDB SQL FE over MySQL Connector/J with autoReconnect=true,
 * executes MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported, kills the
 * server-side session via KILL CONNECTION from a second admin connection, triggers
 * transparent reconnect (same Java Connection object identity, new server session),
 * and proves CE-3 re-applies enable_mysql_nested_string_json_escape=true so RFC 8259
 * nested control-character arrays decode bit-for-bit identically with zero errors.
 */
public final class ChaosJdbcProbe {
    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("Usage: ChaosJdbcProbe <host> <port> <db> <table>");
            System.exit(2);
        }
        String host = args[0];
        String port = args[1];
        String db = args[2];
        String table = args[3];

        String reconnectUrl = "jdbc:mysql://" + host + ":" + port + "/" + db
                + "?autoReconnect=true&useSSL=false&allowPublicKeyRetrieval=true&useUnicode=true&characterEncoding=UTF-8";
        String adminUrl = "jdbc:mysql://" + host + ":" + port + "/" + db
                + "?useSSL=false&allowPublicKeyRetrieval=true";
        String dsKey = "f09-ce3-live-" + host + ":" + port;

        Method enableMethod = MySQLJdbcExecutor.class.getDeclaredMethod(
                "enableNestedStringJsonEscapeIfSupported", Connection.class, String.class, String.class);
        enableMethod.setAccessible(true);
        Method decodeMethod = MySQLJdbcExecutor.class.getDeclaredMethod(
                "decodeArrayText", Object.class, ColumnType.class);
        decodeMethod.setAccessible(true);

        ColumnType elemStrType = new ColumnType("elem", ColumnType.Type.STRING);
        List<String> expected = Arrays.asList("hello \"world\"", "slash\\path", "line1\nline2\ttab\u0001ctrl");

        try (Connection conn = DriverManager.getConnection(reconnectUrl, "root", "");
             Connection admin = DriverManager.getConnection(adminUrl, "root", "")) {

            int connIdBefore = fetchConnectionId(conn);
            int identityBefore = System.identityHashCode(conn);
            boolean enabledBefore = (Boolean) enableMethod.invoke(null, conn, dsKey, reconnectUrl);
            String rawBefore = fetchArrayRaw(conn, table);
            @SuppressWarnings("unchecked")
            List<Object> decodedBefore = (List<Object>) decodeMethod.invoke(null, rawBefore, elemStrType);

            // Kill the server-side session from an independent admin connection.
            try (Statement killStmt = admin.createStatement()) {
                killStmt.execute("KILL CONNECTION " + connIdBefore);
            }
            Thread.sleep(500L);

            // First statement after KILL may throw CommunicationsException under Connector/J autoReconnect=true
            // while transparently re-establishing the underlying socket on the same Connection object.
            boolean sawDisconnect = false;
            try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT 1")) {
                rs.next();
            } catch (SQLException expectedDisconnect) {
                sawDisconnect = true;
            }

            // On the transparently reconnected session (same Connection identity, NEW server session),
            // verify server reset enable_mysql_nested_string_json_escape back to false first,
            // then invoke MySQLJdbcExecutor.enableNestedStringJsonEscapeIfSupported (CE-3 fix!).
            int connIdAfter;
            try {
                connIdAfter = fetchConnectionId(conn);
            } catch (SQLException transientReconnect) {
                sawDisconnect = true;
                Thread.sleep(200L);
                connIdAfter = fetchConnectionId(conn);
            }
            int identityAfter = System.identityHashCode(conn);
            String varBeforeReapply = fetchEscapeVar(conn);

            boolean enabledAfter = (Boolean) enableMethod.invoke(null, conn, dsKey, reconnectUrl);
            String varAfterReapply = fetchEscapeVar(conn);
            String rawAfter = fetchArrayRaw(conn, table);
            @SuppressWarnings("unchecked")
            List<Object> decodedAfter = (List<Object>) decodeMethod.invoke(null, rawAfter, elemStrType);

            boolean sameJavaConn = (identityBefore == identityAfter);
            boolean newServerSession = (connIdAfter != connIdBefore);
            boolean sessionResetObserved = "false".equalsIgnoreCase(varBeforeReapply) || "0".equals(varBeforeReapply);
            boolean reappliedTrue = "true".equalsIgnoreCase(varAfterReapply) || "1".equals(varAfterReapply);
            boolean decodeBeforeOk = expected.equals(decodedBefore);
            boolean decodeAfterOk = expected.equals(decodedAfter);

            boolean passed = enabledBefore && enabledAfter && sameJavaConn && newServerSession
                    && sessionResetObserved && reappliedTrue && decodeBeforeOk && decodeAfterOk;

            System.out.println("{"
                    + "\"passed\":" + passed + ","
                    + "\"conn_id_before\":" + connIdBefore + ","
                    + "\"conn_id_after\":" + connIdAfter + ","
                    + "\"same_java_connection_identity\":" + sameJavaConn + ","
                    + "\"new_server_session\":" + newServerSession + ","
                    + "\"saw_disconnect_exception\":" + sawDisconnect + ","
                    + "\"escape_var_after_reconnect_before_ce3\":\"" + varBeforeReapply + "\","
                    + "\"escape_var_after_ce3_reapply\":\"" + varAfterReapply + "\","
                    + "\"decode_before_ok\":" + decodeBeforeOk + ","
                    + "\"decode_after_ok\":" + decodeAfterOk
                    + "}");
            System.exit(passed ? 0 : 1);
        }
    }

    private static int fetchConnectionId(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT CONNECTION_ID()")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static String fetchEscapeVar(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SHOW VARIABLES LIKE 'enable_mysql_nested_string_json_escape'")) {
            if (rs.next()) {
                return rs.getString(2);
            }
            return "missing";
        }
    }

    private static String fetchArrayRaw(Connection conn, String table) throws SQLException {
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT arr FROM " + table + " WHERE id = 1")) {
            rs.next();
            return rs.getString(1);
        }
    }
}
