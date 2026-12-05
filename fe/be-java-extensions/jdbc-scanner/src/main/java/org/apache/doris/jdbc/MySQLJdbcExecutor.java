// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

// Modified for MassDB SQL. See MODIFICATIONS.md for details.

package org.apache.doris.jdbc;

import org.apache.doris.common.jni.vec.ColumnType;
import org.apache.doris.common.jni.vec.ColumnType.Type;
import org.apache.doris.common.jni.vec.ColumnValueConverter;
import org.apache.doris.common.jni.vec.VectorTable;
import org.apache.doris.thrift.TJdbcOperation;
import org.apache.doris.thrift.TOdbcTableType;

import com.google.common.base.Preconditions;
import com.google.common.util.concurrent.MoreExecutors;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import org.apache.log4j.Logger;

import java.io.IOException;
import java.io.StringReader;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;

public class MySQLJdbcExecutor extends BaseJdbcExecutor {
    private static final Logger LOG = Logger.getLogger(MySQLJdbcExecutor.class);

    // Use proleptic year 'uuuu' so valid Doris MIN_DATETIME_V2 (0000-01-01 00:00:00) parses cleanly.
    private static final DateTimeFormatter ARRAY_DATETIME_FORMATTER = new DateTimeFormatterBuilder()
            .appendPattern("uuuu-MM-dd HH:mm:ss")
            .appendFraction(ChronoField.NANO_OF_SECOND, 0, 6, true)
            .toFormatter();
    static final String SET_NESTED_STRING_JSON_ESCAPE_SQL =
            "SET SESSION enable_mysql_nested_string_json_escape = true";
    private static final int MAX_DATASOURCE_ESCAPE_CACHE_SIZE = 1024;
    private static final ConcurrentHashMap<String, Boolean> NESTED_STRING_ESCAPE_SUPPORT =
            new ConcurrentHashMap<>();
    private static final Map<Connection, Boolean> ESCAPE_CONFIGURED_CONNECTIONS =
            Collections.synchronizedMap(new WeakHashMap<>());

    public MySQLJdbcExecutor(byte[] thriftParams) throws Exception {
        super(thriftParams);
    }

    @Override
    protected void setJdbcDriverSystemProperties() {
        super.setJdbcDriverSystemProperties();
        System.setProperty("com.mysql.cj.disableAbandonedConnectionCleanup", "true");
    }

    @Override
    protected void abortReadConnection(Connection connection, ResultSet resultSet)
            throws SQLException {
        if (!resultSet.isAfterLast()) {
            // Abort connection before closing. Without this, the MySQL driver
            // attempts to drain the connection by reading all the results.
            connection.abort(MoreExecutors.directExecutor());
        }
    }

    @Override
    protected void initializeStatement(Connection conn, JdbcDataSourceConfig config, String sql) throws SQLException {
        if (config.getOp() == TJdbcOperation.READ) {
            if (config.getTableType() == TOdbcTableType.MYSQL) {
                enableNestedStringJsonEscapeIfSupported(conn, config.createCacheKey(), config.getJdbcUrl());
            }
            conn.setAutoCommit(false);
            Preconditions.checkArgument(sql != null, "SQL statement cannot be null for READ operation.");
            stmt = conn.prepareStatement(sql, ResultSet.TYPE_FORWARD_ONLY, ResultSet.CONCUR_READ_ONLY);
            stmt.setFetchSize(Integer.MIN_VALUE);  // MySQL: signal streaming results with Integer.MIN_VALUE
            batchSizeNum = config.getBatchSize();
        } else {
            LOG.info("Insert SQL: " + sql);
            preparedStatement = conn.prepareStatement(sql);
        }
    }

    /**
     * Enables RFC 8259 JSON escaping of nested ARRAY/MAP/STRUCT string elements when reading from a
     * MassDB/Doris server that supports {@code enable_mysql_nested_string_json_escape}. Degrades
     * silently and caches non-support for plain MySQL or older Doris servers.
     */
    static boolean enableNestedStringJsonEscapeIfSupported(Connection conn, String datasourceKey) {
        return enableNestedStringJsonEscapeIfSupported(conn, datasourceKey, null);
    }

    static boolean enableNestedStringJsonEscapeIfSupported(Connection conn, String datasourceKey, String jdbcUrl) {
        if (conn == null || datasourceKey == null) {
            return false;
        }
        Boolean supported = NESTED_STRING_ESCAPE_SUPPORT.get(datasourceKey);
        if (Boolean.FALSE.equals(supported)) {
            return false;
        }
        boolean transparentReconnect = hasTransparentReconnect(jdbcUrl);
        Connection physicalConn = unwrapPhysicalConnection(conn);
        if (!transparentReconnect && Boolean.TRUE.equals(ESCAPE_CONFIGURED_CONNECTIONS.get(physicalConn))) {
            return true;
        }
        try (Statement sessionStmt = conn.createStatement()) {
            sessionStmt.execute(SET_NESTED_STRING_JSON_ESCAPE_SQL);
            cacheEscapeSupport(datasourceKey, Boolean.TRUE);
            if (!transparentReconnect) {
                ESCAPE_CONFIGURED_CONNECTIONS.put(physicalConn, Boolean.TRUE);
            }
            return true;
        } catch (SQLException e) {
            cacheEscapeSupport(datasourceKey, Boolean.FALSE);
            if (LOG.isDebugEnabled()) {
                LOG.debug("Remote MySQL-compatible server does not support "
                        + "enable_mysql_nested_string_json_escape; using default array text format", e);
            }
            return false;
        }
    }

    /**
     * Connector/J URLs with transparent failover/reconnect can silently replace the underlying server
     * session while keeping the same physical Connection object identity, resetting session variables.
     */
    static boolean hasTransparentReconnect(String jdbcUrl) {
        if (jdbcUrl == null || jdbcUrl.isEmpty()) {
            return false;
        }
        String lower = jdbcUrl.toLowerCase(Locale.ROOT);
        return lower.contains("autoreconnect=true")
                || lower.contains("autoreconnectforpools=true")
                || lower.startsWith("jdbc:mysql:loadbalance:")
                || lower.startsWith("jdbc:mysql:replication:")
                || lower.startsWith("jdbc:mariadb:loadbalance:")
                || lower.startsWith("jdbc:mariadb:replication:")
                || lower.startsWith("jdbc:mariadb:failover:");
    }

    private static Connection unwrapPhysicalConnection(Connection conn) {
        try {
            if (conn.isWrapperFor(Connection.class)) {
                Connection unwrapped = conn.unwrap(Connection.class);
                if (unwrapped != null) {
                    return unwrapped;
                }
            }
        } catch (SQLException | RuntimeException ignored) {
            // Fall back to the proxy connection reference if unwrap is unsupported by the driver/wrapper.
        }
        return conn;
    }

    private static void cacheEscapeSupport(String datasourceKey, Boolean supported) {
        if (NESTED_STRING_ESCAPE_SUPPORT.size() >= MAX_DATASOURCE_ESCAPE_CACHE_SIZE
                && !NESTED_STRING_ESCAPE_SUPPORT.containsKey(datasourceKey)) {
            NESTED_STRING_ESCAPE_SUPPORT.clear();
        }
        NESTED_STRING_ESCAPE_SUPPORT.put(datasourceKey, supported);
    }

    static void clearNestedStringEscapeCacheForTest() {
        NESTED_STRING_ESCAPE_SUPPORT.clear();
        ESCAPE_CONFIGURED_CONNECTIONS.clear();
    }

    @Override
    protected void initializeBlock(int columnCount, String[] replaceStringList, int batchSizeNum,
            VectorTable outputTable) {
        for (int i = 0; i < columnCount; ++i) {
            if (replaceStringList[i].equals("bitmap") || replaceStringList[i].equals("hll")) {
                block.add(new byte[batchSizeNum][]);
            } else if (outputTable.getColumnType(i).getType() == Type.ARRAY) {
                block.add(new String[batchSizeNum]);
            } else if (outputTable.getColumnType(i).getType() == Type.TINYINT
                    || outputTable.getColumnType(i).getType() == Type.SMALLINT
                    || outputTable.getColumnType(i).getType() == Type.LARGEINT
                    || outputTable.getColumnType(i).getType() == Type.STRING) {
                block.add(new Object[batchSizeNum]);
            } else {
                block.add(outputTable.getColumn(i).newObjectContainerArray(batchSizeNum));
            }
        }
    }

    @Override
    protected ColumnType convertTypeIfNecessary(int outputIdx, ColumnType origType, String[] replaceStringList) {
        if (replaceStringList[outputIdx].equals("bitmap") || replaceStringList[outputIdx].equals("hll")) {
            return new ColumnType(origType.getName(), Type.BYTE);
        }
        return origType;
    }

    @Override
    protected Object getColumnValue(int columnIndex, ColumnType type, String[] replaceStringList) throws SQLException {
        switch (type.getType()) {
            case BOOLEAN:
                return resultSet.getObject(columnIndex + 1, Boolean.class);
            case TINYINT:
            case SMALLINT:
            case LARGEINT:
                return resultSet.getObject(columnIndex + 1);
            case INT:
                return resultSet.getObject(columnIndex + 1, Integer.class);
            case BIGINT:
                return resultSet.getObject(columnIndex + 1, Long.class);
            case FLOAT:
                return resultSet.getObject(columnIndex + 1, Float.class);
            case DOUBLE:
                return resultSet.getObject(columnIndex + 1, Double.class);
            case DECIMALV2:
            case DECIMAL32:
            case DECIMAL64:
            case DECIMAL128:
                return resultSet.getObject(columnIndex + 1, BigDecimal.class);
            case DATE:
            case DATEV2:
                return resultSet.getObject(columnIndex + 1, LocalDate.class);
            case DATETIME:
            case DATETIMEV2:
                return resultSet.getObject(columnIndex + 1, LocalDateTime.class);
            case CHAR:
            case VARCHAR:
            case ARRAY:
                return resultSet.getObject(columnIndex + 1, String.class);
            case STRING: {
                int jdbcType = resultSetMetaData.getColumnType(columnIndex + 1);
                // If it is a time type in mysql, or use mysql driver connect mariadb
                // We need to obtain the string directly to ensure that we can obtain a time other than 24 hours.
                // If it is another database, such as oceanbase, this processing will lose precision information,
                // so the original processing method will be maintained for the time being.
                if (jdbcType == Types.TIME && config.getTableType() == TOdbcTableType.MYSQL) {
                    return resultSet.getString(columnIndex + 1);
                } else {
                    return resultSet.getObject(columnIndex + 1);
                }
            }
            case BYTE: {
                byte[] data = resultSet.getBytes(columnIndex + 1);
                if (resultSet.wasNull()) {
                    return null;
                }
                return data;
            }
            case VARBINARY: {
                byte[] data = resultSet.getBytes(columnIndex + 1);
                if (resultSet.wasNull()) {
                    return null;
                }
                return data;
            }
            case TIMESTAMPTZ: {
                return resultSet.getObject(columnIndex + 1, LocalDateTime.class);
            }
            default:
                throw new IllegalArgumentException("Unsupported column type: " + type.getType());
        }
    }

    @Override
    protected ColumnValueConverter getOutputConverter(ColumnType columnType, String replaceString) {
        switch (columnType.getType()) {
            case TINYINT:
                return createConverter(input -> {
                    if (input instanceof Integer) {
                        return ((Integer) input).byteValue();
                    } else {
                        return input;
                    }
                }, Byte.class);
            case SMALLINT:
                return createConverter(input -> {
                    if (input instanceof Integer) {
                        return ((Integer) input).shortValue();
                    } else {
                        return input;
                    }
                }, Short.class);
            case LARGEINT:
                return createConverter(input -> {
                    if (input instanceof String) {
                        return new BigInteger((String) input);
                    } else {
                        return input;
                    }
                }, BigInteger.class);
            case STRING:
                if (replaceString.equals("bitmap") || replaceString.equals("hll")) {
                    return null;
                } else {
                    return createConverter(input -> {
                        if (input instanceof byte[]) {
                            return mysqlByteArrayToHexString((byte[]) input);
                        } else if (input instanceof java.sql.Time) {
                            return timeToString((java.sql.Time) input);
                        } else {
                            return input.toString();
                        }
                    }, String.class);
                }
            case ARRAY:
                return createConverter(
                        (Object input) -> convertArray(input, columnType.getChildTypes().get(0)),
                        List.class);
            default:
                return null;
        }
    }

    /**
     * Single-pass streaming decoder for Doris/MassDB array text payloads. Avoids O(depth)
     * re-serialization, per-row TypeToken construction, and intermediate Double rounding.
     */
    static Object decodeArrayText(Object input, ColumnType columnType) {
        if (input == null) {
            return null;
        }
        try (JsonReader reader = new JsonReader(new StringReader((String) input))) {
            reader.setLenient(true);
            return readArray(reader, columnType);
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to parse array value", e);
        }
    }

    private Object convertArray(Object input, ColumnType columnType) {
        return decodeArrayText(input, columnType);
    }

    private static List<Object> readArray(JsonReader reader, ColumnType elementType) throws IOException {
        if (reader.peek() == JsonToken.NULL) {
            reader.nextNull();
            return null;
        }
        List<Object> result = new ArrayList<>();
        reader.beginArray();
        while (reader.hasNext()) {
            result.add(readArrayElement(reader, elementType));
        }
        reader.endArray();
        return result;
    }

    private static Object readArrayElement(JsonReader reader, ColumnType type) throws IOException {
        JsonToken token = reader.peek();
        if (token == JsonToken.NULL) {
            reader.nextNull();
            return null;
        }
        switch (type.getType()) {
            case BOOLEAN:
                if (token == JsonToken.BOOLEAN) {
                    return reader.nextBoolean();
                } else if (token == JsonToken.NUMBER) {
                    return reader.nextInt() != 0;
                } else {
                    throw new IllegalArgumentException("Cannot convert token " + token + " to Boolean.");
                }
            case TINYINT:
                return (byte) reader.nextInt();
            case SMALLINT:
                return (short) reader.nextInt();
            case INT:
                return reader.nextInt();
            case BIGINT:
                return reader.nextLong();
            case LARGEINT:
                if (token == JsonToken.NUMBER || token == JsonToken.STRING) {
                    return parseBigInteger(reader.nextString());
                } else {
                    throw new IllegalArgumentException("Cannot convert token " + token + " to BigInteger.");
                }
            case FLOAT:
                return (float) reader.nextDouble();
            case DOUBLE:
                return reader.nextDouble();
            case DECIMALV2:
            case DECIMAL32:
            case DECIMAL64:
            case DECIMAL128:
                return new BigDecimal(reader.nextString());
            case DATE:
            case DATEV2:
                if (token != JsonToken.STRING) {
                    throw new IllegalArgumentException("Cannot convert token " + token + " to LocalDate.");
                }
                return LocalDate.parse(reader.nextString());
            case DATETIME:
            case DATETIMEV2:
                if (token != JsonToken.STRING) {
                    throw new IllegalArgumentException("Cannot convert token " + token + " to LocalDateTime.");
                }
                return LocalDateTime.parse(reader.nextString(), ARRAY_DATETIME_FORMATTER);
            case CHAR:
            case VARCHAR:
            case STRING:
                return reader.nextString();
            case VARBINARY:
                return reader.nextString().getBytes(StandardCharsets.UTF_8);
            case ARRAY:
                return readArray(reader, type.getChildTypes().get(0));
            default:
                throw new IllegalArgumentException("Unsupported column type: " + type.getType());
        }
    }

    private static BigInteger parseBigInteger(String raw) {
        if (raw.indexOf('.') < 0 && raw.indexOf('e') < 0 && raw.indexOf('E') < 0) {
            return new BigInteger(raw);
        }
        return new BigDecimal(raw).toBigInteger();
    }

    private String mysqlByteArrayToHexString(byte[] bytes) {
        StringBuilder hexString = new StringBuilder("0x");
        for (byte b : bytes) {
            String hex = Integer.toHexString(0xFF & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex.toUpperCase());
        }
        return hexString.toString();
    }
}
