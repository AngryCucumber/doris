// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/** Shared strict JSON, canonical Base64URL, Ed25519 JWS, SHA-256, and bounded I/O helpers for FE licensing. */
final class LicenseCodec {
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private LicenseCodec() {
    }

    static ObjectMapper strictMapper(int maxDepth, int maxDocBytes, int maxStringLen, int maxNameLen) {
        return new ObjectMapper(JsonFactory.builder()
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(maxDepth)
                        .maxDocumentLength(maxDocBytes)
                        .maxNumberLength(20)
                        .maxStringLength(maxStringLen)
                        .maxNameLength(maxNameLen)
                        .build())
                .build());
    }

    static String decodeStrictUtf8(byte[] bytes) throws CharacterCodingException {
        return decodeStrict(bytes, StandardCharsets.UTF_8);
    }

    static String decodeStrictAscii(byte[] bytes) throws CharacterCodingException {
        return decodeStrict(bytes, StandardCharsets.US_ASCII);
    }

    private static String decodeStrict(byte[] bytes, Charset charset) throws CharacterCodingException {
        return charset.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }

    static JsonNode parseStrictObject(ObjectMapper mapper, byte[] bytes) throws IOException {
        return parseStrictObject(mapper, decodeStrictUtf8(bytes));
    }

    static JsonNode parseStrictObject(ObjectMapper mapper, String json) throws IOException {
        try (JsonParser parser = mapper.createParser(json)) {
            JsonNode node = mapper.readTree(parser);
            if (node == null || !node.isObject() || parser.nextToken() != null) {
                throw new IOException("Expected single JSON object");
            }
            return node;
        }
    }

    static boolean isAscii(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) > 127) {
                return false;
            }
        }
        return true;
    }

    static boolean isBase64UrlChars(String segment) {
        if (segment == null || segment.isEmpty()) {
            return false;
        }
        for (int i = 0; i < segment.length(); i++) {
            char c = segment.charAt(i);
            if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9')
                    && c != '-' && c != '_') {
                return false;
            }
        }
        return true;
    }

    static byte[] decodeCanonicalBase64Url(String segment) {
        if (!isBase64UrlChars(segment)) {
            throw new IllegalArgumentException("Invalid Base64URL characters");
        }
        byte[] decoded = Base64.getUrlDecoder().decode(segment);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(segment)) {
            throw new IllegalArgumentException("Non-canonical Base64URL encoding");
        }
        return decoded;
    }

    static String[] splitCompactJws(String compact) {
        if (compact == null || compact.isEmpty() || !isAscii(compact)) {
            return null;
        }
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            return null;
        }
        return parts;
    }

    static Map<String, PublicKey> copyEd25519Keys(Map<String, PublicKey> keys, String nullMessage,
            String invalidMessage) {
        if (keys == null) {
            throw new IllegalArgumentException(nullMessage);
        }
        Map<String, PublicKey> copy = new HashMap<>(keys.size());
        try {
            KeyFactory factory = KeyFactory.getInstance("Ed25519");
            for (Map.Entry<String, PublicKey> entry : keys.entrySet()) {
                if (!LicenseText.matches(entry.getKey(), 128, true) || entry.getValue() == null
                        || entry.getValue().getEncoded() == null) {
                    throw new IllegalArgumentException(invalidMessage);
                }
                copy.put(entry.getKey(), factory.generatePublic(new X509EncodedKeySpec(entry.getValue().getEncoded())));
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(invalidMessage);
        }
        return Collections.unmodifiableMap(copy);
    }

    static boolean verifyEd25519(PublicKey key, String headerSegment, String payloadSegment, byte[] signature)
            throws GeneralSecurityException {
        if (signature == null || signature.length != 64) {
            return false;
        }
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(key);
        verifier.update((headerSegment + "." + payloadSegment).getBytes(StandardCharsets.US_ASCII));
        return verifier.verify(signature);
    }

    static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK SHA-256 unavailable", e);
        }
    }

    static byte[] sha256(byte[] bytes) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    static String toHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0f];
        }
        return new String(out);
    }

    static String sha256HexAscii(String ascii) throws GeneralSecurityException {
        return toHex(sha256(ascii.getBytes(StandardCharsets.US_ASCII)));
    }

    static UUID parseCanonicalUuid(String value) {
        if (value == null || value.length() != 36) {
            return null;
        }
        for (int i = 0; i < 36; i++) {
            char c = value.charAt(i);
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (c != '-') {
                    return null;
                }
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return null;
            }
        }
        try {
            UUID parsed = UUID.fromString(value);
            return parsed.toString().equals(value) ? parsed : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static boolean isCanonicalUuid(String value) {
        return parseCanonicalUuid(value) != null;
    }

    static Long longInRange(JsonNode object, String name, long min, long max) {
        JsonNode value = object.get(name);
        if (value == null || !value.isIntegralNumber() || !value.canConvertToLong()) {
            return null;
        }
        long result = value.longValue();
        return result >= min && result <= max ? result : null;
    }

    static boolean hasExactFields(JsonNode object, Set<String> expected) {
        if (object == null || !object.isObject() || object.size() != expected.size()) {
            return false;
        }
        Iterator<String> names = object.fieldNames();
        while (names.hasNext()) {
            if (!expected.contains(names.next())) {
                return false;
            }
        }
        return true;
    }

    static boolean hasExactFields(JsonNode object, String... names) {
        if (object == null || !object.isObject() || object.size() != names.length) {
            return false;
        }
        for (String name : names) {
            if (!object.has(name)) {
                return false;
            }
        }
        return true;
    }

    static byte[] readBounded(InputStream input, int maximum) throws IOException {
        byte[] data = readAtMost(input, maximum + 1);
        if (data.length > maximum) {
            throw new BodyTooLargeException();
        }
        return data;
    }

    static byte[] readAtMost(InputStream input, int limit) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream(Math.min(limit, 8192));
        byte[] buffer = new byte[8192];
        int size;
        while (output.size() < limit
                && (size = input.read(buffer, 0, Math.min(buffer.length, limit - output.size()))) != -1) {
            output.write(buffer, 0, size);
        }
        return output.toByteArray();
    }

    static Map<String, Object> orderedMap(Object... pairs) {
        Map<String, Object> map = new LinkedHashMap<>(pairs.length / 2);
        for (int i = 0; i < pairs.length; i += 2) {
            map.put((String) pairs[i], pairs[i + 1]);
        }
        return map;
    }

    static Map<String, Object> unmodifiableOrderedMap(Object... pairs) {
        return Collections.unmodifiableMap(orderedMap(pairs));
    }

    static boolean isHostChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                || c == '_' || c == '-' || c == '.' || c == ':' || c == '%';
    }

    static long awaitAppliedVersion(LongSupplier appliedVersion, long committedVersion, long timeoutMillis,
            long pollMillis) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        long applied = appliedVersion.getAsLong();
        while (applied < committedVersion && System.nanoTime() - deadline < 0) {
            try {
                TimeUnit.MILLISECONDS.sleep(pollMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            applied = appliedVersion.getAsLong();
        }
        return applied;
    }

    static final class BodyTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;
    }
}
