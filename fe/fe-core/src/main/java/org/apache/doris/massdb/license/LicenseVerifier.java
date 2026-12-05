// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Import/recovery boundary. This class must never be invoked on the query admission path. */
public final class LicenseVerifier {
    public static final int MAX_COMPACT_LENGTH = 64 * 1024;
    public static final long MAX_EPOCH_SECOND = 253402300799L;

    private static final int MAX_CLAIM_LENGTH = 256;
    private static final int MAX_KEY_ID_LENGTH = 128;
    private static final int MAX_FEATURE_LENGTH = 128;
    private static final int MAX_FEATURES = 128;
    private static final Set<String> HEADER_FIELDS = fields("typ", "alg", "kid");
    private static final Set<String> CLAIM_FIELDS = fields("schema_version", "policy_version", "product",
            "deployment_id", "license_id", "issuer", "customer_id", "edition", "issued_at", "not_before",
            "expires_at", "sequence", "features", "limits");
    private static final Set<String> LIMIT_FIELDS = fields("max_fe_nodes", "max_be_nodes");
    private static final ObjectMapper JSON = LicenseCodec.strictMapper(8, MAX_COMPACT_LENGTH, 4096, 128);

    private final Map<String, PublicKey> trustedKeys;

    /** Copies keys into JCA keys, so later caller mutations cannot change the trust set. */
    public LicenseVerifier(Map<String, PublicKey> trustedKeys) {
        this.trustedKeys = LicenseCodec.copyEd25519Keys(trustedKeys,
                "Trusted license keys must be provided", "Invalid trusted license key configuration");
    }

    /** Verifies signed claims without consulting wall time, deployment identity, or mutable state. */
    public LicenseDocument verify(String compact) throws LicenseException {
        requireBoundedAscii(compact);
        String[] segments = LicenseCodec.splitCompactJws(compact);
        if (segments == null) {
            throw new LicenseException(LicenseErrorCode.INVALID_COMPACT);
        }
        byte[] headerBytes = decode(segments[0]);
        byte[] payloadBytes = decode(segments[1]);
        byte[] signatureBytes = decode(segments[2]);
        if (signatureBytes.length != 64) {
            throw new LicenseException(LicenseErrorCode.INVALID_SIGNATURE);
        }
        JsonNode header = parseObject(headerBytes);
        requireFields(header, HEADER_FIELDS, LicenseErrorCode.INVALID_HEADER);
        if (!"massdb-license+jws".equals(header.path("typ").textValue())
                || !"Ed25519".equals(header.path("alg").textValue())) {
            throw new LicenseException(LicenseErrorCode.INVALID_HEADER);
        }
        String keyId = text(header, "kid", MAX_KEY_ID_LENGTH, LicenseErrorCode.INVALID_HEADER);
        PublicKey key = trustedKeys.get(keyId);
        if (key == null) {
            throw new LicenseException(LicenseErrorCode.UNTRUSTED_KEY);
        }
        try {
            if (!LicenseCodec.verifyEd25519(key, segments[0], segments[1], signatureBytes)) {
                throw new LicenseException(LicenseErrorCode.INVALID_SIGNATURE);
            }
        } catch (SignatureException e) {
            throw new LicenseException(LicenseErrorCode.INVALID_SIGNATURE);
        } catch (GeneralSecurityException e) {
            throw new LicenseException(LicenseErrorCode.VERIFICATION_UNAVAILABLE);
        }
        return readClaims(parseObject(payloadBytes), keyId, fingerprint(compact));
    }

    private static LicenseDocument readClaims(JsonNode claims, String keyId, String fingerprint)
            throws LicenseException {
        requireFields(claims, CLAIM_FIELDS, LicenseErrorCode.INVALID_CLAIMS);
        if (number(claims, "schema_version", 0, Long.MAX_VALUE) != 1) {
            throw new LicenseException(LicenseErrorCode.UNSUPPORTED_SCHEMA);
        }
        if (number(claims, "policy_version", 0, Long.MAX_VALUE) != 1) {
            throw new LicenseException(LicenseErrorCode.UNSUPPORTED_POLICY);
        }
        if (!"MassDB SQL".equals(text(claims, "product", MAX_CLAIM_LENGTH, LicenseErrorCode.INVALID_CLAIMS))) {
            throw new LicenseException(LicenseErrorCode.INVALID_CLAIMS);
        }
        UUID deploymentId = LicenseCodec.parseCanonicalUuid(
                text(claims, "deployment_id", 36, LicenseErrorCode.INVALID_CLAIMS));
        if (deploymentId == null) {
            throw new LicenseException(LicenseErrorCode.INVALID_CLAIMS);
        }
        long issuedAt = number(claims, "issued_at", 0, MAX_EPOCH_SECOND);
        long notBefore = number(claims, "not_before", 0, MAX_EPOCH_SECOND);
        long expiresAt = number(claims, "expires_at", 0, MAX_EPOCH_SECOND);
        if (issuedAt > expiresAt || notBefore >= expiresAt) {
            throw new LicenseException(LicenseErrorCode.INVALID_CLAIMS);
        }
        long sequence = number(claims, "sequence", 1, Long.MAX_VALUE);
        JsonNode limits = claims.get("limits");
        requireFields(limits, LIMIT_FIELDS, LicenseErrorCode.INVALID_CLAIMS);
        int maxFeNodes = (int) number(limits, "max_fe_nodes", 1, Integer.MAX_VALUE);
        int maxBeNodes = (int) number(limits, "max_be_nodes", 1, Integer.MAX_VALUE);
        JsonNode featureList = claims.get("features");
        if (!featureList.isArray() || featureList.size() > MAX_FEATURES) {
            throw new LicenseException(LicenseErrorCode.INVALID_CLAIMS);
        }
        Set<String> features = new LinkedHashSet<>();
        for (JsonNode feature : featureList) {
            if (!feature.isTextual() || !LicenseText.matches(feature.textValue(), MAX_FEATURE_LENGTH, true)
                    || !features.add(feature.textValue())) {
                throw new LicenseException(LicenseErrorCode.INVALID_CLAIMS);
            }
        }
        return new LicenseDocument(deploymentId,
                text(claims, "license_id", MAX_CLAIM_LENGTH, LicenseErrorCode.INVALID_CLAIMS),
                text(claims, "issuer", MAX_CLAIM_LENGTH, LicenseErrorCode.INVALID_CLAIMS),
                text(claims, "customer_id", MAX_CLAIM_LENGTH, LicenseErrorCode.INVALID_CLAIMS),
                text(claims, "edition", MAX_CLAIM_LENGTH, LicenseErrorCode.INVALID_CLAIMS),
                keyId, fingerprint, issuedAt, notBefore, expiresAt, sequence, maxFeNodes, maxBeNodes, features);
    }

    private static void requireBoundedAscii(String compact) throws LicenseException {
        if (compact == null || compact.isEmpty()) {
            throw new LicenseException(LicenseErrorCode.INVALID_COMPACT);
        }
        if (compact.length() > MAX_COMPACT_LENGTH) {
            throw new LicenseException(LicenseErrorCode.INPUT_TOO_LARGE);
        }
        if (!LicenseCodec.isAscii(compact)) {
            throw new LicenseException(LicenseErrorCode.INVALID_COMPACT);
        }
    }

    private static byte[] decode(String segment) throws LicenseException {
        try {
            return LicenseCodec.decodeCanonicalBase64Url(segment);
        } catch (IllegalArgumentException e) {
            throw new LicenseException(LicenseErrorCode.INVALID_BASE64URL);
        }
    }

    private static JsonNode parseObject(byte[] bytes) throws LicenseException {
        try {
            return LicenseCodec.parseStrictObject(JSON, bytes);
        } catch (IOException e) {
            throw new LicenseException(LicenseErrorCode.INVALID_JSON);
        }
    }

    private static void requireFields(JsonNode object, Set<String> expected, LicenseErrorCode errorCode)
            throws LicenseException {
        if (!LicenseCodec.hasExactFields(object, expected)) {
            throw new LicenseException(errorCode);
        }
    }

    private static long number(JsonNode object, String name, long minimum, long maximum) throws LicenseException {
        JsonNode value = object.get(name);
        if (value == null || !value.isIntegralNumber() || !value.canConvertToLong()) {
            throw new LicenseException(LicenseErrorCode.INVALID_CLAIMS);
        }
        long result = value.longValue();
        if (result < minimum || result > maximum) {
            throw new LicenseException(LicenseErrorCode.INVALID_CLAIMS);
        }
        return result;
    }

    private static String text(JsonNode object, String name, int maximum, LicenseErrorCode errorCode)
            throws LicenseException {
        JsonNode value = object.get(name);
        boolean identifier = "kid".equals(name) || "license_id".equals(name);
        if (value == null || !value.isTextual() || !LicenseText.matches(value.textValue(), maximum, identifier)) {
            throw new LicenseException(errorCode);
        }
        return value.textValue();
    }

    /** Raw-byte identity for already committed receipts; it does not establish authenticity. */
    public static String fingerprint(String compact) throws LicenseException {
        requireBoundedAscii(compact);
        try {
            return LicenseCodec.sha256HexAscii(compact);
        } catch (GeneralSecurityException e) {
            throw new LicenseException(LicenseErrorCode.VERIFICATION_UNAVAILABLE);
        }
    }

    private static Set<String> fields(String... names) {
        return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(names)));
    }
}
