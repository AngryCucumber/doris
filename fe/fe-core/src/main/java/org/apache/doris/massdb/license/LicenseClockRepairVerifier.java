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
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Separate purpose and parser boundary for offline, one-time clock repair authorizations. */
public final class LicenseClockRepairVerifier {
    public static final String TYPE = "massdb-license-clock-repair+jws";
    public static final int MAX_COMPACT_LENGTH = 16 * 1024;
    public static final long MAX_WINDOW_SECONDS = 86400L;
    private static final Set<String> HEADER_FIELDS = fields("typ", "alg", "kid");
    private static final Set<String> CLAIM_FIELDS = fields("schema_version", "product", "deployment_id", "repair_id",
            "nonce", "clock_epoch", "repair_authorization_version", "leader_term", "issued_at", "not_before",
            "expires_at");
    private static final ObjectMapper JSON = LicenseCodec.strictMapper(4, MAX_COMPACT_LENGTH, 1024, 128);
    private final Map<String, PublicKey> repairKeys;

    /** The caller supplies only purpose=time_repair keys, never the general license key set. */
    public LicenseClockRepairVerifier(Map<String, PublicKey> repairKeys) {
        this.repairKeys = LicenseCodec.copyEd25519Keys(repairKeys,
                "Repair-purpose key set required", "Invalid repair-purpose key");
    }

    /** Does not consult either the polluted watermark or wall time. */
    public Ticket verify(String compact) throws LicenseRepairException {
        if (compact == null || compact.isEmpty() || compact.length() > MAX_COMPACT_LENGTH) {
            throw invalid();
        }
        String[] parts = LicenseCodec.splitCompactJws(compact);
        if (parts == null) {
            throw invalid();
        }
        JsonNode header = object(decode(parts[0]));
        if (!LicenseCodec.hasExactFields(header, HEADER_FIELDS)
                || !TYPE.equals(header.path("typ").textValue())
                || !"Ed25519".equals(header.path("alg").textValue())) {
            throw invalid();
        }
        String kid = text(header, "kid", 128);
        PublicKey key = repairKeys.get(kid);
        if (key == null) {
            throw new LicenseRepairException(LicenseRepairException.Code.UNTRUSTED_REPAIR_KEY);
        }
        byte[] signature = decode(parts[2]);
        try {
            if (!LicenseCodec.verifyEd25519(key, parts[0], parts[1], signature)) {
                throw invalid();
            }
        } catch (SignatureException e) {
            throw invalid();
        } catch (GeneralSecurityException e) {
            throw new LicenseRepairException(LicenseRepairException.Code.VERIFICATION_UNAVAILABLE);
        }
        JsonNode claims = object(decode(parts[1]));
        if (!LicenseCodec.hasExactFields(claims, CLAIM_FIELDS)
                || number(claims, "schema_version", 1, 1) != 1
                || !"MassDB SQL".equals(claims.path("product").textValue())) {
            throw invalid();
        }
        UUID deployment = uuid(claims, "deployment_id");
        UUID repairId = uuid(claims, "repair_id");
        UUID term = uuid(claims, "leader_term");
        String nonce = text(claims, "nonce", 43);
        if (decode(nonce).length != 32) {
            throw invalid();
        }
        long epoch = number(claims, "clock_epoch", 0, Long.MAX_VALUE - 1);
        long authorization = number(claims, "repair_authorization_version", 1, Long.MAX_VALUE - 1);
        long issued = number(claims, "issued_at", 0, LicenseVerifier.MAX_EPOCH_SECOND);
        long from = number(claims, "not_before", 0, LicenseVerifier.MAX_EPOCH_SECOND);
        long until = number(claims, "expires_at", 0, LicenseVerifier.MAX_EPOCH_SECOND);
        if (from >= until || until - from > MAX_WINDOW_SECONDS || issued > until) {
            throw invalid();
        }
        try {
            return new Ticket(deployment, repairId, term, nonce, epoch, authorization, issued, from, until, kid,
                    LicenseCodec.sha256HexAscii(compact));
        } catch (GeneralSecurityException e) {
            throw new LicenseRepairException(LicenseRepairException.Code.VERIFICATION_UNAVAILABLE);
        }
    }

    public static final class Ticket {
        private final UUID deploymentId;
        private final UUID repairId;
        private final UUID leaderTerm;
        private final String nonce;
        private final long clockEpoch;
        private final long repairAuthorizationVersion;
        private final long issuedAt;
        private final long notBefore;
        private final long expiresAt;
        private final String keyId;
        private final String fingerprint;

        private Ticket(UUID deploymentId, UUID repairId, UUID leaderTerm, String nonce, long clockEpoch,
                long repairAuthorizationVersion, long issuedAt, long notBefore, long expiresAt, String keyId,
                String fingerprint) {
            this.deploymentId = deploymentId;
            this.repairId = repairId;
            this.leaderTerm = leaderTerm;
            this.nonce = nonce;
            this.clockEpoch = clockEpoch;
            this.repairAuthorizationVersion = repairAuthorizationVersion;
            this.issuedAt = issuedAt;
            this.notBefore = notBefore;
            this.expiresAt = expiresAt;
            this.keyId = keyId;
            this.fingerprint = fingerprint;
        }

        public UUID getDeploymentId() {
            return deploymentId;
        }

        public UUID getRepairId() {
            return repairId;
        }

        public UUID getLeaderTerm() {
            return leaderTerm;
        }

        public String getNonce() {
            return nonce;
        }

        public long getClockEpoch() {
            return clockEpoch;
        }

        public long getRepairAuthorizationVersion() {
            return repairAuthorizationVersion;
        }

        public long getIssuedAt() {
            return issuedAt;
        }

        public long getNotBefore() {
            return notBefore;
        }

        public long getExpiresAt() {
            return expiresAt;
        }

        public String getKeyId() {
            return keyId;
        }

        public String getFingerprint() {
            return fingerprint;
        }
    }

    private static Set<String> fields(String... fields) {
        return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(fields)));
    }

    private static String text(JsonNode node, String name, int max) throws LicenseRepairException {
        JsonNode value = node.get(name);
        if (value == null || !value.isTextual() || !LicenseText.matches(value.textValue(), max, true)) {
            throw invalid();
        }
        return value.textValue();
    }

    private static long number(JsonNode node, String name, long min, long max) throws LicenseRepairException {
        JsonNode value = node.get(name);
        if (value == null || !value.isIntegralNumber() || !value.canConvertToLong()
                || value.longValue() < min || value.longValue() > max) {
            throw invalid();
        }
        return value.longValue();
    }

    private static UUID uuid(JsonNode node, String name) throws LicenseRepairException {
        UUID parsed = LicenseCodec.parseCanonicalUuid(text(node, name, 36));
        if (parsed == null) {
            throw invalid();
        }
        return parsed;
    }

    private static byte[] decode(String text) throws LicenseRepairException {
        try {
            return LicenseCodec.decodeCanonicalBase64Url(text);
        } catch (IllegalArgumentException e) {
            throw invalid();
        }
    }

    private static JsonNode object(byte[] bytes) throws LicenseRepairException {
        try {
            return LicenseCodec.parseStrictObject(JSON, bytes);
        } catch (IOException e) {
            throw invalid();
        }
    }

    private static LicenseRepairException invalid() {
        return new LicenseRepairException(LicenseRepairException.Code.INVALID_TICKET);
    }
}
