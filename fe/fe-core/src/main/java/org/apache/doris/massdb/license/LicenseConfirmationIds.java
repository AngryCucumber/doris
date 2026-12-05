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
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

/** Bounded confirmation hints. A hint establishes neither signature validity nor a committed fact. */
public final class LicenseConfirmationIds {
    private static final ObjectMapper JSON = LicenseCodec.strictMapper(
            4, LicenseClockRepairVerifier.MAX_COMPACT_LENGTH, 1024, 128);

    private LicenseConfirmationIds() {
    }

    /**
     * The key id named in a compact JWS header, for diagnostics of an isolated slot only. The value is bounded and
     * restricted to the key-id alphabet; it is never used to select a key. Malformed input yields null.
     */
    public static String keyIdHint(String compact) {
        if (compact == null || compact.isEmpty() || compact.length() > LicenseVerifier.MAX_COMPACT_LENGTH) {
            return null;
        }
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3 || !LicenseCodec.isBase64UrlChars(parts[0])) {
            return null;
        }
        try {
            JsonNode fields = LicenseCodec.parseStrictObject(JSON, Base64.getUrlDecoder().decode(parts[0]));
            JsonNode kid = fields.get("kid");
            return kid != null && kid.isTextual() && LicenseText.matches(kid.textValue(), 128, true)
                    ? kid.textValue() : null;
        } catch (IOException | IllegalArgumentException ignored) {
            return null;
        }
    }

    /**
     * Extract only the candidate's canonical receipt locator after an unknown transport outcome.
     * Never use this value to accept a repair, publish state, or report success. Malformed input
     * provides no hint; parser/provider diagnostics containing certificate bytes are discarded.
     */
    public static String repairIdHint(String compact) {
        if (compact == null || compact.isEmpty() || compact.length() > LicenseClockRepairVerifier.MAX_COMPACT_LENGTH) {
            return null;
        }
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3 || !LicenseCodec.isBase64UrlChars(parts[0])
                || !LicenseCodec.isBase64UrlChars(parts[1]) || !LicenseCodec.isBase64UrlChars(parts[2])) {
            return null;
        }
        try {
            JsonNode claims = LicenseCodec.parseStrictObject(JSON, LicenseCodec.decodeCanonicalBase64Url(parts[1]));
            JsonNode id = claims.get("repair_id");
            UUID parsed = id != null && id.isTextual() ? LicenseCodec.parseCanonicalUuid(id.textValue()) : null;
            return parsed != null ? parsed.toString() : null;
        } catch (IOException | IllegalArgumentException ignored) {
            return null;
        }
    }

    /** Attach a safe receipt locator (fingerprint or repair_id) to an UNKNOWN error response body. */
    static void attachUnknownHint(Map<String, Object> body, LicenseManager.Action action, String payload,
            boolean includeValidate) {
        try {
            if (action == LicenseManager.Action.IMPORT
                    || (includeValidate && action == LicenseManager.Action.VALIDATE)) {
                body.put("fingerprint", LicenseVerifier.fingerprint(payload));
            } else if (action == LicenseManager.Action.IMPORT_RECEIPT && LicenseText.isHex64(payload)) {
                body.put("fingerprint", payload);
            } else if (action == LicenseManager.Action.CLOCK_REPAIR_RECEIPT && LicenseCodec.isCanonicalUuid(payload)) {
                body.put("repair_id", payload);
            } else if (action == LicenseManager.Action.CLOCK_REPAIR) {
                String repairId = repairIdHint(payload);
                if (repairId != null) {
                    body.put("repair_id", repairId);
                }
            }
        } catch (Exception ignored) {
            // An invalid or oversized candidate has no trustworthy confirmation identifier.
        }
    }
}
