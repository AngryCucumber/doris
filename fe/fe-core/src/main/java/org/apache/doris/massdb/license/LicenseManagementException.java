// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Structured safe error. Never attach a parser/provider exception containing request input. */
public final class LicenseManagementException extends Exception {
    private static final Set<String> RETRYABLE_REASONS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "LICENSE_NOT_READY", "LICENSE_IMPORT_NOT_READY", "LICENSE_NOT_LEADER", "LICENSE_RATE_LIMITED",
            "LICENSE_MANAGEMENT_BUSY", "LICENSE_METADATA_UNAVAILABLE", "LICENSE_STORE_UNAVAILABLE",
            "LICENSE_STALE_IMPORT_DECISION")));

    private final String reason;
    private final int httpStatus;
    private final int sqlErrorCode;
    private final String sqlState;
    private final int retryAfterSeconds;
    private final Map<String, Object> body;

    public LicenseManagementException(String reason, int httpStatus, String submissionStatus,
            String fingerprint, long committedVersion, long appliedVersion) {
        this(reason, httpStatus, submissionStatus, fingerprint, null, committedVersion, appliedVersion);
    }

    public LicenseManagementException(String reason, int httpStatus, String submissionStatus,
            String fingerprint, String repairId, long committedVersion, long appliedVersion) {
        super(reason);
        if (reason == null || !reason.matches("LICENSE_[A-Z0-9_]+")) {
            throw new IllegalArgumentException("Invalid public license reason");
        }
        this.reason = reason;
        this.httpStatus = httpStatus;
        sqlErrorCode = reason.endsWith("HISTORY_UNAVAILABLE") ? 6204
                : httpStatus == 409 ? 6202 : httpStatus == 429 || httpStatus == 503 ? 6203 : 6201;
        sqlState = sqlErrorCode >= 6203 ? "HY000" : "45000";
        retryAfterSeconds = httpStatus == 429 ? 6 : "LICENSE_NOT_READY".equals(reason) && httpStatus == 503 ? 30 : 0;
        boolean retryable = "COMMITTED".equals(submissionStatus) ? httpStatus == 202
                : "NOT_SUBMITTED".equals(submissionStatus) && RETRYABLE_REASONS.contains(reason);
        Map<String, Object> values = LicenseCodec.orderedMap("reason", reason, "message", reason,
                "retryable", retryable, "submission_status", submissionStatus, "fingerprint", fingerprint);
        if (repairId != null) {
            values.put("repair_id", repairId);
        }
        values.put("committed_version", committedVersion);
        values.put("applied_version", appliedVersion);
        if (retryAfterSeconds > 0) {
            values.put("retry_after_seconds", retryAfterSeconds);
        }
        body = Collections.unmodifiableMap(values);
    }

    public String getReason() {
        return reason;
    }

    public int getHttpStatus() {
        return httpStatus;
    }

    public int getSqlErrorCode() {
        return sqlErrorCode;
    }

    public String getSqlState() {
        return sqlState;
    }

    public int getRetryAfterSeconds() {
        return retryAfterSeconds;
    }

    public Map<String, Object> getBody() {
        return body;
    }
}
