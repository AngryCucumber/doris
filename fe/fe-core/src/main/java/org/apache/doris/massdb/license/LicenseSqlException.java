// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import org.apache.doris.common.DdlException;
import org.apache.doris.common.ErrorCode;
import org.apache.doris.common.NereidsException;
import org.apache.doris.common.UserException;
import org.apache.doris.persist.gson.GsonUtils;

import com.google.gson.Gson;

import java.util.Map;

/** Typed SQL transport adapter: preserve the structured reason through planner wrappers. */
public final class LicenseSqlException extends UserException {
    private static final Gson JSON = GsonUtils.GSON.newBuilder().serializeNulls().create();
    private final String safeMessage;

    public LicenseSqlException(LicenseManagementException exception) {
        this(exception.getSqlErrorCode(), exception.getBody());
    }

    public LicenseSqlException(int code, Map<String, Object> body) {
        super(JSON.toJson(body));
        safeMessage = super.getDetailMessage();
        setMysqlErrorCode(code == 6200 ? ErrorCode.ERR_LICENSE_QUERY_DENIED
                : code == 6201 ? ErrorCode.ERR_LICENSE_CANDIDATE_INVALID
                : code == 6202 ? ErrorCode.ERR_LICENSE_CONFLICT
                : code == 6204 ? ErrorCode.ERR_LICENSE_HISTORY_UNKNOWN : ErrorCode.ERR_LICENSE_NOT_READY);
    }

    @Override
    public String getMessage() {
        return safeMessage;
    }

    @Override
    public String getDetailMessage() {
        return safeMessage;
    }

    public static LicenseSqlException find(Throwable error) {
        for (int depth = 0; error != null && depth < 16; depth++) {
            if (error instanceof LicenseSqlException) {
                return (LicenseSqlException) error;
            }
            if (error instanceof DdlException) {
                DdlException ddl = (DdlException) error;
                ErrorCode code = ddl.getMysqlErrorCode();
                if (code == ErrorCode.ERR_LICENSE_CONFLICT || code == ErrorCode.ERR_LICENSE_NOT_READY) {
                    // Member APIs retain DdlException signatures; planner wrappers must preserve their license code.
                    String reason = ddl.getDetailMessage();
                    boolean retryable = "LICENSE_NOT_READY".equals(reason)
                            || "LICENSE_MANAGEMENT_BUSY".equals(reason) || "LICENSE_NOT_LEADER".equals(reason);
                    return new LicenseSqlException(code.getCode(),
                            LicenseCodec.orderedMap("reason", reason, "message", reason, "retryable", retryable));
                }
            }
            error = error instanceof NereidsException ? ((NereidsException) error).getException() : error.getCause();
        }
        return null;
    }
}
