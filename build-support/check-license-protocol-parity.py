#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""Verify cross-language parity of MassDB SQL License Protocol v1 against dist/license-protocol-schema.json."""

import importlib.util
import json
from pathlib import Path
import re
import sys


REPO_ROOT = Path(__file__).resolve().parents[1]


def _normalize_ranges(ranges):
    """Merge adjacent/overlapping inclusive [start, end] integer intervals for canonical comparison."""
    pairs = sorted((int(a, 16) if isinstance(a, str) else int(a),
                    int(b, 16) if isinstance(b, str) else int(b))
                   for a, b in ranges)
    merged = []
    for start, end in pairs:
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _eval_int_expr(expr):
    expr = expr.strip().rstrip("Ll").replace("_", "")
    if re.fullmatch(r"[0-9]+(?:\s*\*\s*[0-9]+)*", expr):
        result = 1
        for part in expr.split("*"):
            result *= int(part.strip())
        return result
    raise ValueError(f"Unsupported integer constant expression: {expr!r}")


def _extract_java_int(text, name):
    match = re.search(rf"\b(?:int|long)\s+{re.escape(name)}\s*=\s*([^;]+);", text)
    if not match:
        raise ValueError(f"Java constant {name} not found")
    return _eval_int_expr(match.group(1))


def _extract_java_string(text, name):
    match = re.search(rf'\bString\s+{re.escape(name)}\s*=\s*"([^"]+)"\s*;', text)
    if not match:
        raise ValueError(f"Java string constant {name} not found")
    return match.group(1)


def _extract_java_byte_array_hex(text, name):
    match = re.search(rf"\bbyte\[\]\s+{re.escape(name)}\s*=\s*\{{([^}}]+)\}};", text, re.S)
    if not match:
        raise ValueError(f"Java byte array {name} not found")
    vals = [int(tok, 16) for tok in re.findall(r"0x[0-9a-fA-F]+", match.group(1))]
    return bytes(vals).hex()


def _extract_java_fields_set(text, name):
    match = re.search(rf"\bSet<String>\s+{re.escape(name)}\s*=\s*fields\(([^)]+)\);", text, re.S)
    if not match:
        raise ValueError(f"Java field set {name} not found")
    return sorted(re.findall(r'"([^"]+)"', match.group(1)))


def _extract_java_enum_constants(text):
    cleaned = re.sub(r"//.*", "", text)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S)
    body = re.search(r"public\s+enum\s+\w+\s*\{([^;}]+)", cleaned, re.S)
    if not body:
        raise ValueError("Java enum body not found")
    return sorted(token.strip() for token in body.group(1).split(",") if token.strip())


def _extract_java_forbidden_ranges(text):
    match = re.search(r"FORBIDDEN\s*=\s*\{(.*?)\};", text, re.S)
    if not match:
        raise ValueError("FORBIDDEN table not found in LicenseText.java")
    pairs = re.findall(r"\{\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*\}", match.group(1))
    return _normalize_ranges(pairs)


def _extract_java_whitespace_ranges(text):
    match = re.search(r"private static boolean whitespace\(int point\)\s*\{(.*?)\}", text, re.S)
    if not match:
        raise ValueError("whitespace() not found in LicenseText.java")
    body = match.group(1)
    ranges = []
    for start, end in re.findall(r"point\s*>=\s*(0x[0-9a-fA-F]+)\s*&&\s*point\s*<=\s*(0x[0-9a-fA-F]+)", body):
        ranges.append((start, end))
    for single in re.findall(r"point\s*==\s*(0x[0-9a-fA-F]+)", body):
        ranges.append((single, single))
    return _normalize_ranges(ranges)


def _extract_ts_string_set(text, name):
    match = re.search(rf"const\s+{re.escape(name)}\s*=\s*new\s+Set\(\[(.*?)\]\);", text, re.S)
    if not match:
        raise ValueError(f"TypeScript Set {name} not found")
    return sorted(re.findall(r"'([^']+)'", match.group(1)))


def _load_python_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_parity(repo_root=REPO_ROOT):
    root = Path(repo_root)
    errors = []

    def expect_eq(label, actual, expected):
        if actual != expected:
            errors.append(f"{label}: expected {expected!r}, got {actual!r}")

    schema_path = root / "dist/license-protocol-schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    limits = schema["limits"]
    jws = schema["jws"]
    claims = schema["claims"]

    # 1. Java FE sources
    lic_dir = root / "fe/fe-core/src/main/java/org/apache/doris/massdb/license"
    verifier_java = (lic_dir / "LicenseVerifier.java").read_text(encoding="utf-8")
    repair_java = (lic_dir / "LicenseClockRepairVerifier.java").read_text(encoding="utf-8")
    trust_java = (lic_dir / "LicenseTrustStore.java").read_text(encoding="utf-8")
    text_java = (lic_dir / "LicenseText.java").read_text(encoding="utf-8")
    status_java = (lic_dir / "LicenseQueryStatus.java").read_text(encoding="utf-8")
    error_java = (lic_dir / "LicenseErrorCode.java").read_text(encoding="utf-8")

    expect_eq("Java LicenseVerifier.MAX_COMPACT_LENGTH",
              _extract_java_int(verifier_java, "MAX_COMPACT_LENGTH"), limits["maxCertificateBytes"])
    expect_eq("Java LicenseVerifier.MAX_EPOCH_SECOND",
              _extract_java_int(verifier_java, "MAX_EPOCH_SECOND"), limits["maxEpochSecond"])
    expect_eq("Java LicenseVerifier.MAX_CLAIM_LENGTH",
              _extract_java_int(verifier_java, "MAX_CLAIM_LENGTH"), limits["maxClaimLength"])
    expect_eq("Java LicenseVerifier.MAX_KEY_ID_LENGTH",
              _extract_java_int(verifier_java, "MAX_KEY_ID_LENGTH"), limits["maxKeyIdLength"])
    expect_eq("Java LicenseVerifier.MAX_FEATURE_LENGTH",
              _extract_java_int(verifier_java, "MAX_FEATURE_LENGTH"), limits["maxFeatureLength"])
    expect_eq("Java LicenseVerifier.MAX_FEATURES",
              _extract_java_int(verifier_java, "MAX_FEATURES"), limits["maxFeatures"])
    expect_eq("Java LicenseVerifier.HEADER_FIELDS",
              _extract_java_fields_set(verifier_java, "HEADER_FIELDS"), sorted(jws["headerFields"]))
    expect_eq("Java LicenseVerifier.CLAIM_FIELDS",
              _extract_java_fields_set(verifier_java, "CLAIM_FIELDS"), sorted(claims["license"]))
    expect_eq("Java LicenseVerifier.LIMIT_FIELDS",
              _extract_java_fields_set(verifier_java, "LIMIT_FIELDS"), sorted(claims["limits"]))
    if f'"{jws["types"]["license"]}"' not in verifier_java:
        errors.append("Java LicenseVerifier missing JWS license type")

    expect_eq("Java LicenseClockRepairVerifier.TYPE",
              _extract_java_string(repair_java, "TYPE"), jws["types"]["clockRepair"])
    expect_eq("Java LicenseClockRepairVerifier.MAX_COMPACT_LENGTH",
              _extract_java_int(repair_java, "MAX_COMPACT_LENGTH"), limits["maxRepairBytes"])
    expect_eq("Java LicenseClockRepairVerifier.MAX_WINDOW_SECONDS",
              _extract_java_int(repair_java, "MAX_WINDOW_SECONDS"), limits["repairTtlSeconds"])
    expect_eq("Java LicenseClockRepairVerifier.HEADER_FIELDS",
              _extract_java_fields_set(repair_java, "HEADER_FIELDS"), sorted(jws["headerFields"]))
    expect_eq("Java LicenseClockRepairVerifier.CLAIM_FIELDS",
              _extract_java_fields_set(repair_java, "CLAIM_FIELDS"), sorted(claims["clockRepair"]))

    expect_eq("Java LicenseTrustStore.SIGNED_MANIFEST_TYPE",
              _extract_java_string(trust_java, "SIGNED_MANIFEST_TYPE"), jws["types"]["trustManifest"])
    expect_eq("Java LicenseTrustStore.MAX_MANIFEST_BYTES",
              _extract_java_int(trust_java, "MAX_MANIFEST_BYTES"), limits["maxCertificateBytes"])
    expect_eq("Java LicenseTrustStore.ED25519_PREFIX",
              _extract_java_byte_array_hex(trust_java, "ED25519_PREFIX"), limits["spkiEd25519PrefixHex"])
    trust_no_comments = re.sub(r"/\*.*?\*/", "", re.sub(r"//.*", "", trust_java), flags=re.S)
    purpose_enum = re.search(r"public\s+enum\s+Purpose\s*\{([^;]+);", trust_no_comments, re.S)
    java_purposes = sorted(re.findall(r'\("([a-z_]+)"\)', purpose_enum.group(1))) if purpose_enum else []
    expect_eq("Java LicenseTrustStore.Purpose wireNames", java_purposes, sorted(schema["trustPurposes"]))

    expect_eq("Java LicenseQueryStatus enum",
              _extract_java_enum_constants(status_java), sorted(schema["queryStatuses"]))
    expect_eq("Java LicenseErrorCode enum",
              _extract_java_enum_constants(error_java), sorted(schema["licenseErrorCodes"]))
    expect_eq("Java LicenseText.FORBIDDEN",
              _extract_java_forbidden_ranges(text_java), _normalize_ranges(schema["unicode"]["forbiddenRanges"]))
    expect_eq("Java LicenseText.whitespace",
              _extract_java_whitespace_ranges(text_java), _normalize_ranges(schema["unicode"]["whitespaceRanges"]))

    # 2. Python offline issuer & SQL import helper
    issuer = _load_python_module("_parity_license_issuer", root / "tools/license-issuer/license_issuer.py")
    sql_helper = _load_python_module("_parity_license_sql_import", root / "tools/license-issuer/license_sql_import.py")

    expect_eq("Python license_issuer.MAX_CERTIFICATE_BYTES",
              issuer.MAX_CERTIFICATE_BYTES, limits["maxCertificateBytes"])
    expect_eq("Python license_issuer.MAX_REPAIR_BYTES",
              issuer.MAX_REPAIR_BYTES, limits["maxRepairBytes"])
    expect_eq("Python license_issuer.MAX_EPOCH_SECOND",
              issuer.MAX_EPOCH_SECOND, limits["maxEpochSecond"])
    expect_eq("Python license_issuer.MAX_SEQUENCE",
              issuer.MAX_SEQUENCE, limits["maxSequence"])
    expect_eq("Python license_issuer.MAX_NODES",
              issuer.MAX_NODES, limits["maxNodes"])
    expect_eq("Python license_issuer.REPAIR_TTL_SECONDS",
              issuer.REPAIR_TTL_SECONDS, limits["repairTtlSeconds"])
    expect_eq("Python license_issuer.SPKI_ED25519_PREFIX",
              issuer.SPKI_ED25519_PREFIX.hex(), limits["spkiEd25519PrefixHex"])
    expect_eq("Python license_issuer.CLAIM_NAMES",
              sorted(issuer.CLAIM_NAMES), sorted(claims["license"]))
    expect_eq("Python license_issuer.REPAIR_NAMES",
              sorted(issuer.REPAIR_NAMES), sorted(claims["clockRepair"]))
    expect_eq("Python license_issuer.CHALLENGE_NAMES",
              sorted(issuer.CHALLENGE_NAMES), sorted(claims["clockChallenge"]))
    expect_eq("Python license_issuer.FORBIDDEN_TEXT_RANGES",
              _normalize_ranges(issuer.FORBIDDEN_TEXT_RANGES),
              _normalize_ranges(schema["unicode"]["forbiddenRanges"]))
    expect_eq("Python license_issuer.WHITESPACE_RANGES",
              _normalize_ranges(issuer.WHITESPACE_RANGES),
              _normalize_ranges(schema["unicode"]["whitespaceRanges"]))

    expect_eq("Python license_sql_import.LIMITS[import]",
              sql_helper.LIMITS["import"], limits["maxCertificateBytes"])
    expect_eq("Python license_sql_import.LIMITS[validate]",
              sql_helper.LIMITS["validate"], limits["maxCertificateBytes"])
    expect_eq("Python license_sql_import.LIMITS[clock-repair]",
              sql_helper.LIMITS["clock-repair"], limits["maxRepairBytes"])

    # 3. TypeScript UI client & i18n locales
    api_ts = (root / "ui/src/api/license.ts").read_text(encoding="utf-8")
    ts_statuses = _extract_ts_string_set(api_ts, "SAFE_STATUSES")
    ts_reasons = _extract_ts_string_set(api_ts, "SAFE_REASONS")
    expect_eq("TypeScript SAFE_STATUSES", ts_statuses, sorted(schema["queryStatuses"]))
    expect_eq("TypeScript SAFE_REASONS", ts_reasons, sorted(schema["safeUiReasons"]))

    # Every Java LicenseErrorCode must be represented in SAFE_REASONS as LICENSE_<CODE>.
    missing_reasons = sorted(
        f"LICENSE_{code}" for code in schema["licenseErrorCodes"]
        if f"LICENSE_{code}" not in ts_reasons
    )
    expect_eq("TypeScript SAFE_REASONS covers all LicenseErrorCode", missing_reasons, [])

    en_locale = json.loads((root / "ui/public/locales/en-us.json").read_text(encoding="utf-8"))
    zh_locale = json.loads((root / "ui/public/locales/zh-cn.json").read_text(encoding="utf-8"))
    en_errors = sorted(en_locale["license"]["errors"].keys())
    zh_errors = sorted(zh_locale["license"]["errors"].keys())
    expect_eq("UI en-us vs zh-cn license.errors keys", en_errors, zh_errors)
    en_states = sorted(en_locale["license"]["states"].keys())
    zh_states = sorted(zh_locale["license"]["states"].keys())
    expect_eq("UI en-us license.states keys", en_states, sorted(schema["queryStatuses"]))
    expect_eq("UI zh-cn license.states keys", zh_states, sorted(schema["queryStatuses"]))

    return errors


def main():
    errors = check_parity()
    if errors:
        for item in errors:
            print(f"License protocol parity error: {item}", file=sys.stderr)
        return 1
    print("License protocol parity verified across Java, Python, TypeScript, and UI locales.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
