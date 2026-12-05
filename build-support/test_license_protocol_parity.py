#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""Tests for cross-language license protocol schema parity verification."""

import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "check_license_protocol_parity",
    Path(__file__).with_name("check-license-protocol-parity.py"),
)
parity = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(parity)


class LicenseProtocolParityTest(unittest.TestCase):
    def _copy_fixture(self, dest):
        rel_paths = [
            "dist/license-protocol-schema.json",
            "fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseVerifier.java",
            "fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseClockRepairVerifier.java",
            "fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseTrustStore.java",
            "fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseText.java",
            "fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseQueryStatus.java",
            "fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseErrorCode.java",
            "tools/license-issuer/license_issuer.py",
            "tools/license-issuer/license_sql_import.py",
            "ui/src/api/license.ts",
            "ui/public/locales/en-us.json",
            "ui/public/locales/zh-cn.json",
        ]
        for rel in rel_paths:
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, target)

    def test_repository_matches_single_source_of_truth_schema(self):
        self.assertEqual([], parity.check_parity(REPO_ROOT))

    def test_detects_repair_size_limit_drift_in_sql_helper(self):
        with tempfile.TemporaryDirectory(prefix="massdb-parity-") as tmp:
            root = Path(tmp)
            self._copy_fixture(root)
            helper = root / "tools/license-issuer/license_sql_import.py"
            helper.write_text(
                helper.read_text(encoding="utf-8").replace("MAX_REPAIR_BYTES = 16 * 1024", "MAX_REPAIR_BYTES = 64 * 1024"),
                encoding="utf-8",
            )
            errors = parity.check_parity(root)
            self.assertTrue(any("license_sql_import.LIMITS[clock-repair]" in err for err in errors), errors)

    def test_detects_missing_safe_reason_and_locale_drift(self):
        with tempfile.TemporaryDirectory(prefix="massdb-parity-") as tmp:
            root = Path(tmp)
            self._copy_fixture(root)
            api_ts = root / "ui/src/api/license.ts"
            api_ts.write_text(api_ts.read_text(encoding="utf-8").replace("'HTTPS_REQUIRED', ", ""), encoding="utf-8")
            zh_path = root / "ui/public/locales/zh-cn.json"
            zh = json.loads(zh_path.read_text(encoding="utf-8"))
            del zh["license"]["errors"]["HTTPS_REQUIRED"]
            zh_path.write_text(json.dumps(zh, ensure_ascii=False, indent=2), encoding="utf-8")
            errors = parity.check_parity(root)
            self.assertTrue(any("TypeScript SAFE_REASONS" in err for err in errors), errors)
            self.assertTrue(any("en-us vs zh-cn license.errors" in err for err in errors), errors)

    def test_detects_unicode_table_drift_between_java_and_schema(self):
        with tempfile.TemporaryDirectory(prefix="massdb-parity-") as tmp:
            root = Path(tmp)
            self._copy_fixture(root)
            text_java = root / "fe/fe-core/src/main/java/org/apache/doris/massdb/license/LicenseText.java"
            text_java.write_text(
                text_java.read_text(encoding="utf-8").replace("{0x00ad, 0x00ad}, ", ""),
                encoding="utf-8",
            )
            errors = parity.check_parity(root)
            self.assertTrue(any("Java LicenseText.FORBIDDEN" in err for err in errors), errors)


if __name__ == "__main__":
    unittest.main()
