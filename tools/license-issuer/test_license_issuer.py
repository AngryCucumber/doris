#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""Protocol tests using temporary random keys and public RFC test keys, never production keys."""

import base64
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("license_issuer", Path(__file__).with_name("license_issuer.py"))
issuer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(issuer)
OPENSSL = os.environ.get("MASSDB_TEST_OPENSSL", "/usr/bin/openssl")


def claims():
    return {
        "schema_version": 1,
        "policy_version": 1,
        "license_id": "test-license",
        "issuer": "Test Issuer",
        "customer_id": "Test Customer",
        "edition": "Enterprise Test",
        "product": "MassDB SQL",
        "deployment_id": "c9b82051-a34e-455b-bff3-2f09306c6aa8",
        "issued_at": 1700000000,
        "not_before": 1700000010,
        "expires_at": 1800000000,
        "sequence": 1,
        "features": ["DATA_QUERY"],
        "limits": {"max_fe_nodes": 3, "max_be_nodes": 10},
    }


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def challenge():
    return {
        "schema_version": 1, "product": "MassDB SQL", "deployment_id": claims()["deployment_id"],
        "nonce": b64(bytes(range(32))), "clock_epoch": 0, "repair_authorization_version": 1,
        "leader_term": "26ecdeab-acf9-4f5a-a27e-2b25eb53701f", "observed_wall_at": 1700000000,
        "observed_high_water_at": 4070908800, "valid_for_seconds": 86400,
    }


class LicenseIssuerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = issuer.OpenSsl(OPENSSL)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="massdb-license-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"
        issuer.generate_keys(self.openssl, self.private, self.public)
        self.claims_file = self.root / "claims.json"
        self.claims_file.write_text(json.dumps(claims()), encoding="utf-8")
        self.certificate = self.root / "test.massdb-license"

    def sign(self):
        return issuer.sign(self.openssl, self.claims_file, self.private, "test-key", self.certificate)

    def verify(self, **kwargs):
        return issuer.verify(self.openssl, self.certificate, self.public, "test-key", **kwargs)

    def raw_sign(self, payload, header=None):
        header = header or b'{"alg":"Ed25519","typ":"massdb-license+jws","kid":"test-key"}'
        message = (b64(header) + "." + b64(payload)).encode("ascii")
        message_path = self.root / "raw-message"
        message_path.write_bytes(message)
        signature = self.openssl.run(["pkeyutl", "-sign", "-rawin", "-inkey", str(self.private),
                                     "-in", str(message_path)])
        self.certificate.write_bytes(message + b"." + b64(signature).encode("ascii"))

    def test_sign_verify_time_boundaries_and_private_permissions(self):
        result = self.sign()
        self.assertEqual("SIGNED", result["status"])
        self.assertNotIn("certificate", result)
        self.assertEqual(0o600, stat.S_IMODE(self.private.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(self.certificate.stat().st_mode))
        self.assertTrue(self.private.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(self.public.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----"))
        for at, expected in [(1700000009, "NOT_YET_VALID"), (1700000010, "VALID"),
                             (1799999999, "VALID"), (1800000000, "EXPIRED")]:
            with self.subTest(at=at):
                verified = self.verify(at=at, deployment_id=claims()["deployment_id"])
                self.assertEqual(expected, verified["time_status"])
                self.assertTrue(verified["signature_valid"])

    def test_verification_uses_original_json_bytes(self):
        # Spaces and source key order are deliberately different from issuer serialization.
        self.raw_sign(json.dumps(claims(), indent=2).encode("utf-8"))
        self.assertTrue(self.verify(at=1700000100)["signature_valid"])

    def test_tampered_limit_expiry_signature_wrong_key_and_kid(self):
        self.sign()
        original = self.certificate.read_text()
        header, payload, signature = original.split(".")
        for name in ("limits", "expires_at"):
            changed = claims()
            if name == "limits":
                changed["limits"]["max_be_nodes"] = 999
            else:
                changed["expires_at"] += 100000000
            self.certificate.write_text(header + "." + b64(json.dumps(changed).encode()) + "." + signature)
            with self.subTest(name=name), self.assertRaises(issuer.IssuerError):
                self.verify()
        raw_signature = bytearray(base64.urlsafe_b64decode(signature + "=="))
        raw_signature[0] ^= 1
        self.certificate.write_text(header + "." + payload + "." + b64(raw_signature))
        with self.assertRaises(issuer.IssuerError):
            self.verify()
        self.certificate.write_text(original)
        other_private, other_public = self.root / "other-private", self.root / "other-public"
        issuer.generate_keys(self.openssl, other_private, other_public)
        with self.assertRaises(issuer.IssuerError):
            issuer.verify(self.openssl, self.certificate, other_public, "test-key")
        with self.assertRaises(issuer.IssuerError):
            issuer.verify(self.openssl, self.certificate, self.public, "wrong-key")
        with self.assertRaises(issuer.IssuerError):
            self.verify(deployment_id="00000000-0000-0000-0000-000000000000")

    def test_claim_bounds_and_type_confusion(self):
        invalid = [
            ("schema_version", 2), ("policy_version", True), ("product", "other"),
            ("sequence", 0), ("sequence", 9223372036854775808), ("sequence", "1"),
            ("sequence", 1.0), ("issued_at", -1), ("issued_at", 1800000001),
            ("not_before", 1800000000), ("expires_at", 253402300800),
            ("deployment_id", claims()["deployment_id"].upper()), ("license_id", ""),
            ("license_id", "has space"), ("license_id", "x" * 257),
            ("issuer", " leading"), ("customer_id", "trailing "), ("edition", "a\nb"),
            ("features", ["DATA_QUERY", "DATA_QUERY"]), ("features", ["bad feature"]),
            ("features", ["x" * 129]), ("features", ["X" + str(n) for n in range(129)]),
            ("features", [1]), ("features", None),
            ("limits", {"max_fe_nodes": 0, "max_be_nodes": 1}),
            ("limits", {"max_fe_nodes": 1, "max_be_nodes": 2147483648}),
            ("limits", {"max_fe_nodes": 1, "max_be_nodes": True}),
            ("limits", {"max_fe_nodes": 1}),
        ]
        for field, value in invalid:
            candidate = claims()
            candidate[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(issuer.IssuerError):
                issuer.validate_claims(candidate)
        maximum = claims()
        maximum.update(sequence=9223372036854775807, issued_at=253402300799,
                       not_before=253402300798, expires_at=253402300799)
        maximum["limits"] = {"max_fe_nodes": 2147483647, "max_be_nodes": 2147483647}
        maximum["features"] = []
        issuer.validate_claims(maximum)
        for category_character in ("\u200b", "\ud800", "\U000e0001", "\u0085"):
            candidate = claims()
            candidate["license_id"] += category_character
            with self.subTest(character=repr(category_character)), self.assertRaises(issuer.IssuerError):
                issuer.validate_claims(candidate)
        candidate = claims()
        candidate["license_id"] = "\U0001f600" * 129
        with self.assertRaises(issuer.IssuerError):
            issuer.validate_claims(candidate)

    def test_signed_duplicate_json_unknown_fields_and_headers_are_rejected(self):
        valid = json.dumps(claims()).encode()
        variants = [valid.replace(b'"sequence": 1', b'"sequence": 1, "sequence": 2'),
                    valid.replace(b'"max_be_nodes": 10', b'"max_be_nodes": 10, "max_be_nodes": 11'),
                    valid.replace(b'"sequence": 1', b'"sequence": 1.0'),
                    valid.replace(b'"sequence": 1', b'"sequence": NaN'),
                    valid[:-1] + b', "unknown": 1}', valid.decode().encode("utf-16")]
        for payload in variants:
            self.raw_sign(payload)
            with self.subTest(payload_length=len(payload)), self.assertRaises(issuer.IssuerError):
                self.verify()
        header = {"alg": "Ed25519", "typ": "massdb-license+jws", "kid": "test-key"}
        bad_headers = []
        for name, value in [("crit", []), ("jwk", {}), ("jku", "https://example.invalid/key"),
                            ("b64", False), ("zip", "DEF"), ("alg", "none"), ("alg", "EdDSA"),
                            ("typ", "other"), ("kid", "test-key ")]:
            bad = dict(header)
            bad[name] = value
            bad_headers.append(json.dumps(bad).encode())
        bad_headers.append(json.dumps(header).encode()[:-1] + b', "kid": "test-key"}')
        for bad in bad_headers:
            self.raw_sign(valid, bad)
            with self.subTest(header=bad), self.assertRaises(issuer.IssuerError):
                self.verify()

    def test_compact_jws_size_encoding_and_signature_length(self):
        self.sign()
        original = self.certificate.read_text()
        parts = original.split(".")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        # A 64-byte signature has four unused bits in its final base64url character.
        alternate = parts[2][:-1] + alphabet[alphabet.index(parts[2][-1]) + 1]
        variants = [original + "\n", original + ".extra", parts[0] + "=." + parts[1] + "." + parts[2],
                    parts[0] + ".." + parts[2], ".".join(parts[:2] + [alternate]),
                    ".".join(parts[:2] + [b64(b"x" * 63)]), "x" * 65537]
        for variant in variants:
            self.certificate.write_text(variant)
            with self.subTest(length=len(variant)), self.assertRaises(issuer.IssuerError):
                self.verify()

    def test_does_not_overwrite_and_rolls_back_partial_output(self):
        original = self.private.read_bytes()
        with self.assertRaises(issuer.IssuerError):
            issuer.generate_keys(self.openssl, self.private, self.root / "new-public")
        self.assertEqual(original, self.private.read_bytes())
        self.assertFalse((self.root / "new-public").exists())
        self.sign()
        certificate = self.certificate.read_bytes()
        with self.assertRaises(issuer.IssuerError):
            self.sign()
        self.assertEqual(certificate, self.certificate.read_bytes())
        target = self.root / "existing-target"
        target.write_bytes(b"keep")
        symlink = self.root / "symlink"
        symlink.symlink_to(target)
        with self.assertRaises(issuer.IssuerError):
            issuer.sign(self.openssl, self.claims_file, self.private, "test-key", symlink)
        self.assertEqual(b"keep", target.read_bytes())
        first_output = self.root / "rollback-private"
        with self.assertRaises(issuer.IssuerError):
            issuer.generate_keys(self.openssl, first_output, self.root / "missing-parent" / "pub")
        self.assertFalse(first_output.exists())
        self.assertEqual([], list(self.root.glob(".license-*")))

    def test_wrong_algorithm_and_failed_openssl_are_sanitized(self):
        rsa_key = self.root / "rsa.pem"
        self.openssl.run(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", str(rsa_key)])
        with self.assertRaises(issuer.IssuerError):
            issuer.sign(self.openssl, self.claims_file, rsa_key, "test-key", self.certificate)
        self.assertFalse(self.certificate.exists())
        result = subprocess.run([sys.executable, str(Path(issuer.__file__)), "--openssl", OPENSSL,
                                 "sign", "--claims", str(self.claims_file), "--private-key", str(rsa_key),
                                 "--kid", "test-key", "--output", str(self.certificate)],
                                capture_output=True, text=True, check=False)
        self.assertEqual(2, result.returncode)
        self.assertNotIn("BEGIN", result.stdout + result.stderr)
        self.assertNotIn("Test Customer", result.stdout + result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        with self.assertRaises(issuer.IssuerError):
            issuer.OpenSsl(str(self.root / "no-openssl"))

    def test_json_resource_limits(self):
        for text in ('{"v":' + "[" * 10 + "0" + "]" * 10 + "}",
                     '{"v":123456789012345678901}', '{"' + "x" * 129 + '":0}',
                     '{"v":"' + "x" * 4097 + '"}', '{"v":"\\ud800"}'):
            with self.subTest(length=len(text)), self.assertRaises(issuer.IssuerError):
                issuer.parse_json(text.encode())

    def test_fixed_unicode_table_is_independent_of_unicode_database(self):
        for accepted in ("客户 中文", "公司😀", "客户🫠", "公司\u0378", "客户\u00a0名称"):
            candidate = claims()
            candidate["customer_id"] = accepted
            issuer.validate_claims(candidate)
        for ranges in (issuer.FORBIDDEN_TEXT_RANGES,):
            for start, end in ranges:
                for point in (start, end):
                    candidate = claims()
                    candidate["customer_id"] = "A" + chr(point) + "B"
                    with self.subTest(point=hex(point)), self.assertRaises(issuer.IssuerError):
                        issuer.validate_claims(candidate)
        for point in (0xFFFE, 0xFFFF, 0x1FFFE, 0x10FFFF):
            with self.subTest(point=hex(point)), self.assertRaises(issuer.IssuerError):
                issuer._text("A" + chr(point), 256, allow_spaces=True)
        for start, end in issuer.WHITESPACE_RANGES:
            for point in (start, end):
                for value, spaces in [("a" + chr(point) + "b", False),
                                      (chr(point) + "b", True), ("a" + chr(point), True)]:
                    with self.subTest(point=hex(point), spaces=spaces), self.assertRaises(issuer.IssuerError):
                        issuer._text(value, 256, allow_spaces=spaces)
        candidate = claims()
        candidate["customer_id"] = "客户🫠"
        self.claims_file.write_text(json.dumps(candidate), encoding="utf-8")
        self.sign()
        self.assertTrue(self.verify(at=1700000100)["signature_valid"])

    def test_date_conversion_offsets_boundaries_and_invalid_forms(self):
        for value in ("2026-01-01T00:00:00Z", "2026-01-01T08:00:00+08:00",
                      "2025-12-31T19:00:00-05:00"):
            self.assertEqual(1767225600, issuer.parse_datetime(value))
        self.assertEqual(0, issuer.parse_datetime("1970-01-01T00:00:00Z"))
        self.assertEqual(253402300799, issuer.parse_datetime("9999-12-31T23:59:59Z"))
        for invalid in ("2026-01-01", "2026-01-01T00:00:00", "2026-01-01 00:00:00Z",
                        "2026-01-01T00:00:00z", "2026-01-01T00:00:00+0800",
                        "2026-01-01T00:00:00.1Z", "2026-01-01T00:00:00-00:00",
                        "2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00+08:60",
                        "2026-02-29T00:00:00Z", "2024-12-31T23:59:60Z",
                        "1969-12-31T23:59:59Z", "9999-12-31T23:59:59-01:00", 1):
            with self.subTest(value=invalid), self.assertRaises(issuer.IssuerError):
                issuer.parse_datetime(invalid)

    def test_prepare_claims_uses_request_identity_and_explicit_zone(self):
        request = {"schema_version": 1, "product": "MassDB SQL", "deployment_id": claims()["deployment_id"],
                   "registered_fe_nodes": 3, "registered_be_nodes": 7}
        request_file = self.root / "request.json"
        request_file.write_text(json.dumps(request), encoding="utf-8")
        output = self.root / "prepared.json"
        args = [request_file, output, "new-license", "Issuer", "客户😀", "Enterprise", 2,
                "2026-01-01T08:00:00+08:00", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z",
                ["DATA_QUERY"], 3, 10]
        self.assertEqual("CLAIMS_PREPARED", issuer.prepare_claims(*args)["status"])
        prepared = issuer.parse_json(output.read_bytes())
        self.assertEqual(request["deployment_id"], prepared["deployment_id"])
        self.assertEqual(1767225600, prepared["issued_at"])
        self.assertEqual(0o600, stat.S_IMODE(output.stat().st_mode))
        with self.assertRaises(issuer.IssuerError):
            issuer.prepare_claims(*args)
        output.unlink()
        for field, value in [("registered_fe_nodes", 4), ("registered_be_nodes", 11),
                             ("registered_be_nodes", True),
                             ("deployment_id", None), ("schema_version", 2), ("secret", "bad")]:
            invalid = dict(request)
            invalid[field] = value
            request_file.write_text(json.dumps(invalid), encoding="utf-8")
            with self.subTest(field=field), self.assertRaises(issuer.IssuerError):
                issuer.prepare_claims(*args)
            self.assertFalse(output.exists())

    def test_trust_export_rotation_purposes_and_no_private_material(self):
        manifest_file = self.root / "trust.json"
        issuer.export_trust(self.openssl, self.public, "test-key", "license", manifest_file)
        first = issuer.parse_json(manifest_file.read_bytes())
        issuer.validate_trust_manifest(first)
        self.assertEqual(1, len(first["keys"]))
        self.assertNotIn(b"PRIVATE", manifest_file.read_bytes())
        self.assertEqual(0o644, stat.S_IMODE(manifest_file.stat().st_mode))
        repair_private, repair_public = self.root / "repair-private", self.root / "repair-public"
        issuer.generate_keys(self.openssl, repair_private, repair_public)
        rotated = self.root / "rotated.json"
        issuer.export_trust(self.openssl, repair_public, "repair-key", "time_repair", rotated, manifest_file)
        complete = issuer.parse_json(rotated.read_bytes())
        self.assertEqual(first["keys"][0], complete["keys"][0])
        self.assertEqual("time_repair", complete["keys"][1]["purpose"])
        for key, kid, purpose in [(self.public, "test-key", "license"),
                                  (self.public, "shared-key", "time_repair"),
                                  (self.private, "private-key", "license")]:
            with self.subTest(purpose=purpose, kid=kid), self.assertRaises(issuer.IssuerError):
                issuer.export_trust(self.openssl, key, kid, purpose, self.root / "rejected.json", manifest_file)
        self.assertFalse((self.root / "rejected.json").exists())

    def test_trust_manifest_strict_shapes_and_bounds(self):
        output = self.root / "trust.json"
        issuer.export_trust(self.openssl, self.public, "key", "license", output)
        good = issuer.parse_json(output.read_bytes())
        invalid = [{"schema_version": True, "keys": good["keys"]},
                   {"schema_version": 1, "keys": []}, {"schema_version": 1, "keys": good["keys"] * 33},
                   {"schema_version": 1, "keys": good["keys"], "extra": 1}]
        for field, value in [("purpose", "admin"), ("public_key_spki", "x"),
                             ("public_key_spki", 1), ("kid", "\u00a0key"), ("private_key", "secret")]:
            entry = dict(good["keys"][0])
            entry[field] = value
            invalid.append({"schema_version": 1, "keys": [entry]})
        for candidate in invalid:
            with self.subTest(candidate_fields=list(candidate)), self.assertRaises(issuer.IssuerError):
                issuer.validate_trust_manifest(candidate)

    def test_authenticated_renewal_and_rotation(self):
        self.sign()
        renewed = claims()
        renewed.update(sequence=2, license_id="renewed-license", not_before=1750000000, expires_at=1900000000)
        self.claims_file.write_text(json.dumps(renewed), encoding="utf-8")
        new_private, new_public = self.root / "new-private", self.root / "new-public"
        issuer.generate_keys(self.openssl, new_private, new_public)
        output = self.root / "renewed.license"
        issuer.sign(self.openssl, self.claims_file, new_private, "rotated-key", output,
                    self.certificate, self.public, "test-key", 1700000100)
        self.assertTrue(issuer.verify(self.openssl, output, new_public, "rotated-key", 1800000000)["signature_valid"])
        for field, value in [("sequence", 1), ("license_id", "test-license"), ("customer_id", "Other")]:
            candidate = dict(renewed)
            candidate[field] = value
            self.claims_file.write_text(json.dumps(candidate), encoding="utf-8")
            with self.subTest(field=field), self.assertRaises(issuer.IssuerError):
                issuer.sign(self.openssl, self.claims_file, new_private, "rotated-key", self.root / "bad-renewal",
                            self.certificate, self.public, "test-key", 1700000100)
        self.assertFalse((self.root / "bad-renewal").exists())
        # Reductions are replacement facts, not preflight failures.
        for field, value, expected in [
                ("expires_at", 1799999999, [{"code": "EXPIRY_SHORTENED", "previous_expires_at": 1800000000,
                                            "expires_at": 1799999999}]),
                ("features", [], [{"code": "FEATURES_REMOVED", "features": ["DATA_QUERY"]}]),
                ("limits", {"max_fe_nodes": 2, "max_be_nodes": 10},
                 [{"code": "FE_LIMIT_REDUCED", "previous_limit": 3, "limit": 2}])]:
            candidate = dict(renewed)
            candidate[field] = value
            self.claims_file.write_text(json.dumps(candidate), encoding="utf-8")
            target = self.root / ("reduced-" + field)
            with self.subTest(field=field):
                result = issuer.sign(self.openssl, self.claims_file, new_private, "rotated-key", target,
                                     self.certificate, self.public, "test-key", 1700000100)
                self.assertEqual("SIGNED", result["status"])
                self.assertEqual(expected, result["changes"])
                self.assertEqual(0, result["coverage_gap_seconds"])
                self.assertTrue(target.exists())
        renewed["not_before"] = 1800000010
        self.claims_file.write_text(json.dumps(renewed), encoding="utf-8")
        with_gap = issuer.sign(self.openssl, self.claims_file, new_private, "rotated-key", self.root / "gap.license",
                               self.certificate, self.public, "test-key", 1700000100)
        self.assertEqual(10, with_gap["coverage_gap_seconds"])
        self.assertEqual([{"code": "COVERAGE_GAP", "gap_seconds": 10}], with_gap["changes"])

    def test_renewal_discards_pending_and_reports_gap_and_removed_features(self):
        old = claims()
        old["not_before"] = 1750000000
        candidate = claims()
        candidate.update(sequence=2, license_id="renewed-license", not_before=1750000001, expires_at=1900000000)
        discarded = [{"code": "PENDING_DISCARDED", "license_id": "test-license", "sequence": 1}]
        self.assertEqual(discarded, issuer.check_renewal(candidate, old, 1700000100))
        candidate["not_before"] = 1750000000
        self.assertEqual(discarded, issuer.check_renewal(candidate, old, 1700000100))
        candidate.update(features=[], not_before=1800000001)
        self.assertEqual([{"code": "COVERAGE_GAP", "gap_seconds": 1},
                          {"code": "FEATURES_REMOVED", "features": ["DATA_QUERY"]}],
                         issuer.check_renewal(candidate, old, 1800000000))
        # A gap already in the past is not reported: FE would make the candidate active immediately.
        self.assertEqual([{"code": "FEATURES_REMOVED", "features": ["DATA_QUERY"]}],
                         issuer.check_renewal(candidate, old, 1800000001))

    def test_renewal_node_reduction_reports_changes_before_and_after_expiry(self):
        old = claims()
        for limits in ({"max_fe_nodes": 2, "max_be_nodes": 10},
                       {"max_fe_nodes": 3, "max_be_nodes": 5},
                       {"max_fe_nodes": 2, "max_be_nodes": 5}):
            candidate = claims()
            candidate.update(sequence=2, license_id="smaller-renewal", expires_at=1900000000,
                             limits=limits)
            reduced = [{"code": code, "previous_limit": old["limits"][key], "limit": limits[key]}
                       for key, code in (("max_fe_nodes", "FE_LIMIT_REDUCED"), ("max_be_nodes", "BE_LIMIT_REDUCED"))
                       if limits[key] < old["limits"][key]]
            for at in (old["not_before"] - 1, old["expires_at"] - 1, old["expires_at"], old["expires_at"] + 1):
                expected = list(reduced)
                if at < old["not_before"]:
                    expected.append({"code": "PENDING_DISCARDED", "license_id": "test-license", "sequence": 1})
                with self.subTest(limits=limits, at=at):
                    self.assertEqual(expected, issuer.check_renewal(candidate, old, at))

    def test_expired_renewal_keeps_identity_and_sequence_checks(self):
        old = claims()
        for field, value in [("product", "other"), ("deployment_id", "00000000-0000-0000-0000-000000000000"),
                             ("customer_id", "Other"), ("sequence", 1), ("license_id", old["license_id"])]:
            candidate = claims()
            candidate.update(sequence=2, license_id="smaller-renewal", expires_at=1900000000,
                             limits={"max_fe_nodes": 2, "max_be_nodes": 5})
            candidate[field] = value
            with self.subTest(field=field), self.assertRaises(issuer.IssuerError):
                issuer.check_renewal(candidate, old, old["expires_at"])

    def test_authenticated_reduced_renewal_and_following_renewal(self):
        self.sign()
        smaller = claims()
        smaller.update(sequence=2, license_id="smaller-renewal", not_before=1800000000,
                       expires_at=1900000000, limits={"max_fe_nodes": 2, "max_be_nodes": 5})
        self.claims_file.write_text(json.dumps(smaller), encoding="utf-8")
        output = self.root / "smaller.license"
        # One second before the previous certificate expires the reduced renewal is still signed.
        result = issuer.sign(self.openssl, self.claims_file, self.private, "test-key", output,
                             self.certificate, self.public, "test-key", 1799999999)
        self.assertEqual("SIGNED", result["status"])
        self.assertEqual(0, result["coverage_gap_seconds"])
        self.assertEqual([{"code": "FE_LIMIT_REDUCED", "previous_limit": 3, "limit": 2},
                          {"code": "BE_LIMIT_REDUCED", "previous_limit": 10, "limit": 5}], result["changes"])
        verified = issuer.verify(self.openssl, output, self.public, "test-key", 1800000000,
                                 smaller["deployment_id"])
        self.assertTrue(verified["signature_valid"])
        self.assertEqual("VALID", verified["time_status"])
        self.assertEqual(smaller, issuer.parse_certificate(output.read_bytes(), "test-key")[0])
        following = dict(smaller)
        following.update(sequence=3, license_id="following-renewal", expires_at=2000000000)
        self.claims_file.write_text(json.dumps(following), encoding="utf-8")
        following_output = self.root / "following.license"
        issuer.sign(self.openssl, self.claims_file, self.private, "test-key", following_output,
                    output, self.public, "test-key", 1850000000)
        self.assertEqual("VALID", issuer.verify(self.openssl, following_output, self.public,
                                               "test-key", 1950000000)["time_status"])

    def test_renewal_rejects_unverified_previous_and_partial_arguments(self):
        self.sign()
        old = self.certificate.read_bytes()
        parts = old.split(b".")
        bad_signature = bytearray(base64.urlsafe_b64decode(parts[2] + b"=="))
        bad_signature[0] ^= 1
        self.certificate.write_bytes(b".".join(parts[:2]) + b"." + b64(bad_signature).encode())
        candidate = claims()
        candidate["sequence"] = 2
        self.claims_file.write_text(json.dumps(candidate), encoding="utf-8")
        for previous_args in [(self.certificate, self.public, "test-key"),
                              (self.certificate, None, None), (None, self.public, "test-key")]:
            with self.subTest(arguments=len(previous_args)), self.assertRaises(issuer.IssuerError):
                issuer.sign(self.openssl, self.claims_file, self.private, "test-key", self.root / "renewal",
                            *previous_args, at=1700000100)

    def test_repair_sign_verify_binding_and_poisoned_high_water_independence(self):
        challenge_file = self.root / "challenge.json"
        original = challenge()
        challenge_file.write_text(json.dumps(original), encoding="utf-8")
        issuer.repair_sign(self.openssl, challenge_file, self.private, "repair-key", self.certificate,
                           "7c2aa6bc-078f-499e-bd31-b5874fcc5b05", 1700000000, 1700000000, 1700086400)
        for at, expected in [(1699999999, "OUTSIDE_REPAIR_WINDOW"), (1700000000, "VALID"),
                             (1700086399, "VALID"), (1700086400, "OUTSIDE_REPAIR_WINDOW")]:
            result = issuer.repair_verify(self.openssl, self.certificate, self.public,
                                          "repair-key", challenge_file, at)
            self.assertEqual(expected, result["time_status"])
        with self.assertRaises(issuer.IssuerError):
            issuer.verify(self.openssl, self.certificate, self.public, "repair-key", 1700000000)
        for field, value in [("deployment_id", "00000000-0000-0000-0000-000000000000"),
                             ("nonce", b64(b"n" * 32)), ("clock_epoch", 1),
                             ("repair_authorization_version", 2),
                             ("leader_term", "00000000-0000-0000-0000-000000000000")]:
            changed = dict(original)
            changed[field] = value
            challenge_file.write_text(json.dumps(changed), encoding="utf-8")
            with self.subTest(field=field), self.assertRaises(issuer.IssuerError):
                issuer.repair_verify(self.openssl, self.certificate, self.public, "repair-key", challenge_file,
                                     1700000000)

    def test_repair_challenge_and_authorization_strict_validation(self):
        for field, value in [("schema_version", True), ("nonce", b64(b"n" * 31)),
                             ("nonce", b64(b"n" * 32) + "="), ("clock_epoch", -1),
                             ("clock_epoch", issuer.MAX_SEQUENCE), ("repair_authorization_version", 0),
                             ("repair_authorization_version", issuer.MAX_SEQUENCE),
                             ("observed_wall_at", -1), ("observed_high_water_at", issuer.MAX_EPOCH_SECOND + 1),
                             ("valid_for_seconds", 86401), ("license", {}), ("product", "Other")]:
            changed = challenge()
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(issuer.IssuerError):
                issuer.validate_challenge(changed)
        payload = {name: value for name, value in challenge().items() if name in issuer.REPAIR_NAMES}
        payload.update(repair_id="7c2aa6bc-078f-499e-bd31-b5874fcc5b05", issued_at=1700000000,
                       not_before=1700000000, expires_at=1700086400)
        issuer.validate_repair(payload)
        for field, value in [("expires_at", 1700086401), ("expires_at", 1700000000),
                             ("issued_at", 1700086401), ("repair_id", "not-uuid"), ("limits", {})]:
            changed = dict(payload)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(issuer.IssuerError):
                issuer.validate_repair(changed)

    def test_repair_wrong_type_signature_and_duplicate_challenge_rejected(self):
        challenge_file = self.root / "challenge.json"
        challenge_file.write_text(json.dumps(challenge()), encoding="utf-8")
        self.sign()
        with self.assertRaises(issuer.IssuerError):
            issuer.repair_verify(self.openssl, self.certificate, self.public, "test-key", challenge_file)
        self.certificate.unlink()
        issuer.repair_sign(self.openssl, challenge_file, self.private, "repair-key", self.certificate,
                           "7c2aa6bc-078f-499e-bd31-b5874fcc5b05", 1700000000, 1700000000, 1700000100)
        data = self.certificate.read_bytes().split(b".")
        signature = bytearray(base64.urlsafe_b64decode(data[2] + b"=="))
        signature[1] ^= 1
        self.certificate.write_bytes(b".".join(data[:2]) + b"." + b64(signature).encode())
        with self.assertRaises(issuer.IssuerError):
            issuer.repair_verify(self.openssl, self.certificate, self.public, "repair-key", challenge_file)
        challenge_file.write_text(json.dumps(challenge())[:-1] + ', "clock_epoch": 2}', encoding="utf-8")
        with self.assertRaises(issuer.IssuerError):
            issuer.repair_sign(self.openssl, challenge_file, self.private, "repair-key", self.root / "rejected",
                               "7c2aa6bc-078f-499e-bd31-b5874fcc5b05", 1700000000, 1700000000, 1700000100)

    def test_cli_date_conversion_needs_no_openssl_and_errors_are_sanitized(self):
        command = [sys.executable, str(Path(issuer.__file__)), "--openssl", "/nonexistent/openssl"]
        success = subprocess.run([*command, "date-to-epoch", "--date", "2026-01-01T08:00:00+08:00"],
                                 capture_output=True, text=True, check=False)
        self.assertEqual(0, success.returncode, success.stderr)
        self.assertEqual({"epoch_seconds": 1767225600}, json.loads(success.stdout))
        rejected = subprocess.run([*command, "date-to-epoch", "--date", "customer-secret"],
                                  capture_output=True, text=True, check=False)
        self.assertEqual(2, rejected.returncode)
        self.assertNotIn("customer-secret", rejected.stderr + rejected.stdout)

    def test_cli_prepare_sign_renew_trust_and_repair_commands(self):
        command = [sys.executable, str(Path(issuer.__file__)), "--openssl", OPENSSL]

        def run(*args):
            result = subprocess.run([*command, *map(str, args)], capture_output=True, text=True, check=False)
            self.assertEqual(0, result.returncode, result.stderr)
            return json.loads(result.stdout)

        request = self.root / "deployment.json"
        request.write_text(json.dumps({"schema_version": 1, "product": "MassDB SQL",
                                      "deployment_id": claims()["deployment_id"],
                                      "registered_fe_nodes": 3, "registered_be_nodes": 7}), encoding="utf-8")
        prepared = self.root / "prepared.json"
        self.assertEqual("CLAIMS_PREPARED", run(
            "prepare-claims", "--request", request, "--output", prepared, "--license-id", "cli-license",
            "--issuer", "Issuer", "--customer-id", "Customer", "--edition", "Enterprise", "--sequence", "1",
            "--issued-at", "2026-01-01T00:00:00Z", "--not-before", "2026-01-01T08:00:00+08:00",
            "--expires-at", "2027-01-01T00:00:00Z", "--max-fe-nodes", "3", "--max-be-nodes", "10",
            "--feature", "DATA_QUERY")["status"])
        run("sign", "--claims", prepared, "--private-key", self.private, "--kid", "test-key",
            "--output", self.certificate)
        renewal = issuer.parse_json(prepared.read_bytes())
        renewal.update(sequence=2, license_id="cli-renewal", expires_at=1830297600)
        prepared.write_text(json.dumps(renewal), encoding="utf-8")
        result = run("sign", "--claims", prepared, "--private-key", self.private, "--kid", "test-key",
                     "--output", self.root / "renewed", "--previous", self.certificate,
                     "--previous-public-key", self.public, "--previous-kid", "test-key", "--at", "1767225600")
        self.assertEqual(0, result["coverage_gap_seconds"])
        self.assertEqual([], result["changes"])
        shorter = dict(renewal, sequence=3, license_id="cli-shorter", expires_at=1790000000,
                       limits={"max_fe_nodes": 3, "max_be_nodes": 7})
        prepared.write_text(json.dumps(shorter), encoding="utf-8")
        noticed = subprocess.run([*command, "sign", "--claims", str(prepared), "--private-key", str(self.private),
                                  "--kid", "test-key", "--output", str(self.root / "shorter"),
                                  "--previous", str(self.root / "renewed"), "--previous-public-key",
                                  str(self.public), "--previous-kid", "test-key", "--at", "1767225600"],
                                 capture_output=True, text=True, check=False)
        self.assertEqual(0, noticed.returncode, noticed.stderr)
        self.assertEqual(["EXPIRY_SHORTENED", "BE_LIMIT_REDUCED"],
                         [change["code"] for change in json.loads(noticed.stdout)["changes"]])
        self.assertEqual("License issuer notice: renewal changes EXPIRY_SHORTENED, BE_LIMIT_REDUCED\n",
                         noticed.stderr)
        self.assertEqual("TRUST_EXPORTED", run("export-trust", "--public-key", self.public,
                         "--kid", "test-key", "--purpose", "license", "--output", self.root / "trust.json")["status"])
        # A trust manifest only counts for FEs once the issuer's trust key has signed it.
        trust_private = self.root / "trust-private.pem"
        trust_public = self.root / "trust-public.pem"
        run("keygen", "--private-key", trust_private, "--public-key", trust_public)
        signed_trust = self.root / "trust.jws"
        signed = run("trust-sign", "--manifest", self.root / "trust.json", "--private-key", trust_private,
                     "--kid", "trust-key", "--sequence", "2", "--output", signed_trust, "--at", "1767225600")
        self.assertEqual("TRUST_SIGNED", signed["status"])
        self.assertEqual(1, signed["key_count"])
        verified = run("trust-verify", "--manifest-signed", signed_trust, "--public-key", trust_public,
                       "--kid", "trust-key")
        self.assertEqual("TRUST_VERIFIED", verified["status"])
        self.assertEqual(2, verified["sequence"])
        self.assertEqual(1767225600, verified["issued_at"])
        self.assertEqual([{"kid": "test-key", "purpose": "license"}], verified["keys"])
        header, payload, signature = signed_trust.read_text(encoding="ascii").split(".")
        self.assertEqual({"alg": "Ed25519", "kid": "trust-key", "typ": "massdb-trust+jws"},
                         issuer.parse_json(issuer._decode(header)))
        tampered = self.root / "trust-tampered.jws"
        tampered.write_text(header + "." + payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB") + "." + signature,
                            encoding="ascii")
        rejected = subprocess.run([*command, "trust-verify", "--manifest-signed", str(tampered), "--public-key",
                                   str(trust_public), "--kid", "trust-key"], capture_output=True, text=True, check=False)
        self.assertEqual(2, rejected.returncode)
        wrong_key = subprocess.run([*command, "trust-verify", "--manifest-signed", str(signed_trust), "--public-key",
                                    str(self.public), "--kid", "trust-key"], capture_output=True, text=True, check=False)
        self.assertEqual(2, wrong_key.returncode)
        challenge_file = self.root / "challenge.json"
        challenge_file.write_text(json.dumps(challenge()), encoding="utf-8")
        repair = self.root / "repair.jws"
        run("repair-sign", "--challenge", challenge_file, "--repair-id", "7c2aa6bc-078f-499e-bd31-b5874fcc5b05",
            "--issued-at", "2026-01-01T00:00:00Z", "--not-before", "2026-01-01T08:00:00+08:00",
            "--expires-at", "2026-01-02T00:00:00Z", "--private-key", self.private,
            "--kid", "repair-key", "--output", repair)
        result = run("repair-verify", "--certificate", repair, "--challenge", challenge_file,
                     "--public-key", self.public, "--kid", "repair-key", "--at", "1767225600")
        self.assertEqual("VALID", result["time_status"])

    def test_publish_falls_back_to_exclusive_open_when_hardlinks_are_unsupported(self):
        out_a = self.root / "fat-a.bin"
        out_b = self.root / "fat-b.bin"
        with mock.patch.object(issuer.os, "link", side_effect=OSError(errno.EPERM, "Operation not permitted")):
            issuer._publish([(out_a, b"alpha", 0o600), (out_b, b"beta", 0o644)])
            self.assertEqual(b"alpha", out_a.read_bytes())
            self.assertEqual(b"beta", out_b.read_bytes())
            self.assertEqual(0o600, stat.S_IMODE(out_a.stat().st_mode))
            self.assertEqual(0o644, stat.S_IMODE(out_b.stat().st_mode))
            # Existing file is never overwritten even under the fallback path.
            with self.assertRaises(issuer.IssuerError):
                issuer._publish([(out_a, b"replaced", 0o600)])
            self.assertEqual(b"alpha", out_a.read_bytes())
            # Multi-file rollback cleans up already-created outputs on failure.
            rollback_first = self.root / "fat-rollback-1.bin"
            with self.assertRaises(issuer.IssuerError):
                issuer._publish([(rollback_first, b"part1", 0o600),
                                 (self.root / "missing-dir" / "part2.bin", b"part2", 0o600)])
            self.assertFalse(rollback_first.exists())
            self.assertEqual([], list(self.root.glob(".license-*")))

    def test_verify_authenticates_signature_before_parsing_payload_json(self):
        header = b64(b'{"alg":"Ed25519","typ":"massdb-license+jws","kid":"test-key"}')
        bad_payload = b64(b"not-valid-json-at-all{{{")
        bad_sig = b64(bytes(64))
        forged = (header + "." + bad_payload + "." + bad_sig).encode("ascii")
        self.certificate.write_bytes(forged)
        parse_calls = []
        real_parse_json = issuer.parse_json

        def spy_parse_json(raw):
            parse_calls.append(raw)
            return real_parse_json(raw)

        with mock.patch.object(issuer, "parse_json", side_effect=spy_parse_json):
            with self.assertRaises(issuer.IssuerError):
                self.verify()
        # Only the JWS header should have been parsed; payload JSON must never be parsed on invalid signature.
        self.assertEqual(1, len(parse_calls))
        self.assertIn(b'"alg":"Ed25519"', parse_calls[0])

    def test_crlf_pem_keys_and_single_openssl_invocation_per_operation(self):
        crlf_private = self.root / "crlf-private.pem"
        crlf_public = self.root / "crlf-public.pem"
        crlf_private.write_bytes(self.private.read_bytes().replace(b"\n", b"\r\n"))
        crlf_public.write_bytes(self.public.read_bytes().replace(b"\n", b"\r\n"))
        crlf_private.chmod(0o600)

        calls = []
        real_run = self.openssl.run

        def count_run(args):
            calls.append(args[0])
            return real_run(args)

        with mock.patch.object(self.openssl, "run", side_effect=count_run):
            issuer.export_trust(self.openssl, crlf_public, "crlf-key", "license", self.root / "crlf-trust.json")
            self.assertEqual([], calls, "export_trust should validate standard Ed25519 SPKI without spawning openssl")
            issuer.sign(self.openssl, self.claims_file, crlf_private, "crlf-key", self.certificate)
            self.assertEqual(["pkeyutl"], calls, "sign should invoke openssl only once for standard Ed25519 PKCS8")
            calls.clear()
            verified = issuer.verify(self.openssl, self.certificate, crlf_public, "crlf-key", at=1700000100)
            self.assertTrue(verified["signature_valid"])
            self.assertEqual(["pkeyutl"], calls, "verify should invoke openssl only once for standard Ed25519 SPKI")

        # Trailing garbage or multiple PEM blocks must still be rejected.
        trailing = self.root / "trailing.pem"
        trailing.write_bytes(self.public.read_bytes() + b"extra-garbage\n")
        with self.assertRaises(issuer.IssuerError):
            issuer.export_trust(self.openssl, trailing, "bad-key", "license", self.root / "bad-trust.json")

    def test_openssl_accepts_version_3_and_newer_and_rejects_older(self):
        with mock.patch.object(issuer.OpenSsl, "run", return_value=b"OpenSSL 4.0.0 1 Jan 2027\n"):
            backend = issuer.OpenSsl("/fake/openssl4")
            self.assertEqual("/fake/openssl4", backend.executable)
        with mock.patch.object(issuer.OpenSsl, "run", return_value=b"OpenSSL 1.1.1w 11 Sep 2023\n"):
            with self.assertRaises(issuer.IssuerError):
                issuer.OpenSsl("/fake/openssl1")


class LicenseFixedVectorTest(unittest.TestCase):
    """Shared known answers are frozen on disk; tests never regenerate expected signatures."""

    @classmethod
    def setUpClass(cls):
        fixture = (Path(__file__).resolve().parents[2]
                   / "fe/fe-core/src/test/resources/license/ed25519-fixed-vectors.json")
        cls.vectors = json.loads(fixture.read_text(encoding="utf-8"))
        cls.openssl = issuer.OpenSsl(OPENSSL)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="massdb-public-fixed-vectors-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write_keys(self, vector):
        # These two seeds are published by RFC 8032, not newly created operational private keys.
        private_der = bytes.fromhex("302e020100300506032b657004220420" + vector["seed_hex"])
        public_der = bytes.fromhex("302a300506032b6570032100" + vector["public_key_hex"])
        private, public = self.root / "private.pem", self.root / "public.pem"
        for path, label, data in ((private, "PRIVATE KEY", private_der), (public, "PUBLIC KEY", public_der)):
            path.write_text(f"-----BEGIN {label}-----\n" + base64.encodebytes(data).decode("ascii")
                            + f"-----END {label}-----\n", encoding="ascii")
            path.chmod(0o600)
        derived = self.openssl.run(["pkey", "-in", str(private), "-pubout", "-outform", "DER"])
        self.assertEqual(public_der, derived)
        return private, public

    def test_matches_published_rfc8032_known_answers(self):
        for vector in self.vectors["rfc8032"]:
            with self.subTest(vector=vector["name"]):
                private, public = self.write_keys(vector)
                message, signature = self.root / "message", self.root / "signature"
                message.write_bytes(bytes.fromhex(vector["message_hex"]))
                expected = bytes.fromhex(vector["signature_hex"])
                actual = self.openssl.run(["pkeyutl", "-sign", "-rawin", "-inkey", str(private),
                                           "-in", str(message)])
                self.assertEqual(expected, actual)
                signature.write_bytes(expected)
                verify = ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public),
                          "-in", str(message), "-sigfile", str(signature)]
                self.openssl.run(verify)
                signature.write_bytes(bytes([expected[0] ^ 1]) + expected[1:])
                with self.assertRaises(issuer.IssuerError):
                    self.openssl.run(verify)

    def fixed_jws(self, purpose):
        vector = next(item for item in self.vectors["massdb_jws"] if item["purpose"] == purpose)
        rfc = next(item for item in self.vectors["rfc8032"] if item["name"] == vector["key_vector"])
        private, public = self.write_keys(rfc)
        claims = json.loads(vector["payload_utf8"])
        output = self.root / "fixed.jws"
        if purpose == "license":
            claim_file = self.root / "claims.json"
            claim_file.write_text(vector["payload_utf8"], encoding="utf-8")
            issuer.sign(self.openssl, claim_file, private, vector["kid"], output)

            def verify():
                return issuer.verify(self.openssl, output, public, vector["kid"], at=1800000000,
                                     deployment_id=claims["deployment_id"])
        else:
            challenge_file = self.root / "challenge.json"
            challenge_file.write_text(json.dumps(self.vectors["repair_challenge"]), encoding="utf-8")
            issuer.repair_sign(self.openssl, challenge_file, private, vector["kid"], output,
                               claims["repair_id"], claims["issued_at"], claims["not_before"], claims["expires_at"])

            def verify():
                return issuer.repair_verify(self.openssl, output, public, vector["kid"], challenge_file,
                                            at=1800000000)
        self.assertEqual(vector["compact"].encode("ascii"), output.read_bytes())
        self.assertEqual(vector["sha256"], hashlib.sha256(output.read_bytes()).hexdigest())
        self.assertEqual("VALID", verify()["time_status"])
        segments = vector["compact"].split(".")
        self.assertEqual(vector["header_utf8"].encode("utf-8"), issuer._decode(segments[0]))
        self.assertEqual(vector["payload_utf8"].encode("utf-8"), issuer._decode(segments[1]))
        claims["expires_at"] += 1
        output.write_text(segments[0] + "." + b64(json.dumps(claims).encode()) + "." + segments[2], encoding="ascii")
        with self.assertRaises(issuer.IssuerError):
            verify()
        signature = issuer._decode(segments[2])
        output.write_text(segments[0] + "." + segments[1] + "."
                          + b64(signature[:32] + bytes([signature[32] ^ 1]) + signature[33:]), encoding="ascii")
        with self.assertRaises(issuer.IssuerError):
            verify()

    def test_license_signing_exactly_matches_shared_fixed_jws(self):
        self.fixed_jws("license")

    def test_repair_signing_exactly_matches_shared_fixed_jws(self):
        self.fixed_jws("time_repair")

    def test_property_jws_signature_verified_before_payload_parse_and_crlf_pem_50_seeds(self):
        import random

        vector = next(item for item in self.vectors["massdb_jws"] if item["purpose"] == "license")
        rfc = next(item for item in self.vectors["rfc8032"] if item["name"] == vector["key_vector"])
        _, public = self.write_keys(rfc)
        pub_pem = public.read_text(encoding="ascii")
        segments = vector["compact"].split(".")
        raw_sig = bytearray(issuer._decode(segments[2]))

        for seed in range(1, 51):
            rng = random.Random(seed * 0x9E3779B9)
            # 1. CRLF / mixed-line-ending single PEM block always normalizes to identical raw key bytes.
            crlf_pem = pub_pem.replace("\n", "\r\n") if seed % 2 == 0 else pub_pem
            pub_copy = self.root / f"pub_{seed}.pem"
            pub_copy.write_bytes(crlf_pem.encode("ascii"))
            self.assertEqual(
                self.openssl.public_spki_der(public),
                self.openssl.public_spki_der(pub_copy),
            )

            # 2. Tampered signature with corrupt non-JSON payload MUST fail at signature check BEFORE JSON parse.
            bad_payload = b64(bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 48))))
            bad_sig = bytearray(raw_sig)
            bad_sig[rng.randrange(len(bad_sig))] ^= 1 << rng.randrange(8)
            tampered = self.root / f"tampered_{seed}.jws"
            tampered.write_text(f"{segments[0]}.{bad_payload}.{b64(bytes(bad_sig))}", encoding="ascii")
            with self.assertRaises(issuer.IssuerError) as ctx:
                issuer.verify(self.openssl, tampered, pub_copy, vector["kid"], at=1800000000)
            self.assertIn("signature", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
