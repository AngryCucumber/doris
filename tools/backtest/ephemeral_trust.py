#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Generate run-local ephemeral Ed25519 trust keys and isolated test-only FE JARs.

Follows the repo's documented drill pattern (docs/license-review-20261022.md):
never modifies repository sources or the delivered output/fe/lib/doris-fe.jar.
Instead, generates fresh Ed25519 keypairs via tools/license-issuer/license_issuer.py,
compiles a run-local LicenseTrustStore.class with only the six BUILT_IN_* constants
bound to those ephemeral public keys, packages a run-local doris-fe-ephemeral.jar
under .build-records/backtest-runs/<run_id>/, and removes private keys on cleanup.
"""

import dataclasses
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Dict, List, Optional, Sequence, Tuple
import zipfile

OPENSSL_BIN = "/usr/bin/openssl"


@dataclasses.dataclass
class KeyPair:
    kid: str
    purpose: str
    private_key: Path
    public_key: Path
    spki: str


class EphemeralTrustBundle:
    """Manages ephemeral Ed25519 keypairs, signed trust manifests, certs, and isolated FE JAR."""

    def __init__(
        self,
        repo_root: Path,
        output_dir: Path,
        work_dir: Path,
        java_home: str,
        openssl_bin: str = OPENSSL_BIN,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.output_dir = output_dir.resolve()
        self.work_dir = work_dir.resolve()
        self.java_home = java_home
        self.openssl_bin = openssl_bin
        self.issuer_py = self.repo_root / "tools" / "license-issuer" / "license_issuer.py"
        self.keys_dir = self.work_dir / "keys"
        self.artifacts_dir = self.work_dir / "artifacts"
        self.keys: Dict[str, KeyPair] = {}
        self.fe_jar: Optional[Path] = None
        self.builtin_manifest_bytes: bytes = b""

    def _run_issuer(self, args: Sequence[str]) -> None:
        proc = subprocess.run(
            [sys.executable, str(self.issuer_py), "--openssl", self.openssl_bin, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"license_issuer.py {' '.join(args[:2])} failed (rc={proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )

    def _keygen(self, name: str, kid: str, purpose: str) -> KeyPair:
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        priv = self.keys_dir / f"{name}.priv.pem"
        pub = self.keys_dir / f"{name}.pub.pem"
        tmp_trust = self.keys_dir / f"{name}.trust.json"
        self._run_issuer(["keygen", "--private-key", str(priv), "--public-key", str(pub)])
        os.chmod(priv, 0o600)
        self._run_issuer([
            "export-trust",
            "--public-key", str(pub),
            "--kid", kid,
            "--purpose", purpose,
            "--output", str(tmp_trust),
        ])
        manifest = json.loads(tmp_trust.read_text(encoding="utf-8"))
        spki = manifest["keys"][0]["public_key_spki"]
        kp = KeyPair(kid=kid, purpose=purpose, private_key=priv, public_key=pub, spki=spki)
        self.keys[name] = kp
        return kp

    def build(self, enable_drill_clock_offset: bool = False) -> Path:
        """Generate ephemeral Ed25519 keypairs and package run-local doris-fe-ephemeral.jar."""
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

        # Root built-in ephemeral keys (K1, R1, T1) + rotation test keys (K2, T2, K3)
        k1 = self._keygen("K1", "ephem-lic-1", "license")
        r1 = self._keygen("R1", "ephem-tr-1", "time_repair")
        t1 = self._keygen("T1", "ephem-trust-1", "trust")
        self._keygen("K2", "ephem-lic-2", "license")
        self._keygen("T2", "ephem-trust-2", "trust")
        self._keygen("K3", "ephem-lic-3", "license")

        # Substitute ONLY the six BUILT_IN_* constants in a temporary copy of LicenseTrustStore.java.
        lic_pkg_dir = (
            self.repo_root
            / "fe" / "fe-core" / "src" / "main" / "java"
            / "org" / "apache" / "doris" / "massdb" / "license"
        )
        src_orig = lic_pkg_dir / "LicenseTrustStore.java"
        src_text = src_orig.read_text(encoding="utf-8")
        replacements = [
            ("BUILT_IN_LICENSE_KID", k1.kid),
            ("BUILT_IN_LICENSE_SPKI", k1.spki),
            ("BUILT_IN_TIME_REPAIR_KID", r1.kid),
            ("BUILT_IN_TIME_REPAIR_SPKI", r1.spki),
            ("BUILT_IN_TRUST_KID", t1.kid),
            ("BUILT_IN_TRUST_SPKI", t1.spki),
        ]
        for const_name, new_val in replacements:
            pattern = rf'(static final String {const_name}\s*=\s*")[^"]*(";)'
            updated, count = re.subn(pattern, rf'\g<1>{new_val}\g<2>', src_text, count=1)
            if count != 1:
                raise RuntimeError(f"Failed to substitute {const_name} in LicenseTrustStore.java")
            src_text = updated

        src_dir = self.work_dir / "src" / "org" / "apache" / "doris" / "massdb" / "license"
        classes_dir = self.work_dir / "classes"
        src_dir.mkdir(parents=True, exist_ok=True)
        classes_dir.mkdir(parents=True, exist_ok=True)
        temp_java = src_dir / "LicenseTrustStore.java"
        temp_java.write_text(src_text, encoding="utf-8")
        compile_files = [str(temp_java)]

        if enable_drill_clock_offset:
            clock_src = (lic_pkg_dir / "LicenseClock.java").read_text(encoding="utf-8")
            clock_hook = (
                "String p = System.getProperty(\"massdb.drill.clockOffsetFile\");\n"
                "            if (p != null && !p.isEmpty()) {\n"
                "                try {\n"
                "                    java.nio.file.Path fp = java.nio.file.Paths.get(p);\n"
                "                    if (java.nio.file.Files.isRegularFile(fp)) {\n"
                "                        String raw = new String(java.nio.file.Files.readAllBytes(fp), "
                "java.nio.charset.StandardCharsets.UTF_8).trim();\n"
                "                        if (!raw.isEmpty()) {\n"
                "                            return System.currentTimeMillis() + Long.parseLong(raw);\n"
                "                        }\n"
                "                    }\n"
                "                } catch (Exception ignored) {\n"
                "                }\n"
                "            }\n"
                "            return System.currentTimeMillis();"
            )
            clock_updated, clk_count = re.subn(
                r"return System\.currentTimeMillis\(\);",
                clock_hook,
                clock_src,
                count=1,
            )
            if clk_count != 1:
                raise RuntimeError("Failed to inject drill clock offset hook in temporary LicenseClock.java")
            temp_clock = src_dir / "LicenseClock.java"
            temp_clock.write_text(clock_updated, encoding="utf-8")
            compile_files.append(str(temp_clock))

        base_jar = self.output_dir / "fe" / "lib" / "doris-fe.jar"
        fe_lib = self.output_dir / "fe" / "lib"
        cp = f"{base_jar}:{fe_lib}/*"
        javac_proc = subprocess.run(
            [
                str(Path(self.java_home) / "bin" / "javac"),
                "--release", "8",
                "-encoding", "UTF-8",
                "-proc:none",
                "-cp", cp,
                "-d", str(classes_dir),
                *compile_files,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )
        if javac_proc.returncode != 0:
            raise RuntimeError(
                f"Failed to compile ephemeral LicenseTrustStore.java: {javac_proc.stderr.strip()}"
            )

        compiled_overrides: Dict[str, bytes] = {}
        for cls_file in classes_dir.rglob("*.class"):
            rel = cls_file.relative_to(classes_dir).as_posix()
            compiled_overrides[rel] = cls_file.read_bytes()
        if "org/apache/doris/massdb/license/LicenseTrustStore.class" not in compiled_overrides:
            raise RuntimeError("Missing compiled LicenseTrustStore.class")

        # Keep resource manifest byte-identical to LicenseTrustStore.builtInManifest()
        self.builtin_manifest_bytes = (
            '{"keys":['
            f'{{"kid":"{k1.kid}","public_key_spki":"{k1.spki}","purpose":"license"}},'
            f'{{"kid":"{r1.kid}","public_key_spki":"{r1.spki}","purpose":"time_repair"}}'
            '],"schema_version":1}'
        ).encode("utf-8")
        compiled_overrides["massdb/license/builtin-trust.json"] = self.builtin_manifest_bytes

        out_jar = self.work_dir / "doris-fe-ephemeral.jar"
        tmp_jar = self.work_dir / "doris-fe-ephemeral.jar.tmp"
        with zipfile.ZipFile(base_jar, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
            zout.comment = zin.comment
            replaced = set()
            for item in zin.infolist():
                if item.filename in compiled_overrides:
                    zout.writestr(item.filename, compiled_overrides[item.filename], compress_type=item.compress_type)
                    replaced.add(item.filename)
                else:
                    zout.writestr(item, zin.read(item.filename))
            for rel, raw in compiled_overrides.items():
                if rel not in replaced:
                    zout.writestr(rel, raw, compress_type=zipfile.ZIP_DEFLATED)
        tmp_jar.replace(out_jar)
        self.fe_jar = out_jar
        return out_jar

    def sign_license(
        self,
        deployment_id: str,
        sequence: int,
        max_fe_nodes: int,
        max_be_nodes: int,
        expires_at: int,
        not_before: Optional[int] = None,
        issued_at: Optional[int] = None,
        key_name: str = "K1",
        license_id: Optional[str] = None,
        features: Optional[List[str]] = None,
    ) -> Tuple[str, Path]:
        """Sign a compact JWS license certificate using the named ephemeral license key."""
        now = int(time.time())
        iss_at = issued_at if issued_at is not None else now - 60
        nb = not_before if not_before is not None else now - 60
        kp = self.keys[key_name]
        claims = {
            "schema_version": 1,
            "policy_version": 1,
            "product": "MassDB SQL",
            "license_id": license_id or f"ephem-step2-seq-{sequence}-{key_name}",
            "deployment_id": deployment_id,
            "customer_id": "step2-ephemeral-drill",
            "issuer": "MassDB Ephemeral Test Issuer",
            "edition": "enterprise",
            "sequence": sequence,
            "issued_at": iss_at,
            "not_before": nb,
            "expires_at": expires_at,
            "features": features if features is not None else ["DATA_QUERY"],
            "limits": {
                "max_fe_nodes": max_fe_nodes,
                "max_be_nodes": max_be_nodes,
            },
        }
        claims_path = self.artifacts_dir / f"claims-seq{sequence}-{key_name}.json"
        cert_path = self.artifacts_dir / f"cert-seq{sequence}-{key_name}.jws"
        claims_path.write_text(json.dumps(claims, indent=2) + "\n", encoding="utf-8")
        self._run_issuer([
            "sign",
            "--claims", str(claims_path),
            "--private-key", str(kp.private_key),
            "--kid", kp.kid,
            "--at", str(now),
            "--output", str(cert_path),
        ])
        return cert_path.read_text(encoding="ascii").strip(), cert_path

    def sign_trust_manifest(
        self,
        key_names: Sequence[str],
        signing_key_name: str,
        sequence: int,
        output_name: str,
    ) -> Path:
        """Build a plain trust manifest for `key_names` and sign it as massdb-trust+jws."""
        now = int(time.time())
        signed_path = self.artifacts_dir / f"{output_name}.jws"
        prev_plain: Optional[Path] = None
        for idx, kname in enumerate(key_names):
            kp = self.keys[kname]
            step_plain = self.artifacts_dir / f"{output_name}.plain.{idx}.json"
            args = [
                "export-trust",
                "--public-key", str(kp.public_key),
                "--kid", kp.kid,
                "--purpose", kp.purpose,
                "--output", str(step_plain),
            ]
            if prev_plain is not None:
                args.extend(["--existing", str(prev_plain)])
            self._run_issuer(args)
            prev_plain = step_plain
        assert prev_plain is not None
        signer = self.keys[signing_key_name]
        self._run_issuer([
            "trust-sign",
            "--manifest", str(prev_plain),
            "--private-key", str(signer.private_key),
            "--kid", signer.kid,
            "--sequence", str(sequence),
            "--at", str(now),
            "--output", str(signed_path),
        ])
        return signed_path

    def sign_clock_repair(
        self,
        challenge_obj: Dict[str, object],
        repair_id: str,
        key_name: str = "R1",
        ttl_seconds: int = 3600,
    ) -> Tuple[str, Path]:
        """Sign a compact JWS clock repair certificate bound to a live FE challenge."""
        now = int(time.time())
        def _iso_utc(ts: int) -> str:
            return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        chal_path = self.artifacts_dir / f"challenge-{repair_id}.json"
        out_path = self.artifacts_dir / f"repair-{repair_id}.jws"
        chal_path.write_text(json.dumps(challenge_obj, indent=2) + "\n", encoding="utf-8")
        kp = self.keys[key_name]
        self._run_issuer([
            "repair-sign",
            "--private-key", str(kp.private_key),
            "--kid", kp.kid,
            "--challenge", str(chal_path),
            "--repair-id", repair_id,
            "--issued-at", _iso_utc(now - 30),
            "--not-before", _iso_utc(now - 30),
            "--expires-at", _iso_utc(now + ttl_seconds),
            "--output", str(out_path),
        ])
        return out_path.read_text(encoding="ascii").strip(), out_path

    def cleanup_private_keys(self) -> int:
        """Remove all ephemeral private key files from disk after test completion."""
        removed = 0
        if self.keys_dir.is_dir():
            for pem in self.keys_dir.glob("*.priv.pem"):
                pem.unlink(missing_ok=True)
                removed += 1
        return removed
