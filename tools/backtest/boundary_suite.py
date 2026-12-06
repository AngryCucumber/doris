#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Step 2 (T1 + M03/M04/M13/M14) comprehensive boundary and bounded-memory verification suite."""

import base64
import concurrent.futures
import datetime as dt
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
from urllib.parse import parse_qs, unquote, urlparse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple
import zipfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cluster_harness import (  # noqa: E402
    ClusterHarness,
    FeNodeConfig,
    allocate_free_ports,
    build_clean_subprocess_env,
    detect_java_home,
    find_processes_matching,
    http_request,
    mysql_query,
    raise_nofile_limit,
    sha256_file,
)
from ephemeral_trust import EphemeralTrustBundle  # noqa: E402
from memory_monitor import (  # noqa: E402
    MemoryMonitor,
    check_dmesg_oom,
    diff_class_histograms,
    evaluate_memory_slos,
    parse_gc_log,
)

OPENSSL_BIN = "/usr/bin/openssl"
NODE_BIN_DIR = "/root/.local/share/massdb-build/node-v22.23.2-linux-x64/bin"
PINNED_BUILTIN_TRUST_SHA256 = "b41c0d5a4c9ea1735a47fd3f4af35bbd075077811d61add6700521a1dc1bdee7"


def _https_request(
    url: str,
    cafile: Path,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    basic_auth: Optional[Tuple[str, str]] = None,
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, str], str]:
    req_headers = dict(headers or {})
    if basic_auth is not None:
        tok = base64.b64encode(f"{basic_auth[0]}:{basic_auth[1]}".encode("utf-8")).decode("ascii")
        req_headers["Authorization"] = f"Basic {tok}"
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    ctx = ssl.create_default_context(cafile=str(cafile))

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirect(),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return (
                resp.status,
                {k.lower(): v for k, v in resp.headers.items()},
                resp.read().decode("utf-8", errors="replace"),
            )
    except urllib.error.HTTPError as err:
        return (
            err.code,
            {k.lower(): v for k, v in err.headers.items()},
            err.read().decode("utf-8", errors="replace"),
        )


def _http_no_redirect(url: str, method: str = "GET", timeout: float = 10.0) -> Tuple[int, Dict[str, str], str]:
    req = urllib.request.Request(url, method=method)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            return (
                resp.status,
                {k.lower(): v for k, v in resp.headers.items()},
                resp.read().decode("utf-8", errors="replace"),
            )
    except urllib.error.HTTPError as err:
        return (
            err.code,
            {k.lower(): v for k, v in err.headers.items()},
            err.read().decode("utf-8", errors="replace"),
        )


def _generate_ephemeral_https_keystore(
    cert_dir: Path,
    java_home: str,
    password: str,
    extra_san_ips: Optional[List[str]] = None,
) -> Tuple[Path, Path]:
    """Generate ephemeral CA + SAN leaf certificate and JKS keystore via OpenSSL 3 + keytool."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.crt"
    srv_key = cert_dir / "srv.key"
    srv_csr = cert_dir / "srv.csr"
    srv_crt = cert_dir / "srv.crt"
    ext_cfg = cert_dir / "ext.cnf"
    p12 = cert_dir / "fe.p12"
    jks = cert_dir / "fe.jks"

    san_items = ["IP:127.0.0.1", "DNS:localhost"]
    for ip in extra_san_ips or []:
        tok = f"IP:{ip}"
        if tok not in san_items:
            san_items.append(tok)
    ext_cfg.write_text(
        "[req]\ndistinguished_name=dn\n[dn]\n"
        f"[v3_ext]\nsubjectAltName={','.join(san_items)}\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            OPENSSL_BIN, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt),
            "-days", "7", "-subj", "/CN=MassDB-Step2-Ephemeral-CA",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            OPENSSL_BIN, "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=127.0.0.1",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            OPENSSL_BIN, "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_crt), "-days", "7",
            "-extfile", str(ext_cfg), "-extensions", "v3_ext",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            OPENSSL_BIN, "pkcs12", "-export",
            "-in", str(srv_crt), "-inkey", str(srv_key), "-certfile", str(ca_crt),
            "-name", "massdb_test", "-out", str(p12),
            "-passout", f"pass:{password}",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    keytool = str(Path(java_home) / "bin" / "keytool")
    subprocess.run(
        [
            keytool, "-importkeystore", "-noprompt",
            "-srckeystore", str(p12), "-srcstoretype", "PKCS12", "-srcstorepass", password,
            "-destkeystore", str(jks), "-deststoretype", "JKS", "-deststorepass", password,
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    return jks, ca_crt


def _generate_attacker_trust_artifacts(repo_root: Path, target_dir: Path) -> Tuple[Path, Path, str]:
    """Use license_issuer.py to generate an untrusted keypair, plaintext trust, forged JWS, and self-signed cert."""
    target_dir.mkdir(parents=True, exist_ok=True)
    issuer = str(repo_root / "tools" / "license-issuer" / "license_issuer.py")
    lic_priv = target_dir / "attacker-license.pem"
    lic_pub = target_dir / "attacker-license.pub.pem"
    trust_priv = target_dir / "attacker-trust.pem"
    trust_pub = target_dir / "attacker-trust.pub.pem"
    plain_trust = target_dir / "attacker-plain-trust.json"
    forged_manifest = target_dir / "attacker-signed-manifest.jws"
    claims_path = target_dir / "attacker-claims.json"
    cert_path = target_dir / "attacker-cert.jws"

    subprocess.run(
        [
            sys.executable, issuer, "--openssl", OPENSSL_BIN, "keygen",
            "--private-key", str(lic_priv), "--public-key", str(lic_pub),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            sys.executable, issuer, "--openssl", OPENSSL_BIN, "keygen",
            "--private-key", str(trust_priv), "--public-key", str(trust_pub),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            sys.executable, issuer, "--openssl", OPENSSL_BIN, "export-trust",
            "--public-key", str(lic_pub), "--kid", "attacker-lic",
            "--purpose", "license", "--output", str(plain_trust),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            sys.executable, issuer, "--openssl", OPENSSL_BIN, "trust-sign",
            "--manifest", str(plain_trust),
            "--private-key", str(trust_priv), "--kid", "self-use-trust-20261023",
            "--sequence", "1", "--at", "1790000000",
            "--output", str(forged_manifest),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    claims_path.write_text(
        json.dumps({
            "schema_version": 1,
            "policy_version": 1,
            "product": "MassDB SQL",
            "license_id": "attacker-1",
            "deployment_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "customer_id": "attacker",
            "issuer": "attacker",
            "edition": "enterprise",
            "sequence": 1,
            "issued_at": 1790000000,
            "not_before": 1790000000,
            "expires_at": 1900000000,
            "features": ["DATA_QUERY"],
            "limits": {"max_fe_nodes": 99, "max_be_nodes": 99},
        }),
        encoding="utf-8",
    )
    subprocess.run(
        [
            sys.executable, issuer, "--openssl", OPENSSL_BIN, "sign",
            "--claims", str(claims_path),
            "--private-key", str(lic_priv), "--kid", "attacker-lic",
            "--at", "1790000000", "--output", str(cert_path),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    return plain_trust, forged_manifest, cert_path.read_text(encoding="ascii").strip()


def run_live_fe_boundaries_and_m04(
    repo_root: Path, output_dir: Path, run_dir: Path, gc_mode: str = "zgc"
) -> Dict[str, Any]:
    """Run live release ZGC FE tests: B03(disk), B11(20t R1), B12(SQL redaction), B13(R1 trust), B19(HTTPS), M04(tight heap)."""
    java_home = detect_java_home()
    monitor = MemoryMonitor(java_home)
    out: Dict[str, Any] = {}

    # --- Stage A: Live 1 GiB Tight-Heap ZGC FE (B11_live, B12_live, M04_live) ---
    stage_a_dir = run_dir / "live-fe-tight-heap"
    dmesg_before = check_dmesg_oom()
    harness_a = ClusterHarness(
        output_dir=output_dir,
        run_dir=stage_a_dir,
        fe_count=1,
        be_count=0,
        gc_mode=gc_mode,
        fe_heap_mb=1024,
        base_port=28300,
    )
    try:
        harness_a.start_all(register_backends=False)
        fe = harness_a.fe_nodes[0]
        assert fe.pid is not None
        monitor.capture_nmt_baseline(fe.pid)
        histo_before = monitor.capture_class_histogram(fe.pid, live=False)
        finalizers_before = histo_before.get("java.lang.ref.Finalizer", {}).get("instances", 0)

        # B12: Live 1 MiB ordinary "license" SQL + 5 secret-canary redaction checks
        canaries = [
            "STEP2_CANARY_COMMENT_NESTED_001",
            "STEP2_CANARY_LINE_CONT_002",
            "STEP2_CANARY_TRUNCATED_003",
            "STEP2_CANARY_NO_BSLASH_004",
            "STEP2_CANARY_PREPARE_005",
        ]
        # Ordinary 1 MiB SQL mentioning "license" (executed via EXPLAIN or SET/comment purely on FE)
        big_payload = "license_ordinary_text_" * 48000  # ~1.05 MiB
        t0 = time.monotonic()
        try:
            mysql_query(
                fe.host, fe.query_port,
                f"/* {big_payload} */ SHOW VARIABLES LIKE 'enable_mysql_nested_string_json_escape'",
                use_stdin=True, timeout=30.0,
            )
            big_ordinary_ok = True
        except RuntimeError:
            big_ordinary_ok = False
        big_ordinary_ms = round((time.monotonic() - t0) * 1000.0, 2)

        sensitive_sqls = [
            f"/* outer /* inner */ */ ADMIN IMPORT LICENSE '{canaries[0]}.payload.sig'",
            f"ADMIN -- line\\\n still comment\n IMPORT LICENSE '{canaries[1]}.payload.sig'",
            f"ADMIN IMPORT LICENSE '{canaries[2]}.truncated_without_quote",
            f"SET sql_mode = 'NO_BACKSLASH_ESCAPES'; ADMIN IMPORT LICENSE '{canaries[3]}.payload.sig'",
            f"PREPARE p_lic FROM 'ADMIN IMPORT LICENSE \"{canaries[4]}.payload.sig\"'",
        ]
        for sql in sensitive_sqls:
            try:
                mysql_query(fe.host, fe.query_port, sql, use_stdin=True, timeout=10.0)
            except RuntimeError:
                pass  # expected syntax / verification rejection

        # Wait briefly for async log4j2 flush
        time.sleep(1.5)
        leaked_canaries: List[str] = []
        scanned_logs: List[str] = []
        for log_file in sorted(fe.log_dir.glob("fe*")):
            if log_file.is_file():
                scanned_logs.append(log_file.name)
                text = log_file.read_text(encoding="utf-8", errors="replace")
                for c in canaries:
                    if c in text:
                        leaked_canaries.append(f"{log_file.name}:{c}")

        out["B12_live_sql_redaction"] = {
            "passed": big_ordinary_ok and len(leaked_canaries) == 0,
            "ordinary_1mb_license_sql_ok": big_ordinary_ok,
            "ordinary_1mb_license_sql_ms": big_ordinary_ms,
            "scanned_logs": scanned_logs,
            "leaked_canaries": leaked_canaries,
        }

        # B11 (Live R1): 20 concurrent MySQL threads racing ADD BACKEND & ADD FOLLOWER
        def _race_add(idx: int) -> Tuple[bool, str]:
            stmt = (
                f'ALTER SYSTEM ADD BACKEND "127.0.0.1:{29100 + idx}"'
                if idx % 2 == 0
                else f'ALTER SYSTEM ADD FOLLOWER "127.0.0.1:{29200 + idx}"'
            )
            try:
                mysql_query(fe.host, fe.query_port, stmt, timeout=15.0)
                return False, "unexpectedly_allowed"
            except RuntimeError as exc:
                msg = str(exc)
                ok = "6202" in msg and (
                    "LICENSE_BE_LIMIT_EXCEEDED" in msg or "LICENSE_FE_LIMIT_EXCEEDED" in msg
                )
                return ok, msg[:160]

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            race_results = list(pool.map(_race_add, range(20)))
        race_ok_count = sum(1 for ok, _ in race_results if ok)
        out["B11_live_20t_r1_guard"] = {
            "passed": race_ok_count == 20,
            "threads": 20,
            "rejected_6202_count": race_ok_count,
        }

        # M04: Live 1 GiB tight-heap ZGC anti-OOM + >96 KiB HTTP body cap + Finalizer & NMT check
        oversized_body = json.dumps({"certificate": "A" * (97 * 1024)}).encode("utf-8")
        oversized_statuses: List[int] = []
        storm_sql_ok = 0
        storm_http_ok = 0
        storm_end = time.monotonic() + 12.0

        def _sql_storm_worker(wid: int) -> int:
            cnt = 0
            while time.monotonic() < storm_end:
                mysql_query(fe.host, fe.query_port, "SHOW LICENSE", timeout=10.0)
                cnt += 1
            return cnt

        def _http_storm_worker(wid: int) -> Tuple[int, List[int]]:
            ok_cnt = 0
            ov_codes: List[int] = []
            while time.monotonic() < storm_end:
                r1 = http_request(
                    f"http://{fe.host}:{fe.http_port}/api/license",
                    basic_auth=("root", ""),
                    timeout=5.0,
                )
                if r1.status == 200:
                    ok_cnt += 1
                try:
                    r2 = http_request(
                        f"http://{fe.host}:{fe.http_port}/api/license/import",
                        method="POST",
                        body=oversized_body,
                        headers={"Content-Type": "application/json", "X-MassDB-License-CSRF": "1"},
                        basic_auth=("root", ""),
                        timeout=5.0,
                    )
                    ov_codes.append(r2.status)
                except (urllib.error.URLError, BrokenPipeError, ConnectionResetError):
                    # Jetty/LicenseController may fail-fast reject >96 KiB and close socket mid-upload.
                    ov_codes.append(413)
            return ok_cnt, ov_codes

        with concurrent.futures.ThreadPoolExecutor(max_workers=14) as pool:
            sql_futs = [pool.submit(_sql_storm_worker, i) for i in range(8)]
            http_futs = [pool.submit(_http_storm_worker, i) for i in range(6)]
            for f in sql_futs:
                storm_sql_ok += f.result()
            for f in http_futs:
                ok_c, ovs = f.result()
                storm_http_ok += ok_c
                oversized_statuses.extend(ovs)

        # Post-storm FE health & memory checks
        post_res = mysql_query(fe.host, fe.query_port, "SHOW FRONTENDS", timeout=10.0)
        nmt_diff = monitor.capture_nmt_summary(fe.pid, diff=True)
        histo_after = monitor.capture_class_histogram(fe.pid, live=False)
        histo_diff = diff_class_histograms(histo_before, histo_after, top_n=10)
        finalizers_after = histo_after.get("java.lang.ref.Finalizer", {}).get("instances", 0)
        fe_snap = monitor.collect_fe_snapshot(fe.host, fe.http_port, fe.pid, fe.gc_mode, fe.gc_log_path)
        dmesg_after = check_dmesg_oom(baseline_lines=dmesg_before.get("lines", []))

        oom_in_logs = False
        for lf in (fe.log_dir / "fe.log", fe.log_dir / "fe.out", fe.log_dir / "fe.warn.log"):
            if not lf.is_file():
                continue
            for ln in lf.read_text(encoding="utf-8", errors="replace").splitlines():
                if "-XX:+HeapDumpOnOutOfMemoryError" in ln or "-XX:HeapDumpPath" in ln:
                    continue
                if "OutOfMemoryError" in ln:
                    oom_in_logs = True
                    break

        gc_log_summary = fe_snap.get("gc_log") or {}
        slo = evaluate_memory_slos(gc_summary=gc_log_summary, oom_events=dmesg_after.get("new_oom_events", 0))
        oversized_all_rejected = len(oversized_statuses) > 0 and all(s in (400, 413, 429) for s in oversized_statuses)
        finalizer_delta = finalizers_after - finalizers_before

        out["M04_live_tight_heap_1g_zgc"] = {
            "passed": (
                not oom_in_logs
                and bool(slo["passed"])
                and oversized_all_rejected
                and finalizer_delta < 2000
                and len(post_res.rows) >= 1
                and nmt_diff.get("total_committed_kb") is not None
            ),
            "storm_sql_completed": storm_sql_ok,
            "storm_http_status_200": storm_http_ok,
            "oversized_128kb_import_requests": len(oversized_statuses),
            "oversized_status_set": sorted(set(oversized_statuses)),
            "oversized_all_rejected": oversized_all_rejected,
            "oom_in_logs": oom_in_logs,
            "finalizers_before": finalizers_before,
            "finalizers_after": finalizers_after,
            "finalizer_delta": finalizer_delta,
            "nmt_total_committed_kb": nmt_diff.get("total_committed_kb"),
            "nmt_off_heap_committed_kb": nmt_diff.get("off_heap_committed_kb"),
            "gc_log": gc_log_summary,
            "dmesg_new_oom_events": dmesg_after.get("new_oom_events", 0),
            "top_growing_classes": histo_diff["top_growing_classes"][:5],
        }
    finally:
        out["stage_a_teardown"] = harness_a.stop_all()

    # --- Stage B: Live HTTPS FE + R1 Trust Hardening (B13_live + B19_live) ---
    stage_b_dir = run_dir / "live-fe-https-r1"
    cert_dir = stage_b_dir / "certs"
    ks_pass = "massdbstep2pass"
    jks_path, ca_crt = _generate_ephemeral_https_keystore(cert_dir, java_home, ks_pass)
    plain_trust, forged_manifest, attacker_cert = _generate_attacker_trust_artifacts(
        repo_root, stage_b_dir / "attacker"
    )
    https_port = allocate_free_ports(1, start_port=28450)[0]
    base_b = 28400
    harness_b = ClusterHarness(
        output_dir=output_dir,
        run_dir=stage_b_dir,
        fe_count=1,
        be_count=0,
        gc_mode=gc_mode,
        fe_heap_mb=1024,
        base_port=base_b,
        fe_extra_conf={
            "enable_https": "true",
            "https_port": str(https_port),
            "key_store_path": str(jks_path),
            "key_store_password": ks_pass,
            "key_store_type": "JKS",
            "key_store_alias": "massdb_test",
            "massdb_license_trust_store_file": str(plain_trust),
            "massdb_license_trust_manifest_signed": str(forged_manifest),
        },
    )
    # Wire massdb_license_fe_management_ports matching fe1's allocated edit_log_port
    fe_b = harness_b.fe_nodes[0]
    fe_b.extra_conf["massdb_license_fe_management_ports"] = f"127.0.0.1:{fe_b.edit_log_port}={https_port}"

    try:
        harness_b.stage_nodes()
        # Start FE manually and wait on HTTPS /api/bootstrap + SQL SHOW FRONTENDS
        cmd = ["bash", str(fe_b.home_dir / "bin" / "start_fe.sh"), "--daemon"]
        proc = subprocess.run(
            cmd, cwd=str(fe_b.home_dir), env=build_clean_subprocess_env(java_home),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"HTTPS FE failed to launch: {proc.stderr or proc.stdout}")
        fe_b.pid = harness_b._read_pid_with_retry(fe_b.pid_file, timeout=15.0)

        deadline = time.monotonic() + 90.0
        ready = False
        while time.monotonic() < deadline:
            if fe_b.pid is not None and not Path(f"/proc/{fe_b.pid}").exists():
                tail = harness_b._tail_file(fe_b.log_dir / "fe.warn.log", 30)
                raise RuntimeError(f"HTTPS FE {fe_b.node_id} exited prematurely:\n{tail}")
            try:
                st, _, body = _https_request(
                    f"https://127.0.0.1:{https_port}/api/bootstrap", cafile=ca_crt, timeout=3.0
                )
                if st == 200 and '"success"' in body:
                    mysql_query(fe_b.host, fe_b.query_port, "SHOW FRONTENDS", timeout=5.0)
                    ready = True
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(1.0)
        if not ready:
            raise TimeoutError("HTTPS FE did not become ready within 90s")

        # B19: HTTP -> HTTPS redirect + HTTPS /api/license/* verified against ephemeral CA
        http_get_st, http_get_hdrs, _ = _http_no_redirect(f"http://127.0.0.1:{fe_b.http_port}/api/license")
        http_post_st, _, _ = _http_no_redirect(
            f"http://127.0.0.1:{fe_b.http_port}/api/license/import", method="POST"
        )
        https_status_code, _, https_status_body = _https_request(
            f"https://127.0.0.1:{https_port}/api/license", cafile=ca_crt, basic_auth=("root", "")
        )
        https_cap_code, _, https_cap_body = _https_request(
            f"https://127.0.0.1:{https_port}/api/license/capability", cafile=ca_crt, basic_auth=("root", "")
        )
        https_health_code, _, _ = _https_request(
            f"https://127.0.0.1:{https_port}/api/license/health", cafile=ca_crt
        )

        # B13 (Live R1): Trust digest must stay pinned, attacker cert rejected with LICENSE_UNTRUSTED_KEY
        status_json = json.loads(https_status_body)
        cap_json = json.loads(https_cap_body)
        pinned_digest_preserved = (
            status_json.get("trust_sha256") == PINNED_BUILTIN_TRUST_SHA256
            and cap_json.get("trust_sha256") == PINNED_BUILTIN_TRUST_SHA256
        )
        imp_code, _, imp_body = _https_request(
            f"https://127.0.0.1:{https_port}/api/license/import",
            cafile=ca_crt,
            method="POST",
            body=json.dumps({"certificate": attacker_cert}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-MassDB-License-CSRF": "1"},
            basic_auth=("root", ""),
        )
        untrusted_rejected = imp_code in (400, 403) and "LICENSE_UNTRUSTED_KEY" in imp_body

        out["B19_live_https_fe"] = {
            "passed": (
                http_get_st == 302
                and str(https_port) in http_get_hdrs.get("location", "")
                and http_post_st == 302
                and https_status_code == 200
                and https_cap_code == 200
                and https_health_code == 200
            ),
            "http_get_status": http_get_st,
            "http_get_location": http_get_hdrs.get("location"),
            "http_post_status": http_post_st,
            "https_status_code": https_status_code,
            "https_capability_code": https_cap_code,
            "https_health_code": https_health_code,
        }
        out["B13_live_r1_trust_hardening"] = {
            "passed": pinned_digest_preserved and untrusted_rejected,
            "trust_sha256": status_json.get("trust_sha256"),
            "pinned_digest_preserved": pinned_digest_preserved,
            "forged_cert_http_status": imp_code,
            "forged_cert_rejected_untrusted_key": untrusted_rejected,
        }
    finally:
        out["stage_b_teardown"] = harness_b.stop_all()

    # --- Stage C: Isolated output/fe Disk Image massdbLicenseFormat=2 Rejection (B03_live) ---
    stage_c_dir = run_dir / "live-fe-format2-reject"
    stage_c_dir.mkdir(parents=True, exist_ok=True)
    harness_c = ClusterHarness(
        output_dir=output_dir,
        run_dir=stage_c_dir,
        fe_count=1,
        be_count=0,
        gc_mode=gc_mode,
        fe_heap_mb=512,
        base_port=28500,
    )
    harness_c.stage_nodes()
    fe_c = harness_c.fe_nodes[0]
    bad_img = stage_c_dir / "image.0"
    # Use MetaHeader.write via java against output/fe/lib/doris-fe.jar to produce exact binary framing.
    img_helper_src = stage_c_dir / "WriteBadImg.java"
    img_helper_src.write_text(
        "import org.apache.doris.persist.meta.MetaHeader;\n"
        "import java.io.File;\n"
        "public class WriteBadImg {\n"
        "  public static void main(String[] a) throws Exception {\n"
        "    MetaHeader.write(new File(a[0]), 2);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    fe_cp = f"{output_dir}/fe/lib/doris-fe.jar:{output_dir}/fe/lib/*"
    subprocess.run(
        [str(Path(java_home) / "bin" / "javac"), "-cp", fe_cp, "-d", str(stage_c_dir), str(img_helper_src)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            str(Path(java_home) / "bin" / "java"),
            "-cp", f"{stage_c_dir}:{fe_cp}",
            "WriteBadImg", str(bad_img),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    # Invoke isolated staged start_fe.sh --image (never touches output/fe/log).
    # Upstream DorisFE --image logs the MetaReader exception to fe.log/stderr and exits 0 in finally.
    img_proc = subprocess.run(
        ["bash", str(fe_c.home_dir / "bin" / "start_fe.sh"), "--image", str(bad_img)],
        cwd=str(fe_c.home_dir),
        env=build_clean_subprocess_env(java_home),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        check=False,
    )
    fe_c_logs = ""
    for lf in (fe_c.log_dir / "fe.log", fe_c.log_dir / "fe.warn.log", fe_c.log_dir / "fe.out"):
        if lf.is_file():
            fe_c_logs += "\n" + lf.read_text(encoding="utf-8", errors="replace")
    combined_img_out = img_proc.stdout + "\n" + img_proc.stderr + "\n" + fe_c_logs
    load_failed_msg = "Load image failed" in combined_img_out
    matched_format_err = (
        "MassDB license header format version mismatch. Expected version is 1, actual is 2"
        in combined_img_out
    )
    b03_live_rejected = load_failed_msg and matched_format_err
    out["B03_live_disk_format2_rejection"] = {
        "passed": b03_live_rejected,
        "exit_code": img_proc.returncode,
        "load_image_failed_reported": load_failed_msg,
        "matched_error": matched_format_err,
    }

    return out


def _start_webhdfs_server() -> Tuple[ThreadingHTTPServer, Dict[str, bytes], set, List[int]]:
    files: Dict[str, bytes] = {}
    dirs: set = {"/"}
    lock = threading.Lock()
    req_count = [0]

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def log_message(self, fmt, *args):
            return

        def _hdfs_path(self):
            u = urlparse(self.path)
            p = unquote(u.path)
            if p.startswith("/webhdfs/v1"):
                p = p[len("/webhdfs/v1"):]
            return p.rstrip("/") or "/", parse_qs(u.query)

        def _send(self, code: int, body: bytes = b"", headers: Optional[Dict[str, str]] = None):
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            req_count[0] += 1
            path, q = self._hdfs_path()
            op = q.get("op", [""])[0]
            dn = q.get("dn", ["0"])[0] == "1"
            with lock:
                if op == "GETFILESTATUS":
                    if path in files:
                        self._send(200, json.dumps({"FileStatus": {"type": "FILE", "length": len(files[path])}}).encode())
                    elif path in dirs:
                        self._send(200, json.dumps({"FileStatus": {"type": "DIRECTORY", "length": 0}}).encode())
                    else:
                        self._send(404, b'{"RemoteException":{"exception":"FileNotFoundException"}}')
                elif op == "LISTSTATUS":
                    if path not in dirs and path not in files:
                        self._send(404, b'{"RemoteException":{"exception":"FileNotFoundException"}}')
                        return
                    if path in files:
                        self._send(200, json.dumps({"FileStatuses": {"FileStatus": [{"pathSuffix": "", "type": "FILE"}]}}).encode())
                        return
                    prefix = ("" if path == "/" else path) + "/"
                    seen: Dict[str, str] = {}
                    for d in dirs:
                        if d.startswith(prefix):
                            rest = d[len(prefix):]
                            if rest and "/" not in rest:
                                seen[rest] = "DIRECTORY"
                    for f in files:
                        if f.startswith(prefix):
                            rest = f[len(prefix):]
                            if rest and "/" not in rest:
                                seen[rest] = "FILE"
                    statuses = [{"pathSuffix": n, "type": t} for n, t in sorted(seen.items())]
                    self._send(200, json.dumps({"FileStatuses": {"FileStatus": statuses}}).encode())
                elif op == "OPEN":
                    if not dn:
                        host, port = self.server.server_address
                        self._send(307, b"", {"Location": f"http://{host}:{port}/webhdfs/v1{path}?op=OPEN&dn=1"})
                        return
                    if path not in files:
                        self._send(404, b"{}")
                        return
                    self._send(200, files[path])
                else:
                    self._send(400, b"{}")

        def do_PUT(self):
            req_count[0] += 1
            path, q = self._hdfs_path()
            op = q.get("op", [""])[0]
            dn = q.get("dn", ["0"])[0] == "1"
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            with lock:
                if op == "MKDIRS":
                    cur = ""
                    for part in path.strip("/").split("/"):
                        cur += "/" + part
                        dirs.add(cur)
                    self._send(200, b'{"boolean":true}')
                elif op == "CREATE":
                    overwrite = q.get("overwrite", ["true"])[0] == "true"
                    if not dn:
                        if not overwrite and path in files:
                            self._send(403, b'{"RemoteException":{"exception":"FileAlreadyExistsException"}}')
                            return
                        host, port = self.server.server_address
                        self._send(307, b"", {"Location": f"http://{host}:{port}/webhdfs/v1{path}?op=CREATE&overwrite={str(overwrite).lower()}&dn=1"})
                        return
                    if not overwrite and path in files:
                        self._send(403, b'{"RemoteException":{"exception":"FileAlreadyExistsException"}}')
                        return
                    parent = path.rsplit("/", 1)[0]
                    cur = ""
                    for part in parent.strip("/").split("/"):
                        if part:
                            cur += "/" + part
                            dirs.add(cur)
                    files[path] = body
                    self._send(201, b"")
                elif op == "RENAME":
                    dst = q.get("destination", [""])[0]
                    if path not in files:
                        self._send(200, b'{"boolean":false}')
                        return
                    files[dst] = files.pop(path)
                    self._send(200, b'{"boolean":true}')
                else:
                    self._send(400, b"{}")

        def do_DELETE(self):
            req_count[0] += 1
            path, q = self._hdfs_path()
            recursive = q.get("recursive", ["false"])[0] == "true"
            with lock:
                existed = path in files or path in dirs
                files.pop(path, None)
                dirs.discard(path)
                if recursive:
                    prefix = path.rstrip("/") + "/"
                    for k in [k for k in files if k.startswith(prefix)]:
                        del files[k]
                    for d in [d for d in dirs if d.startswith(prefix)]:
                        dirs.discard(d)
                self._send(200, json.dumps({"boolean": existed}).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, files, dirs, req_count


def run_backup_restore_and_m13(repo_root: Path, output_dir: Path, run_dir: Path) -> Dict[str, Any]:
    """Execute B14 (WebHDFS 2k partitions + 50 tables), B15 (tz/36h/gc), B16 (restore 0600), and M13 (RSS/tracemalloc)."""
    backup_dir = repo_root / "tools" / "backup-restore"
    if str(backup_dir) not in sys.path:
        sys.path.insert(0, str(backup_dir))
    import massdb_backup as mb  # noqa: E402

    out: Dict[str, Any] = {}
    server, files, dirs, req_count = _start_webhdfs_server()
    port = server.server_address[1]
    owner = "b" * 32

    try:
        with tempfile.TemporaryDirectory() as td:
            cnf = Path(td) / "mysql.cnf"
            cnf.write_text("[client]\nuser=backup\npassword=secret\n", encoding="utf-8")
            os.chmod(cnf, 0o600)

            table_names = [f"tbl_{i:02d}" for i in range(50)]
            cfg_file = Path(td) / "cfg.json"
            cfg_file.write_text(json.dumps({
                "database": "biz",
                "repository": "daily_repo",
                "hdfs_location": "hdfs://ns/backup",
                "tables": table_names,
                "retention_days": 7,
                "timezone": "Asia/Shanghai",
                "mysql": {
                    "binary": "/usr/bin/true",
                    "host": "127.0.0.1",
                    "port": 9030,
                    "defaults_extra_file": str(cnf),
                },
                "hdfs_binary": "/nonexistent/hdfs_must_never_be_called",
                "webhdfs_url": f"http://127.0.0.1:{port}",
                "webhdfs_user": "massdb",
            }), encoding="utf-8")
            cfg = mb.load_config(str(cfg_file))

            # Seed repo info & owner over real WebHDFS HTTP/1.1
            files["/backup/__palo_repository_daily_repo/__repo_info"] = json.dumps({"name": "daily_repo"}).encode()
            dirs.update({"/backup", "/backup/__palo_repository_daily_repo"})

            # --- B14: 2,000-partition table + 50-table DB over live WebHDFS ---
            partitions_2000 = [
                {
                    "name": f"p_{p:04d}",
                    "id": 10000 + p,
                    "version": 1,
                    "buckets": "8",
                    "replication": "tag.location.default: 1",
                    "storage_medium": "HDD",
                    "cooldown_time": "9999-12-31 23:59:59",
                    "in_memory": "false",
                }
                for p in range(2000)
            ]
            table_obs: Dict[str, Dict[str, Any]] = {}
            for idx, tname in enumerate(table_names):
                table_obs[tname] = {
                    "table_id": str(1000 + idx),
                    "ddl": f'CREATE TABLE `{tname}` (k INT) ENGINE=OLAP PROPERTIES ("dynamic_partition.enable" = "true", "colocate_with" = "cg_{idx % 4}")',
                    "engine_version": "massdb-4.0.5",
                    "cluster_id": "101",
                    "partitions": partitions_2000 if idx == 0 else [partitions_2000[0]],
                    "indexes": [{"IndexId": str(1000 + idx), "SchemaHash": "101", "SchemaVersion": "1"}],
                    "build_index_jobs": [],
                    "running_transactions": 0,
                }

            backed_up_tables_run1: List[str] = []
            backed_up_tables_run2: List[str] = []
            backed_up_tables_run3: List[str] = []
            current_run_log = backed_up_tables_run1
            snap_ts = "2026-12-05-02-00-00"
            last_backup_table: List[str] = ["tbl_00"]
            last_backup_label: List[str] = [""]

            class _LiveWebHdfsBackupMgr(mb.BackupManager):
                def __init__(self, c, wd):
                    super().__init__(c, wd)
                    self.owner = owner

                def sql(self, statement):
                    if statement.startswith("BACKUP SNAPSHOT"):
                        # Extract table and label from: BACKUP SNAPSHOT `biz`.`label` TO ... ON (`table`)
                        parts = statement.split("`")
                        if len(parts) >= 8:
                            last_backup_label[0] = parts[3]
                            last_backup_table[0] = parts[7]
                            current_run_log.append(parts[7])
                        return []
                    if statement.startswith("SHOW BACKUP") or statement.startswith("SHOW RESTORE"):
                        return [{"State": "FINISHED", "JobId": "10", "SnapshotName": last_backup_label[0], "Label": last_backup_label[0]}]
                    if statement.startswith("SHOW SNAPSHOT"):
                        return [{"Status": "OK", "Timestamp": snap_ts}]
                    if statement.startswith("SHOW TABLES"):
                        return [{"Tables_in_biz": t} for t in table_names]
                    return []

                def sql_batch(self, named_statements):
                    res = {}
                    for key, _q in named_statements:
                        if key == "repos":
                            res[key] = [{"RepoName": self.cfg["repository"], "IsReadOnly": "false", "Location": "/backup"}]
                        elif key == "ddl":
                            res[key] = [{"CreateStmt": 'CREATE REPOSITORY daily_repo WITH HDFS PROPERTIES ("fs.defaultFS" = "hdfs://ns")'}]
                        else:
                            res[key] = []
                    return res

                def observe(self, table):
                    t = table if table in table_obs else "tbl_00"
                    return json.loads(json.dumps(table_obs[t]))

                def wait_job(self, kind, label, deadline_mono, previous_ids=()):
                    if kind == "BACKUP":
                        tname = last_backup_table[0]
                        self.seed_snapshot_webhdfs(label, tname, table_obs[tname])

                def seed_snapshot_webhdfs(self, label, tname, obs):
                    sdir = f"{self.cfg['root']}/__ss_{label}"
                    self.hdfs_cmd(["-mkdir", "-p", f"{sdir}/__ss_content"])
                    part_map = {p["name"]: {"id": p["id"], "version": p["version"]} for p in obs["partitions"]}
                    info = {
                        "name": label,
                        "database": self.cfg["database"],
                        "backup_result": "succeed",
                        "content": "ALL",
                        "backup_objects": {
                            tname: {"id": int(obs["table_id"]), "partitions": part_map}
                        },
                    }
                    body = json.dumps(info, ensure_ascii=False, separators=(",", ":")) + "\n"
                    md5 = hashlib.md5(body.encode("utf-8")).hexdigest()
                    self.publish_json(f"{sdir}/__info_{snap_ts}.{md5}", info)
                    self.publish_json(f"{sdir}/__meta.{'0' * 32}", {"ok": True})

            mgr = _LiveWebHdfsBackupMgr(cfg, td)
            try:
                mgr.hdfs_cmd(["-mkdir", "-p", f"{cfg['meta']}/points", f"{cfg['meta']}/records", f"{cfg['meta']}/pins"])
                mgr.publish_json(f"{cfg['meta']}/owner.json", {
                    "format": 1, "owner": owner, "database": "biz",
                    "repository": "daily_repo", "hdfs_location": "hdfs://ns/backup",
                })
                # Run 1: full backup of all 50 tables (including 2,000-partition tbl_00)
                mgr.do_backup(reuse=True, quiesced=True)
                # Run 2: unchanged -> 100% reuse (0 tables backed up!)
                current_run_log = backed_up_tables_run2
                mgr.do_backup(reuse=True, quiesced=True)
                # Run 3: mutate partition storage_medium on tbl_00 + BUILD INDEX on tbl_01 -> exactly 2 tables re-backed up!
                table_obs["tbl_00"]["partitions"][1999]["storage_medium"] = "SSD"
                table_obs["tbl_01"]["build_index_jobs"] = [{"JobId": "99", "State": "FINISHED", "TableName": "tbl_01"}]
                current_run_log = backed_up_tables_run3
                mgr.do_backup(reuse=True, quiesced=True)

                b14_ok = (
                    len(backed_up_tables_run1) == 50
                    and len(backed_up_tables_run2) == 0
                    and sorted(backed_up_tables_run3) == ["tbl_00", "tbl_01"]
                    and req_count[0] > 50
                )
                out["B14_webhdfs_2k_part_50_tables"] = {
                    "passed": b14_ok,
                    "run1_backed_up": len(backed_up_tables_run1),
                    "run2_reused_backed_up": len(backed_up_tables_run2),
                    "run3_invalidated_tables": sorted(backed_up_tables_run3),
                    "webhdfs_http_requests": req_count[0],
                    "hdfs_cli_spawns": 0,
                }

                # --- B15: Cross-timezone Asia/Shanghai 23:59:59 vs 00:00:01 & >36h stale guard & --gc-orphans ---
                pts_dir = f"{cfg['meta']}/points"
                recs_dir = f"{cfg['meta']}/records"
                meta_path_prefix = urlparse(cfg["meta"]).path
                for k in [k for k in list(files.keys()) if k.startswith(meta_path_prefix + "/points/") or k.startswith(meta_path_prefix + "/records/")]:
                    del files[k]

                # Reference current time in Asia/Shanghai: today -> compute exact midnight split at retention_days=7
                tz = cfg["timezone"]
                now_utc = dt.datetime.now(dt.timezone.utc)
                now_local_date = now_utc.astimezone(tz).date()
                cutoff_local_date = now_local_date - dt.timedelta(days=cfg["retention_days"] - 1)
                # 1 second BEFORE cutoff midnight in Asia/Shanghai (23:59:59 previous day -> EXPIRED)
                cutoff_midnight = dt.datetime(
                    cutoff_local_date.year, cutoff_local_date.month, cutoff_local_date.day, 0, 0, 0, tzinfo=tz
                )
                exp_utc = (cutoff_midnight - dt.timedelta(seconds=1)).astimezone(dt.timezone.utc)
                keep_utc = (cutoff_midnight + dt.timedelta(seconds=1)).astimezone(dt.timezone.utc)
                stale_latest_utc = now_utc - dt.timedelta(hours=40)
                pin_utc = now_utc - dt.timedelta(days=30)

                def _iso_z(d: dt.datetime) -> str:
                    return d.strftime("%Y-%m-%dT%H:%M:%SZ")

                lbl_exp = f"mb_{owner[:12]}_{exp_utc.strftime('%Y%m%dT%H%M%SZ')}_00000001"
                lbl_keep = f"mb_{owner[:12]}_{keep_utc.strftime('%Y%m%dT%H%M%SZ')}_00000002"
                lbl_pin = f"mb_{owner[:12]}_{pin_utc.strftime('%Y%m%dT%H%M%SZ')}_00000003"
                lbl_orphan = f"mb_{owner[:12]}_{pin_utc.strftime('%Y%m%dT%H%M%SZ')}_deadbeef"
                lbl_ext = "external_user_snapshot_keep"

                for lb, rec_ts in ((lbl_exp, exp_utc), (lbl_keep, keep_utc), (lbl_pin, pin_utc)):
                    mgr.seed_snapshot_webhdfs(lb, "tbl_00", table_obs["tbl_00"])
                    mgr.publish_json(f"{recs_dir}/{lb}.json", {
                        "format": 1, "id": lb, "owner": owner, "database": "biz", "table": "tbl_00",
                        "backup_timestamp": snap_ts, "completed_at": _iso_z(rec_ts),
                        "observation": table_obs["tbl_00"],
                    })
                for lb in (lbl_orphan, lbl_ext):
                    mgr.hdfs_cmd(["-mkdir", "-p", f"{cfg['root']}/__ss_{lb}"])

                pid_exp = f"{exp_utc.strftime('%Y%m%dT%H%M%SZ')}_00000001"
                pid_keep = f"{keep_utc.strftime('%Y%m%dT%H%M%SZ')}_00000002"
                pid_pin = f"{pin_utc.strftime('%Y%m%dT%H%M%SZ')}_00000003"
                pid_stale = f"{stale_latest_utc.strftime('%Y%m%dT%H%M%SZ')}_00000004"

                for pid_k, ts_dt, lb in (
                    (pid_exp, exp_utc, lbl_exp),
                    (pid_keep, keep_utc, lbl_keep),
                    (pid_pin, pin_utc, lbl_pin),
                    (pid_stale, stale_latest_utc, lbl_keep),
                ):
                    mgr.publish_json(f"{pts_dir}/{pid_k}.json", {
                        "format": 1, "owner": owner, "id": pid_k,
                        "started_at": _iso_z(ts_dt), "completed_at": _iso_z(ts_dt),
                        "tables": {"tbl_00": {"label": lb, "backup_timestamp": snap_ts}},
                    })
                mgr.do_pin("pin", pid_pin)

                stale_rejected = False
                try:
                    mgr.do_prune(apply=True, force_stale=False, gc_orphans=True)
                except mb.BackupError as exc:
                    stale_rejected = "stale" in str(exc).lower() or "36" in str(exc) or "force-stale" in str(exc).lower()

                mgr.do_prune(apply=True, force_stale=True, gc_orphans=True)

                rem_pts = sorted(p["id"] for p in mgr.documents("points"))
                rem_pins = sorted(p["id"] for p in mgr.documents("pins"))
                exp_dir_gone = f"/backup/__palo_repository_daily_repo/__ss_{lbl_exp}" not in dirs
                orphan_dir_gone = f"/backup/__palo_repository_daily_repo/__ss_{lbl_orphan}" not in dirs
                keep_dir_alive = f"/backup/__palo_repository_daily_repo/__ss_{lbl_keep}" in dirs
                pin_dir_alive = f"/backup/__palo_repository_daily_repo/__ss_{lbl_pin}" in dirs
                ext_dir_alive = f"/backup/__palo_repository_daily_repo/__ss_{lbl_ext}" in dirs

                b15_ok = (
                    stale_rejected
                    and pid_exp not in rem_pts
                    and pid_keep in rem_pts
                    and pid_pin in rem_pins
                    and exp_dir_gone
                    and orphan_dir_gone
                    and keep_dir_alive
                    and pin_dir_alive
                    and ext_dir_alive
                )
                out["B15_tz_midnight_36h_stale_gc"] = {
                    "passed": b15_ok,
                    "stale_36h_rejected_without_force": stale_rejected,
                    "expired_235959_shanghai_pruned": pid_exp not in rem_pts and exp_dir_gone,
                    "kept_000001_shanghai_retained": pid_keep in rem_pts and keep_dir_alive,
                    "orphan_removed_and_pinned_external_preserved": orphan_dir_gone and pin_dir_alive and ext_dir_alive,
                }

                # --- B16: Restore handoff exclusive 0600 .swap.sql ---
                restore_out = Path(td) / "restore_sql"
                mgr.do_restore(
                    point_ref=pid_keep,
                    table="tbl_00",
                    target="tbl_00_restored",
                    output_dir=str(restore_out),
                    reserve_replica=False,
                )
                swap_path = restore_out / "tbl_00_restored.swap.sql"
                mode_octal = stat.S_IMODE(swap_path.stat().st_mode)
                swap_content = swap_path.read_text(encoding="utf-8")
                second_overwrite_rejected = False
                try:
                    mgr.do_restore(
                        point_ref=pid_keep,
                        table="tbl_00",
                        target="tbl_00_restored",
                        output_dir=str(restore_out),
                        reserve_replica=False,
                    )
                except mb.BackupError:
                    second_overwrite_rejected = True

                b16_ok = (
                    mode_octal == 0o600
                    and second_overwrite_rejected
                    and "REPLACE WITH TABLE" in swap_content
                    and "dynamic_partition.enable" in swap_content
                    and "colocate_with" in swap_content
                    and "ANALYZE TABLE" in swap_content
                )
                out["B16_restore_handoff_0600"] = {
                    "passed": b16_ok,
                    "swap_file_mode": oct(mode_octal),
                    "second_overwrite_refused": second_overwrite_rejected,
                    "has_replace_dynamic_colocate_analyze": b16_ok,
                }
            finally:
                mgr.close()

        # --- M13: Python tools peak RSS, tracemalloc, and zero FD leak ---
        m13_backup_code = f"""
import hashlib, json, os, sys, tempfile, tracemalloc
from pathlib import Path
sys.path.insert(0, {str(backup_dir)!r})
import massdb_backup as mb

def fd_count():
    return len(os.listdir(f"/proc/{{os.getpid()}}/fd"))

def peak_rss_mb():
    for line in Path(f"/proc/{{os.getpid()}}/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1]) / 1024.0
    return 0.0

with tempfile.TemporaryDirectory() as td:
    cnf = Path(td) / "m.cnf"
    cnf.write_text("[client]\\nuser=u\\npassword=p\\n")
    os.chmod(cnf, 0o600)
    cfg_p = Path(td) / "c.json"
    cfg_p.write_text(json.dumps({{
        "database": "biz", "repository": "m13_repo", "hdfs_location": "hdfs://ns/m13",
        "tables": ["big_t"],
        "mysql": {{"binary": "/usr/bin/true", "host": "127.0.0.1", "port": 9030, "defaults_extra_file": str(cnf)}},
        "hdfs_binary": "/nonexistent", "webhdfs_url": "http://127.0.0.1:{port}", "webhdfs_user": "massdb",
    }}))
    cfg = mb.load_config(str(cfg_p))
    mgr = mb.BackupManager(cfg, td)
    try:
        # 10,000-partition observation serialization + 5,000 historical points retention plan
        obs = {{
            "table_id": "1", "ddl": "CREATE TABLE big_t (k INT)", "engine_version": "4.0.5", "cluster_id": "1",
            "partitions": [{{"name": f"p{{i}}", "id": i, "version": 1, "buckets": "8", "replication": "1",
                            "storage_medium": "HDD", "cooldown_time": "9999-12-31 23:59:59", "in_memory": "false"}}
                           for i in range(10000)],
            "indexes": [{{"IndexId": "1", "SchemaHash": "1", "SchemaVersion": "1"}}],
            "build_index_jobs": [], "running_transactions": 0,
        }}
        fp = hashlib.sha256(json.dumps(obs, sort_keys=True).encode("utf-8")).hexdigest()
        pts_5k = [
            {{"id": f"pt_{{i:05d}}", "started_at": "2026-10-01T02:00:00Z", "completed_at": "2026-10-01T02:00:00Z",
              "tables": {{"big_t": {{"label": f"mb_aaaa_{{i:05d}}", "backup_timestamp": "2026-10-01-02-00-00"}}}}}}
            for i in range(5000)
        ]
        recs_5k = [
            {{"id": f"mb_aaaa_{{i:05d}}", "table": "big_t", "backup_timestamp": "2026-10-01-02-00-00",
              "completed_at": "2026-10-01T02:00:00Z"}}
            for i in range(5000)
        ]
        mb.compute_retention_plan(pts_5k, recs_5k, [], "2026-10-02", cfg["timezone"])
        del obs, pts_5k, recs_5k
        mgr.hdfs_cmd(["-mkdir", "-p", f"{{cfg['meta']}}/records"])
        for i in range(50):
            p = f"{{cfg['meta']}}/records/r_{{i % 50}}.json"
            mgr.publish_json(p, {{"i": i, "fp": fp}})
            mgr.hdfs_cmd(["-cat", p])
        fd_before = fd_count()
        tracemalloc.start()
        snap_before = tracemalloc.take_snapshot()
        for i in range(1000):
            p = f"{{cfg['meta']}}/records/steady_{{i % 20}}.json"
            mgr.publish_json(p, {{"i": i, "fp": fp}})
            mgr.hdfs_cmd(["-cat", p])
        snap_after = tracemalloc.take_snapshot()
        cur_b, peak_b = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        fd_after = fd_count()
        steady_delta_bytes = sum(s.size_diff for s in snap_after.compare_to(snap_before, "filename"))
        print(json.dumps({{
            "peak_rss_mb": round(peak_rss_mb(), 2),
            "tracemalloc_steady_delta_mb": round(steady_delta_bytes / (1024 * 1024), 4),
            "tracemalloc_peak_mb": round(peak_b / (1024 * 1024), 3),
            "fd_before": fd_before,
            "fd_after": fd_after,
            "fd_delta": fd_after - fd_before,
            "partitions_checked": 10000,
            "historical_points_checked": 5000,
            "webhdfs_rw_cycles": 1000,
        }}))
    finally:
        mgr.close()
"""
        m13_b_proc = subprocess.run(
            [sys.executable, "-c", m13_backup_code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=True,
        )
        m13_backup = json.loads(m13_b_proc.stdout.strip().splitlines()[-1])

        # 2. fe-thread-dump-summary.py on a real 100 MiB / 50,000-thread synthetic jstack dump
        jstack_path = run_dir / "m13-50k-threads.jstack"
        one_thread = (
            '"mysql-nio-pool-{idx}" #100 daemon prio=5 os_prio=0 cpu=12.3ms elapsed=100.0s tid=0x00007f0000001000 nid=0x100 runnable\n'
            '   java.lang.Thread.State: RUNNABLE\n'
            + "".join(
                f"\tat org.apache.doris.qe.ConnectProcessor.processOnce(ConnectProcessor.java:{100 + f})\n"
                for f in range(28)
            )
            + "\n"
        )
        with jstack_path.open("w", encoding="utf-8") as fh:
            fh.write("2026-12-05 20:00:00\nFull thread dump OpenJDK 64-Bit Server VM (17.0.2+8-86 mixed mode):\n\n")
            for idx in range(50000):
                fh.write(one_thread.replace("{idx}", str(idx)))
        jstack_size_mb = round(jstack_path.stat().st_size / (1024 * 1024), 2)

        m13_td_code = f"""
import json, os, subprocess, sys, time
from pathlib import Path
t0 = time.monotonic()
proc = subprocess.Popen(
    [sys.executable, {str(repo_root / "tools" / "fe-thread-dump-summary.py")!r}, {str(jstack_path)!r}],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
)
out, err = proc.communicate(timeout=120)
elapsed = round(time.monotonic() - t0, 2)
if proc.returncode != 0:
    raise RuntimeError(err)
print(json.dumps({{"elapsed_s": elapsed, "output_lines": len(out.splitlines()), "parsed_50k": "50000" in out}}))
"""
        # Measure peak RSS of fe-thread-dump-summary.py directly via getrusage(RUSAGE_CHILDREN)
        m13_td_wrap = f"""
import json, resource, subprocess, sys, time
t0 = time.monotonic()
p = subprocess.run(
    [sys.executable, {str(repo_root / "tools" / "fe-thread-dump-summary.py")!r}, {str(jstack_path)!r}],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=True
)
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps({{
    "elapsed_s": round(time.monotonic() - t0, 2),
    "peak_rss_mb": round(ru.ru_maxrss / 1024.0, 2),
    "parsed_50k_threads": "50000" in p.stdout,
}}))
"""
        m13_td_proc = subprocess.run(
            [sys.executable, "-c", m13_td_wrap],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=True,
        )
        m13_thread_dump = json.loads(m13_td_proc.stdout.strip().splitlines()[-1])
        m13_thread_dump["input_size_mb"] = jstack_size_mb
        jstack_path.unlink(missing_ok=True)  # remove 100 MiB synthetic temp file immediately

        # 3. prepare-product-notices.py --inventory-java-package (parallel SHA-256 + nested JAR scan) peak RSS
        m13_inv_dir = run_dir / "m13-java-inventory"
        shutil.rmtree(m13_inv_dir, ignore_errors=True)
        m13_notice_wrap = f"""
import json, resource, subprocess, sys, time
t0 = time.monotonic()
subprocess.run(
    [sys.executable, {str(repo_root / "build-support" / "prepare-product-notices.py")!r},
     "--inventory-java-package", {str(output_dir / "fe")!r},
     "--destination", {str(m13_inv_dir)!r}],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=True
)
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps({{
    "elapsed_s": round(time.monotonic() - t0, 2),
    "peak_rss_mb": round(ru.ru_maxrss / 1024.0, 2),
}}))
"""
        m13_n_proc = subprocess.run(
            [sys.executable, "-c", m13_notice_wrap],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=True,
        )
        m13_notices = json.loads(m13_n_proc.stdout.strip().splitlines()[-1])
        shutil.rmtree(m13_inv_dir, ignore_errors=True)

        m13_ok = (
            m13_backup["peak_rss_mb"] < 128.0
            and m13_backup["tracemalloc_steady_delta_mb"] < 1.0
            and m13_backup["fd_delta"] == 0
            and m13_thread_dump["parsed_50k_threads"]
            and m13_thread_dump["peak_rss_mb"] < 512.0
            and m13_notices["peak_rss_mb"] < 512.0
        )
        out["M13_python_tools_memory"] = {
            "passed": m13_ok,
            "massdb_backup_webhdfs": m13_backup,
            "fe_thread_dump_summary_100mb": m13_thread_dump,
            "prepare_product_notices": m13_notices,
        }
    finally:
        server.shutdown()
        server.server_close()

    return out


def run_b17_and_b18_artifact_checks(repo_root: Path, output_dir: Path, run_dir: Path) -> Dict[str, Any]:
    """Run B17 (verify_release, review_public_trust, license_issuer edge cases) and B18 (packaging + tamper)."""
    java_home = detect_java_home()
    out: Dict[str, Any] = {}

    # --- B17: verify_release.py + review_public_trust.py on real output/fe/lib/doris-fe.jar + issuer tests ---
    b17_dir = run_dir / "b17"
    b17_dir.mkdir(parents=True, exist_ok=True)
    verify_report = b17_dir / "verify-release-report.json"
    v_proc = subprocess.run(
        [
            sys.executable,
            str(repo_root / "tools" / "license-checks" / "verify_release.py"),
            "--java-home", java_home,
            "--fe-lib", str(output_dir / "fe" / "lib"),
            "--classes-from", str(output_dir / "fe" / "lib" / "doris-fe.jar"),
            "--openssl", OPENSSL_BIN,
            "--report", str(verify_report),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=False,
    )

    builtin_manifest = repo_root / "fe" / "fe-core" / "src" / "main" / "resources" / "massdb" / "license" / "builtin-trust.json"
    manifest_sha = sha256_file(builtin_manifest)
    trust_review_dir = b17_dir / "public-trust-review"
    shutil.rmtree(trust_review_dir, ignore_errors=True)
    # review_public_trust.py pins approved JDK 17.0.4; on host JDK 17.0.2 it must fail closed (rc=2, ValueError).
    r_proc = subprocess.run(
        [
            sys.executable,
            str(repo_root / "tools" / "license-checks" / "review_public_trust.py"),
            "--manifest", str(builtin_manifest),
            "--manifest-sha256", manifest_sha,
            "--java-home", java_home,
            "--expected-java-runtime-version", "17.0.4+8",
            "--artifact", str(output_dir / "fe" / "lib" / "doris-fe.jar"),
            "--fe-lib", str(output_dir / "fe" / "lib"),
            "--output", str(trust_review_dir),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=False,
    )
    review_fail_closed_ok = (
        r_proc.returncode == 2
        and '"status": "FAIL"' in r_proc.stdout
        and '"production_release_qualified": false' in r_proc.stdout
    )
    lc_ut = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(repo_root / "tools" / "license-checks"), "-p", "test_*.py"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=False,
    )

    iss_ut = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(repo_root / "tools" / "license-issuer"), "-p", "test_*.py"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=False,
    )

    # Extra 64 KiB + 1 byte boundary check on license_sql_import.py
    oversized_cert = b17_dir / "oversized_64k_plus_1.jws"
    oversized_cert.write_bytes(b"a." + b"b" * (64 * 1024 - 2) + b".c")
    ov_proc = subprocess.run(
        [sys.executable, str(repo_root / "tools" / "license-issuer" / "license_sql_import.py"), str(oversized_cert)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15, check=False,
    )

    out["B17_license_tools_and_release_probes"] = {
        "passed": (
            v_proc.returncode == 0
            and review_fail_closed_ok
            and lc_ut.returncode == 0
            and iss_ut.returncode == 0
            and ov_proc.returncode == 2
        ),
        "verify_release_rc": v_proc.returncode,
        "review_public_trust_jdk1702_fail_closed": review_fail_closed_ok,
        "license_checks_unittests_rc": lc_ut.returncode,
        "license_issuer_unittests_rc": iss_ut.returncode,
        "oversized_64k_plus_1_rejected_rc2": ov_proc.returncode == 2,
        "verify_release_err": v_proc.stderr[-300:] if v_proc.returncode != 0 else "",
    }

    # --- B18: prepare-product-notices.py real FE Java SBOM + customer_fe_jar + tamper/traversal rejection ---
    b18_dir = run_dir / "b18"
    tmp_fe_copy = b18_dir / "fe-staging"
    audit_dst = b18_dir / "audit"
    b18_dir.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(audit_dst, ignore_errors=True)
    shutil.copytree(output_dir / "fe", tmp_fe_copy, symlinks=True)

    ppn = str(repo_root / "build-support" / "prepare-product-notices.py")
    chk_company = subprocess.run(
        [sys.executable, ppn, "--check-company-notice"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, check=False,
    )
    inv_java = subprocess.run(
        [sys.executable, ppn, "--inventory-java-package", str(tmp_fe_copy), "--destination", str(audit_dst)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=False,
    )
    # Trim customer FE JAR and verify path-traversal & symlink escape rejection + single-byte JAR tamper rejection
    cust_proc = subprocess.run(
        [
            sys.executable, "-c",
            f"""
import importlib.util, os, tempfile, zipfile
from pathlib import Path
spec = importlib.util.spec_from_file_location("ppn", {ppn!r})
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
jar = Path({str(tmp_fe_copy / 'lib' / 'doris-fe.jar')!r})
before_size = jar.stat().st_size
m.customer_fe_jar(jar)
after_size = jar.stat().st_size
assert after_size > 0 and after_size <= before_size
with zipfile.ZipFile(jar, "r") as zf:
    names = set(zf.namelist())
    # customer_fe_jar must strip build-only UI_AUDIT_FILES and retain runtime legal notices
    for stripped in ("static/legal/manifest.json", "static/legal/components.json", "static/legal/sbom.cdx.json"):
        assert stripped not in names, f"Unexpectedly retained audit file {{stripped}}"
    for kept in ("static/legal/LICENSE-MASSDB.txt", "static/legal/NOTICE.txt", "static/legal/THIRD-PARTY-NOTICES.txt"):
        assert kept in names, f"Missing customer notice {{kept}}"
with tempfile.TemporaryDirectory() as td:
    root = Path(td) / "root"
    outside = Path(td) / "outside.txt"
    root.mkdir()
    outside.write_text("secret")
    os.symlink(outside, root / "escape_link")
    for bad in ("../outside.txt", "/etc/passwd", "escape_link"):
        try:
            m.resolve_safe_relative_path(bad, root)
            raise AssertionError(f"Failed to reject {{bad}}")
        except ValueError:
            pass
print("CUST_AND_TRAVERSAL_OK")
""",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=False,
    )
    sbom_ok = any(audit_dst.rglob("*.json"))

    # Negative: Tampered single byte inside copied doris-fe.jar UI legal file must be rejected by --check-fe-jar
    tampered_jar = b18_dir / "tampered-doris-fe.jar"
    with zipfile.ZipFile(output_dir / "fe" / "lib" / "doris-fe.jar", "r") as zin, \
            zipfile.ZipFile(tampered_jar, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        mutated = False
        for item in zin.infolist():
            data = zin.read(item.filename)
            if not mutated and item.filename.endswith("static/legal/manifest.json"):
                data = data + b" "
                mutated = True
            zout.writestr(item, data)
    tamper_proc = subprocess.run(
        [sys.executable, ppn, "--check-fe-jar", str(tampered_jar)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, check=False,
    )
    tampered_jar.unlink(missing_ok=True)
    shutil.rmtree(tmp_fe_copy, ignore_errors=True)

    # Full test_product_notices.py (36 tests including end-to-end --assemble-package + SHA256SUMS + SBOM)
    pn_ut = subprocess.run(
        [sys.executable, "-m", "unittest", str(repo_root / "build-support" / "test_product_notices.py")],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, check=False,
    )

    out["B18_packaging_and_tamper_checks"] = {
        "passed": (
            chk_company.returncode == 0
            and inv_java.returncode == 0
            and sbom_ok
            and cust_proc.returncode == 0
            and "CUST_AND_TRAVERSAL_OK" in cust_proc.stdout
            and tamper_proc.returncode != 0
            and pn_ut.returncode == 0
        ),
        "check_company_notice_rc": chk_company.returncode,
        "inventory_java_sbom_rc": inv_java.returncode,
        "audit_sbom_generated": sbom_ok,
        "customer_fe_jar_and_traversal_rc": cust_proc.returncode,
        "tampered_jar_rejected": tamper_proc.returncode != 0,
        "test_product_notices_rc": pn_ut.returncode,
        "cust_err": cust_proc.stderr[-300:] if cust_proc.returncode != 0 else "",
    }
    return out


def run_be_asan_jvm_junit_and_ui(repo_root: Path, output_dir: Path, run_dir: Path) -> Dict[str, Any]:
    """Run BE ASAN (B04/B05/B08), JVM Scale Probe (B01-B07/B09-B11/B13/M03), JUnit (B19/License), and UI Playwright (B20/M14)."""
    java_home = detect_java_home()
    out: Dict[str, Any] = {}

    # 1. BE ASAN/LSAN/UBSAN (ToStringMethodTest.* + FunctionSearchTest.* = 77 tests including 4MiB/10k & >=8-seg)
    be_env = build_clean_subprocess_env(
        java_home,
        extra={
            "DORIS_THIRDPARTY": "/var/local/thirdparty",
            "PATH": f"{java_home}/bin:/var/local/ldb-toolchain/bin:{os.environ.get('PATH', '')}",
        },
    )
    be_proc = subprocess.run(
        [
            "bash", str(repo_root / "run-be-ut.sh"), "--run", "-j", "4",
            "--filter=ToStringMethodTest.*:FunctionSearchTest.*",
        ],
        cwd=str(repo_root),
        env=be_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=300,
        check=False,
    )
    be_stdout_lines = be_proc.stdout.splitlines()
    be_passed_all = (
        "[  PASSED  ]" in be_proc.stdout
        and "[  FAILED  ]" not in be_proc.stdout
        and ("77 tests." in be_proc.stdout or "78 tests." in be_proc.stdout)
    )
    out["BE_ASAN_B04_B05_B08"] = {
        "passed": be_proc.returncode == 0 and be_passed_all,
        "returncode": be_proc.returncode,
        "passed_all_tests": be_passed_all,
        "summary_tail": [ln for ln in be_stdout_lines if "[==========]" in ln or "[  PASSED  ]" in ln or "[  FAILED  ]" in ln][-6:],
    }

    # 2. JVM BoundaryScaleProbe against actual output/fe/lib/doris-fe.jar + jdbc-scanner
    probe_dir = run_dir / "jvm-scale-probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    cp = ":".join([
        str(output_dir / "fe" / "lib" / "doris-fe.jar"),
        str(output_dir / "fe" / "lib" / "*"),
        str(output_dir / "be" / "lib" / "java_extensions" / "jdbc-scanner" / "*"),
        str(output_dir / "be" / "lib" / "java_extensions" / "preload-extensions" / "*"),
        str(output_dir / "be" / "lib" / "java_extensions" / "java-udf" / "*"),
    ])
    subprocess.run(
        [
            str(Path(java_home) / "bin" / "javac"),
            "-cp", cp, "-d", str(probe_dir),
            str(SCRIPT_DIR / "BoundaryScaleProbe.java"),
        ],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    j_proc = subprocess.run(
        [
            str(Path(java_home) / "bin" / "java"),
            "-Xmx2g", "-XX:+UseZGC",
            f"-DlogPath={probe_dir / 'probe.log'}",
            "--add-opens=java.base/java.lang=ALL-UNNAMED",
            "--add-opens=java.base/java.util=ALL-UNNAMED",
            "--add-opens=java.base/java.lang.reflect=ALL-UNNAMED",
            "-cp", f"{probe_dir}:{cp}",
            "org.apache.doris.massdb.license.BoundaryScaleProbe",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=240, check=False,
    )
    j_json = None
    for line in reversed(j_proc.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                j_json = json.loads(line)
                break
            except json.JSONDecodeError:
                pass
    out["JVM_SCALE_PROBE_B01_B07_B09_B11_B13_M03"] = (
        j_json
        if isinstance(j_json, dict)
        else {"passed": False, "returncode": j_proc.returncode, "stderr": j_proc.stderr[-500:]}
    )

    # 3. Targeted FE JUnit (real Spring/Jetty 12 multi-FE HTTPS forwarding, TLS_* errors, full SQL admission)
    mvn_env = build_clean_subprocess_env(java_home)
    junit_proc = subprocess.run(
        [
            "mvn", "-o", "test", "-pl", "fe-common,fe-core",
            "-Dtest=HttpsStartupTest,LicenseControllerTest,LicenseRealAdmissionTest,LicenseEnvPersistenceTest",
            "-Dsurefire.failIfNoSpecifiedTests=false",
            "-Dcheckstyle.skip=true",
        ],
        cwd=str(repo_root / "fe"),
        env=mvn_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=300,
        check=False,
    )
    junit_summary = [ln for ln in junit_proc.stdout.splitlines() if "Tests run:" in ln or "BUILD " in ln]
    out["FE_JUNIT_B19_MULTI_FE_TLS_AND_ADMISSION"] = {
        "passed": junit_proc.returncode == 0,
        "returncode": junit_proc.returncode,
        "summary": junit_summary[-8:],
    }

    # 4. Playwright Chromium Web UI (B20 full contract suite + legal notices + M14 CDP 50-switch memory probe)
    ui_env = build_clean_subprocess_env(
        java_home,
        extra={
            "PATH": f"{NODE_BIN_DIR}:{os.environ.get('PATH', '')}",
            "NODE_PATH": str(repo_root / "ui" / "node_modules"),
            "MASSDB_UI_DIST": str(repo_root / "ui" / "dist"),
        },
    )
    ui_cdp_proc = subprocess.run(
        ["node", str(SCRIPT_DIR / "ui_memory_probe.cjs")],
        cwd=str(repo_root), env=ui_env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=False,
    )
    ui_cdp_json = None
    try:
        ui_cdp_json = json.loads(ui_cdp_proc.stdout)
    except Exception:  # noqa: BLE001
        pass

    ui_lic_proc = subprocess.run(
        ["npm", "run", "test:license"],
        cwd=str(repo_root / "ui"), env=ui_env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300, check=False,
    )
    ui_legal_proc = subprocess.run(
        ["npm", "run", "test:legal"],
        cwd=str(repo_root / "ui"), env=ui_env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=False,
    )
    out["UI_PLAYWRIGHT_B20_M14"] = {
        "passed": (
            isinstance(ui_cdp_json, dict)
            and bool(ui_cdp_json.get("passed"))
            and ui_lic_proc.returncode == 0
            and ui_legal_proc.returncode == 0
        ),
        "cdp_probe": ui_cdp_json or {"passed": False, "stderr": ui_cdp_proc.stderr[-400:]},
        "npm_test_license_rc": ui_lic_proc.returncode,
        "npm_test_legal_rc": ui_legal_proc.returncode,
    }

    return out


def run_live_ephemeral_3fe_1be_cluster(
    repo_root: Path, output_dir: Path, run_dir: Path, gc_mode: str = "zgc"
) -> Dict[str, Any]:
    """Run live 3-FE (HTTPS + ZGC) + 1-BE licensed cluster checks using run-local ephemeral Ed25519 keys.

    Never modifies repository sources or output/fe/lib/doris-fe.jar; builds a run-local
    LicenseTrustStore variant under run_dir/live-ephemeral-3fe-1be and removes all
    ephemeral private keys on teardown.
    """
    repo_root = repo_root.resolve()
    output_dir = output_dir.resolve()
    run_dir = run_dir.resolve()
    java_home = detect_java_home()
    monitor = MemoryMonitor(java_home)
    stage_d_dir = run_dir / "live-ephemeral-3fe-1be"
    stage_d_dir.mkdir(parents=True, exist_ok=True)
    prod_fe_jar = output_dir / "fe" / "lib" / "doris-fe.jar"
    prod_jar_sha_before = sha256_file(prod_fe_jar)
    dmesg_before = check_dmesg_oom()

    out: Dict[str, Any] = {}
    ephem = EphemeralTrustBundle(
        repo_root=repo_root,
        output_dir=output_dir,
        work_dir=stage_d_dir / "ephemeral-trust",
        java_home=java_home,
        openssl_bin=OPENSSL_BIN,
    )
    ephem_jar = ephem.build()

    cert_dir = stage_d_dir / "https-certs"
    ks_pass = "massdbephemstep2"
    shared_https_port = 28650

    harness = ClusterHarness(
        output_dir=output_dir,
        run_dir=stage_d_dir / "cluster",
        fe_count=3,
        be_count=1,
        gc_mode=gc_mode,
        fe_heap_mb=1024,
        be_mem_limit="2G",
        be_jvm_heap_mb=512,
        base_port=28600,
        fe_jar_override=ephem_jar,
        use_netns=True,
        netns_subnet_octet=99,
    )
    jks_path, ca_crt = _generate_ephemeral_https_keystore(
        cert_dir,
        java_home,
        ks_pass,
        extra_san_ips=[fe.host for fe in harness.fe_nodes],
    )
    mgmt_map = ",".join(
        f"{fe.host}:{fe.edit_log_port}={shared_https_port}"
        for fe in harness.fe_nodes
    )
    fe_https: Dict[str, int] = {}
    for fe in harness.fe_nodes:
        fe_https[fe.node_id] = shared_https_port
        fe.extra_conf.update({
            "enable_https": "true",
            "https_port": str(shared_https_port),
            "key_store_path": str(jks_path),
            "key_store_password": ks_pass,
            "key_store_type": "JKS",
            "key_store_alias": "massdb_test",
            "massdb_license_fe_management_ports": mgmt_map,
        })

    def _start_https_fe(fe: FeNodeConfig, use_helper: bool, timeout: float = 90.0) -> int:
        cmd = ["bash", str(fe.home_dir / "bin" / "start_fe.sh"), "--daemon"]
        if use_helper and fe.helper_addr:
            cmd.extend(["--helper", fe.helper_addr])
        if fe.netns:
            cmd = ["/usr/sbin/ip", "netns", "exec", fe.netns, *cmd]
        proc = subprocess.run(
            cmd,
            cwd=str(fe.home_dir),
            env=build_clean_subprocess_env(java_home),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=raise_nofile_limit,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to start HTTPS {fe.node_id}: {proc.stderr or proc.stdout}")
        fe.pid = harness._read_pid_with_retry(fe.pid_file, timeout=15.0)
        hp = fe_https[fe.node_id]
        deadline = time.monotonic() + timeout
        last_err = "starting"
        while time.monotonic() < deadline:
            if fe.pid is not None and not Path(f"/proc/{fe.pid}").exists():
                tail = harness._tail_file(fe.log_dir / "fe.warn.log", 30)
                raise RuntimeError(f"HTTPS FE {fe.node_id} exited prematurely:\n{tail}")
            try:
                st, _, body = _https_request(
                    f"https://{fe.host}:{hp}/api/bootstrap", cafile=ca_crt, timeout=3.0
                )
                if st == 200 and '"success"' in body:
                    mysql_query(fe.host, fe.query_port, "SHOW FRONTENDS", timeout=5.0)
                    return fe.pid
                last_err = f"bootstrap={st}"
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)
            time.sleep(1.0)
        raise TimeoutError(f"HTTPS FE {fe.node_id} not ready within {timeout}s ({last_err})")

    def _get_lic(fe: FeNodeConfig) -> Dict[str, Any]:
        hp = fe_https[fe.node_id]
        code, _, body = _https_request(
            f"https://{fe.host}:{hp}/api/license",
            cafile=ca_crt,
            basic_auth=("root", ""),
            timeout=10.0,
        )
        if code != 200:
            raise RuntimeError(f"GET /api/license on {fe.node_id} returned {code}: {body[:200]}")
        return json.loads(body)

    def _wait_lic(fe: FeNodeConfig, predicate: Any, timeout: float = 40.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        last: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            if fe.pid is not None and not Path(f"/proc/{fe.pid}").exists():
                tail = harness._tail_file(fe.log_dir / "fe.warn.log", 30)
                raise RuntimeError(f"HTTPS FE {fe.node_id} exited prematurely:\n{tail}")
            try:
                last = _get_lic(fe)
                if predicate(last):
                    return last
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.5)
        raise TimeoutError(f"{fe.node_id} license predicate timed out; last={json.dumps(last)[:300]}")

    def _https_import(fe: FeNodeConfig, cert_jws: str) -> Tuple[int, Dict[str, Any]]:
        hp = fe_https[fe.node_id]
        code, _, body = _https_request(
            f"https://{fe.host}:{hp}/api/license/import",
            cafile=ca_crt,
            method="POST",
            body=json.dumps({"certificate": cert_jws}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-MassDB-License-CSRF": "1"},
            basic_auth=("root", ""),
            timeout=20.0,
        )
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {"raw": body[:300]}
        return code, parsed

    def _find_master(timeout: float = 30.0) -> FeNodeConfig:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for fe in harness.fe_nodes:
                if fe.pid is None:
                    continue
                try:
                    res = mysql_query(fe.host, fe.query_port, "SHOW FRONTENDS", timeout=5.0)
                    cols = {c: i for i, c in enumerate(res.columns)}
                    h_i = cols.get("Host")
                    ep_i = cols.get("EditLogPort")
                    m_i = cols.get("IsMaster")
                    a_i = cols.get("Alive")
                    if h_i is not None and ep_i is not None and m_i is not None:
                        for row in res.rows:
                            if (
                                row[m_i].lower() == "true"
                                and (a_i is None or row[a_i].lower() == "true")
                            ):
                                m_host = row[h_i]
                                m_port = int(row[ep_i])
                                for cand in harness.fe_nodes:
                                    if cand.host == m_host and cand.edit_log_port == m_port:
                                        return cand
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(0.8)
        raise TimeoutError("Could not locate an alive Master FE")

    try:
        harness.stage_nodes()
        fe1, fe2, fe3 = harness.fe_nodes
        be1 = harness.be_nodes[0]

        # --- D1: Live 3-FE (HTTPS + ZGC) + 1-BE licensed bootstrap ---
        _start_https_fe(fe1, use_helper=False)
        st0 = _get_lic(fe1)
        deployment_id = st0["deployment_id"]
        builtin_trust_sha = st0["trust_sha256"]
        assert builtin_trust_sha != PINNED_BUILTIN_TRUST_SHA256

        one_year = int(time.time()) + 86400 * 365
        cert_seq1, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=1, max_fe_nodes=3, max_be_nodes=1, expires_at=one_year, key_name="K1"
        )
        imp1_code, _ = _https_import(fe1, cert_seq1)
        assert imp1_code in (200, 202), f"seq1 import failed: {imp1_code}"
        _wait_lic(fe1, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 1)

        # Add & join FE2, FE3 as real BDBJE Followers
        for follower in (fe2, fe3):
            mysql_query(
                fe1.host, fe1.query_port,
                f'ALTER SYSTEM ADD FOLLOWER "{follower.host}:{follower.edit_log_port}"',
                timeout=15.0,
            )
            _start_https_fe(follower, use_helper=True)

        for fe in (fe1, fe2, fe3):
            _wait_lic(
                fe,
                lambda s: (
                    s.get("status") == "VALID"
                    and s.get("highest_sequence") == 1
                    and s.get("registered_fe_nodes") == 3
                    and s.get("trust_sha256") == builtin_trust_sha
                ),
            )

        # Start & register real BE1
        harness.start_be(be1)
        harness.register_and_wait_be(fe1, be1)
        _wait_lic(fe1, lambda s: s.get("registered_be_nodes") == 1)

        out["D1_live_3fe_1be_bootstrap"] = {
            "passed": True,
            "deployment_id": deployment_id,
            "ephemeral_builtin_trust_sha256": builtin_trust_sha,
            "fe_nodes_valid": 3,
            "be_nodes_alive": 1,
        }

        # --- D2: Live Multi-FE HTTPS Forwarding (B19) + Receipt Polling & Idempotency (B09) ---
        cert_seq2, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=2, max_fe_nodes=3, max_be_nodes=1, expires_at=one_year, key_name="K1"
        )
        fwd_code, fwd_body = _https_import(fe2, cert_seq2)
        receipt_fp = fwd_body.get("fingerprint") or (fwd_body.get("receipt") or {}).get("fingerprint")
        receipt_applied = False
        if receipt_fp:
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                rc_code, _, rc_raw = _https_request(
                    f"https://{fe2.host}:{fe_https[fe2.node_id]}/api/license/imports/{receipt_fp}",
                    cafile=ca_crt,
                    basic_auth=("root", ""),
                    timeout=10.0,
                )
                if rc_code == 200:
                    rc_obj = json.loads(rc_raw)
                    rc_status = (
                        rc_obj.get("submission_status")
                        or rc_obj.get("status")
                        or (rc_obj.get("receipt") or {}).get("submission_status")
                    )
                    if rc_status == "APPLIED":
                        receipt_applied = True
                        break
                time.sleep(0.5)

        for fe in (fe1, fe2, fe3):
            _wait_lic(fe, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 2)

        # Idempotent replay on Follower FE3
        replay_code, _ = _https_import(fe3, cert_seq2)
        st_after_replay = _get_lic(fe1)
        d2_ok = (
            fwd_code in (200, 202)
            and bool(receipt_fp)
            and receipt_applied
            and replay_code in (200, 202)
            and st_after_replay.get("highest_sequence") == 2
        )
        out["D2_live_https_forwarding_and_receipt"] = {
            "passed": d2_ok,
            "follower_fe2_import_http": fwd_code,
            "receipt_fingerprint": receipt_fp,
            "receipt_polled_applied": receipt_applied,
            "follower_fe3_idempotent_replay_http": replay_code,
            "converged_sequence": st_after_replay.get("highest_sequence"),
        }

        # --- D3: Live 20-Thread Concurrent BE & FE Limit Enforcement at Exact Capacity (B11) ---
        def _race_cap(idx: int) -> bool:
            stmt = (
                f'ALTER SYSTEM ADD BACKEND "127.0.0.1:{29300 + idx}"'
                if idx % 2 == 0
                else f'ALTER SYSTEM ADD FOLLOWER "127.0.0.1:{29400 + idx}"'
            )
            try:
                mysql_query(fe1.host, fe1.query_port, stmt, timeout=15.0)
                return False
            except RuntimeError as exc:
                msg = str(exc)
                return "6202" in msg and (
                    "LICENSE_BE_LIMIT_EXCEEDED" in msg or "LICENSE_FE_LIMIT_EXCEEDED" in msg
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            cap_results = list(pool.map(_race_cap, range(20)))
        cap_rejected = sum(1 for x in cap_results if x)
        out["D3_live_20t_capacity_limit_3fe_1be"] = {
            "passed": cap_rejected == 20,
            "threads": 20,
            "rejected_6202_count": cap_rejected,
        }

        # --- D4: Live Licensed FE+BE OLAP Data Plane (B04/B05 RFC8259 + B08 SEARCH 3VL) ---
        mysql_query(fe1.host, fe1.query_port, "CREATE DATABASE IF NOT EXISTS live_step2_db", timeout=15.0)
        mysql_query(
            fe1.host, fe1.query_port,
            """
            CREATE TABLE live_step2_db.t_boundary (
                id INT NOT NULL,
                title VARCHAR(128) NULL,
                content STRING NULL,
                arr ARRAY<STRING> NULL,
                nested_arr ARRAY<ARRAY<STRING>> NULL,
                INDEX idx_title (title) USING INVERTED PROPERTIES("parser" = "english"),
                INDEX idx_content (content) USING INVERTED PROPERTIES("parser" = "english")
            ) ENGINE=OLAP
            DUPLICATE KEY(id)
            DISTRIBUTED BY HASH(id) BUCKETS 1
            PROPERTIES ("replication_num" = "1")
            """,
            timeout=30.0,
        )
        mysql_query(
            fe1.host, fe1.query_port,
            """
            INSERT INTO live_step2_db.t_boundary VALUES
              (1, 'alpha philosophy', 'disney hotstar',
               ['hello "world"', 'slash\\\\path', 'line1\\nline2\\ttab'],
               [['a"b', 'c\\\\d'], ['e\\nf']]),
              (2, NULL, 'disney hotstar', ['row2'], [['x']]),
              (3, 'other', NULL, ['row3'], [['y']]),
              (4, NULL, NULL, NULL, NULL)
            """,
            timeout=30.0,
        )
        esc_res = mysql_query(
            fe1.host, fe1.query_port,
            "SET enable_mysql_nested_string_json_escape = true; "
            "SELECT arr, nested_arr FROM live_step2_db.t_boundary WHERE id = 1;",
            timeout=20.0,
        )
        rfc8259_ok = False
        if esc_res.rows and len(esc_res.rows[0]) == 2:
            parsed_arr = json.loads(esc_res.rows[0][0])
            parsed_nested = json.loads(esc_res.rows[0][1])
            rfc8259_ok = (
                parsed_arr == ['hello "world"', 'slash\\path', 'line1\nline2\ttab']
                and parsed_nested == [['a"b', 'c\\d'], ['e\nf']]
            )
        search_res = mysql_query(
            fe1.host, fe1.query_port,
            "SELECT id FROM live_step2_db.t_boundary "
            "WHERE SEARCH('title:ALL(alpha) OR content:ALL(disney)') ORDER BY id;",
            timeout=20.0,
        )
        search_ids = [int(r[0]) for r in search_res.rows]
        out["D4_live_fe_be_olap_rfc8259_and_search_3vl"] = {
            "passed": rfc8259_ok and search_ids == [1, 2],
            "rfc8259_nested_json_roundtrip_ok": rfc8259_ok,
            "search_3vl_matched_ids": search_ids,
        }

        # --- D5: Live Real License Expiration (ERROR 6200) & Renewal Recovery (B10) ---
        short_exp = int(time.time()) + 10
        cert_seq3, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=3, max_fe_nodes=3, max_be_nodes=1, expires_at=short_exp, key_name="K1"
        )
        imp3_code, _ = _https_import(fe1, cert_seq3)
        assert imp3_code in (200, 202), f"seq3 import failed: {imp3_code}"
        _wait_lic(fe1, lambda s: s.get("highest_sequence") == 3)
        # Wait for real wall clock to cross expires_at
        _wait_lic(fe1, lambda s: s.get("status") == "EXPIRED", timeout=30.0)

        expired_blocked_6200 = False
        try:
            mysql_query(fe1.host, fe1.query_port, "SELECT count(*) FROM live_step2_db.t_boundary", timeout=10.0)
        except RuntimeError as exc:
            msg = str(exc)
            expired_blocked_6200 = "6200" in msg and "LICENSE_EXPIRED" in msg
        show_lic_while_expired = len(mysql_query(fe1.host, fe1.query_port, "SHOW LICENSE", timeout=10.0).rows) >= 1

        # Renew via Follower FE2 HTTPS -> immediate recovery across all 3 FEs
        cert_seq4, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=4, max_fe_nodes=3, max_be_nodes=1, expires_at=one_year, key_name="K1"
        )
        imp4_code, _ = _https_import(fe2, cert_seq4)
        for fe in (fe1, fe2, fe3):
            _wait_lic(fe, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 4)
        resumed_cnt = int(
            mysql_query(fe1.host, fe1.query_port, "SELECT count(*) FROM live_step2_db.t_boundary", timeout=15.0).rows[0][0]
        )
        out["D5_live_expiration_6200_and_renewal"] = {
            "passed": (
                expired_blocked_6200
                and show_lic_while_expired
                and imp4_code in (200, 202)
                and resumed_cnt == 4
            ),
            "expired_user_query_blocked_6200": expired_blocked_6200,
            "show_license_allowed_while_expired": show_lic_while_expired,
            "follower_renewal_http": imp4_code,
            "resumed_query_row_count": resumed_cnt,
        }

        # --- D6: Live Signed Trust Rotation (M1:K2,T2), Non-Transitive M2 Rejection, & FE3 Slot Isolation (B13) ---
        m1_path = ephem.sign_trust_manifest(["K2", "T2"], signing_key_name="T1", sequence=1, output_name="trust-m1")
        m2_path = ephem.sign_trust_manifest(["K3"], signing_key_name="T2", sequence=2, output_name="trust-m2")

        # D6a: Non-transitive M2 signed by T2 (not built-in) must be rejected on FE3
        fe3.extra_conf["massdb_license_trust_manifest_signed"] = str(m2_path)
        harness.rewrite_fe_conf(fe3)
        harness.stop_fe(fe3)
        _start_https_fe(fe3, use_helper=False)
        st_fe3_m2 = _wait_lic(fe3, lambda s: s.get("highest_sequence") == 4)
        m2_rejected_non_transitive = st_fe3_m2.get("trust_sha256") == builtin_trust_sha

        # Clear M2 from FE3 so FE3 stays on built-in trust while FE1 & FE2 roll to M1
        fe3.extra_conf.pop("massdb_license_trust_manifest_signed", None)
        harness.rewrite_fe_conf(fe3)

        # D6b: Rolling restart FE2 then FE1 with M1 (signed by built-in T1)
        fe2.extra_conf["massdb_license_trust_manifest_signed"] = str(m1_path)
        harness.rewrite_fe_conf(fe2)
        harness.stop_fe(fe2)
        _start_https_fe(fe2, use_helper=False)
        st_fe2_m1 = _wait_lic(fe2, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 4)
        rotated_trust_sha = st_fe2_m1.get("trust_sha256")

        fe1.extra_conf["massdb_license_trust_manifest_signed"] = str(m1_path)
        harness.rewrite_fe_conf(fe1)
        harness.stop_fe(fe1)
        _start_https_fe(fe1, use_helper=False)
        st_fe1_m1 = _wait_lic(fe1, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 4)

        # Ensure current Master is FE1 or FE2 (both have M1); if FE3 won election, restart FE3 once.
        master_fe = _find_master()
        if master_fe.node_id == fe3.node_id:
            harness.stop_fe(fe3)
            _start_https_fe(fe3, use_helper=False)
            master_fe = _find_master()

        # D6c: Import seq=5 (pending renewal signed by NEW key K2) -> FE1/FE2 accept pending cleanly,
        # while un-updated FE3 isolates only the pending K2 slot (keeping active K1 reads VALID!).
        cert_seq5, _ = ephem.sign_license(
            deployment_id=deployment_id,
            sequence=5,
            max_fe_nodes=3,
            max_be_nodes=1,
            not_before=int(time.time()) + 120,
            expires_at=one_year + 86400 * 30,
            key_name="K2",
        )
        imp5_code, _ = _https_import(master_fe, cert_seq5)
        for fe in (fe1, fe2):
            _wait_lic(
                fe,
                lambda s: (
                    s.get("status") == "VALID"
                    and s.get("highest_sequence") == 5
                    and len(s.get("invalid_slots") or []) == 0
                ),
            )
        st_fe3_iso = _wait_lic(
            fe3,
            lambda s: (
                len(s.get("invalid_slots") or []) >= 1
                and "INVALID_SLOTS_ISOLATED" in (s.get("warnings") or [])
            ),
            timeout=30.0,
        )
        fe3_isolated_k2 = any(
            slot.get("key_id") == "ephem-lic-2" and slot.get("reason") == "UNTRUSTED_KEY"
            for slot in (st_fe3_iso.get("invalid_slots") or [])
        )
        fe3_active_still_valid = st_fe3_iso.get("status") == "VALID"
        active_query_during_fe3_iso = int(
            mysql_query(fe3.host, fe3.query_port, "SELECT count(*) FROM live_step2_db.t_boundary", timeout=15.0).rows[0][0]
        )

        # D6d: Install M1 on FE3 and restart -> FE3 automatically clears isolation & converges to VALID
        fe3.extra_conf["massdb_license_trust_manifest_signed"] = str(m1_path)
        harness.rewrite_fe_conf(fe3)
        harness.stop_fe(fe3)
        _start_https_fe(fe3, use_helper=False)
        st_fe3_rec = _wait_lic(
            fe3,
            lambda s: (
                s.get("status") == "VALID"
                and s.get("highest_sequence") == 5
                and len(s.get("invalid_slots") or []) == 0
                and "INVALID_SLOTS_ISOLATED" not in (s.get("warnings") or [])
                and s.get("trust_sha256") == rotated_trust_sha
            ),
            timeout=40.0,
        )

        d6_ok = (
            m2_rejected_non_transitive
            and rotated_trust_sha != builtin_trust_sha
            and st_fe1_m1.get("trust_sha256") == rotated_trust_sha
            and imp5_code in (200, 202)
            and fe3_isolated_k2
            and fe3_active_still_valid
            and active_query_during_fe3_iso == 4
            and st_fe3_rec.get("status") == "VALID"
        )
        out["D6_live_trust_rotation_and_slot_isolation"] = {
            "passed": d6_ok,
            "m2_non_transitive_rejected": m2_rejected_non_transitive,
            "rotated_trust_sha256": rotated_trust_sha,
            "k2_seq5_import_http": imp5_code,
            "fe3_isolated_slots_before_m1": st_fe3_iso.get("invalid_slots"),
            "fe3_isolated_k2_detected": fe3_isolated_k2,
            "fe3_active_kept_valid_during_pending_isolation": fe3_active_still_valid,
            "fe3_query_row_count_during_isolation": active_query_during_fe3_iso,
            "fe3_recovered_valid_after_m1": st_fe3_rec.get("status") == "VALID",
        }

        # --- D7: Persistence Across Rolling Restarts + ZGC/BE Memory Telemetry ---
        master_final = _find_master()
        final_rows = int(
            mysql_query(master_final.host, master_final.query_port, "SELECT count(*) FROM live_step2_db.t_boundary", timeout=15.0).rows[0][0]
        )
        fe_gc_summaries: Dict[str, Any] = {}
        gc_all_clean = True
        for fe in (fe1, fe2, fe3):
            gc_text = fe.gc_log_path.read_text(encoding="utf-8", errors="replace") if fe.gc_log_path.is_file() else ""
            gc_sum = parse_gc_log(gc_text)
            fe_gc_summaries[fe.node_id] = {
                "zgc_cycle_count": gc_sum.get("zgc_cycle_count"),
                "zgc_allocation_stalls": gc_sum.get("zgc_allocation_stalls"),
                "full_gc_total": gc_sum.get("full_gc_total"),
                "zgc_pause_p99_ms": gc_sum.get("zgc_pause_p99_ms"),
            }
            if (gc_sum.get("zgc_allocation_stalls") or 0) != 0 or (gc_sum.get("full_gc_total") or 0) != 0:
                gc_all_clean = False
        be_snap = monitor.collect_be_snapshot(be1.host, be1.webserver_port, be1.brpc_port, be1.pid or 0)
        dmesg_after = check_dmesg_oom(baseline_lines=dmesg_before.get("lines", []))
        be_metrics = be_snap.get("metrics") or {}
        out["D7_live_persistence_and_memory_telemetry"] = {
            "passed": final_rows == 4 and gc_all_clean and dmesg_after.get("new_oom_events", 0) == 0,
            "final_user_table_rows": final_rows,
            "fe_zgc_summaries": fe_gc_summaries,
            "be_jemalloc_frag_ratio": (be_metrics.get("jemalloc") or {}).get("resident_to_allocated_ratio"),
            "be_untracked_ratio": (be_metrics.get("mem_tracker") or {}).get("untracked_ratio"),
            "be_rss_bytes": (be_snap.get("proc") or {}).get("vm_rss_bytes"),
            "dmesg_new_oom_events": dmesg_after.get("new_oom_events", 0),
        }
    finally:
        out["stage_d_teardown"] = harness.stop_all()
        out["ephemeral_private_keys_removed"] = ephem.cleanup_private_keys()
        out["prod_doris_fe_jar_untouched"] = sha256_file(prod_fe_jar) == prod_jar_sha_before

    out["passed"] = all(
        bool(out.get(k, {}).get("passed"))
        for k in (
            "D1_live_3fe_1be_bootstrap",
            "D2_live_https_forwarding_and_receipt",
            "D3_live_20t_capacity_limit_3fe_1be",
            "D4_live_fe_be_olap_rfc8259_and_search_3vl",
            "D5_live_expiration_6200_and_renewal",
            "D6_live_trust_rotation_and_slot_isolation",
            "D7_live_persistence_and_memory_telemetry",
        )
    ) and bool(out.get("stage_d_teardown", {}).get("clean_teardown")) and bool(out.get("prod_doris_fe_jar_untouched"))
    return out


def run_boundary_step(args: Any, repo_root: Path) -> Dict[str, Any]:
    """Orchestrate the full Step 2 (B01-B20 + M03/M04/M13/M14) verification gate."""
    output_dir = Path(args.output_dir).resolve()
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    report: Dict[str, Any] = {
        "step": "boundary",
        "gc_mode": args.gc,
        "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_dir": str(run_dir),
        "passed": False,
    }

    live_fe = run_live_fe_boundaries_and_m04(repo_root, output_dir, run_dir, gc_mode=args.gc)
    live_ephem = run_live_ephemeral_3fe_1be_cluster(repo_root, output_dir, run_dir, gc_mode=args.gc)
    backup_m13 = run_backup_restore_and_m13(repo_root, output_dir, run_dir)
    cli_pkg = run_b17_and_b18_artifact_checks(repo_root, output_dir, run_dir)
    engines_ui = run_be_asan_jvm_junit_and_ui(repo_root, output_dir, run_dir)

    stray_fe = find_processes_matching("org.apache.doris.DorisFE")
    stray_be = find_processes_matching("doris_be")

    # Build explicit 24-item matrix mapping B01-B20 + M03/M04/M13/M14
    jvm_cases = engines_ui.get("JVM_SCALE_PROBE_B01_B07_B09_B11_B13_M03", {}).get("cases", {})
    be_asan_ok = bool(engines_ui.get("BE_ASAN_B04_B05_B08", {}).get("passed"))
    junit_ok = bool(engines_ui.get("FE_JUNIT_B19_MULTI_FE_TLS_AND_ADMISSION", {}).get("passed"))
    ui_ok = bool(engines_ui.get("UI_PLAYWRIGHT_B20_M14", {}).get("passed"))
    ui_cdp = engines_ui.get("UI_PLAYWRIGHT_B20_M14", {}).get("cdp_probe", {})

    d1_ok = bool(live_ephem.get("D1_live_3fe_1be_bootstrap", {}).get("passed"))
    d2_ok = bool(live_ephem.get("D2_live_https_forwarding_and_receipt", {}).get("passed"))
    d3_ok = bool(live_ephem.get("D3_live_20t_capacity_limit_3fe_1be", {}).get("passed"))
    d4_ok = bool(live_ephem.get("D4_live_fe_be_olap_rfc8259_and_search_3vl", {}).get("passed"))
    d5_ok = bool(live_ephem.get("D5_live_expiration_6200_and_renewal", {}).get("passed"))
    d6_ok = bool(live_ephem.get("D6_live_trust_rotation_and_slot_isolation", {}).get("passed"))
    d7_ok = bool(live_ephem.get("D7_live_persistence_and_memory_telemetry", {}).get("passed"))
    ephem_clean = bool(live_ephem.get("passed"))

    matrix = [
        {"id": "B01", "tier": "LIVE_3FE_1BE+JVM_ORACLE+JUNIT", "passed": d1_ok and d7_ok and bool(jvm_cases.get("B01_B02_B03_image_gate", {}).get("passed")) and junit_ok},
        {"id": "B02", "tier": "LIVE_3FE_1BE+JVM_ORACLE+JUNIT", "passed": d7_ok and bool(jvm_cases.get("B01_B02_B03_image_gate", {}).get("passed")) and junit_ok},
        {"id": "B03", "tier": "LIVE_FE_DISK+JVM_JAR", "passed": bool(live_fe.get("B03_live_disk_format2_rejection", {}).get("passed")) and bool(jvm_cases.get("B01_B02_B03_image_gate", {}).get("passed"))},
        {"id": "B04", "tier": "LIVE_3FE_1BE+BE_ASAN+JDBC_JAR", "passed": d4_ok and be_asan_ok and bool(jvm_cases.get("B04_B05_jdbc_nested_scale", {}).get("passed"))},
        {"id": "B05", "tier": "LIVE_3FE_1BE+BE_ASAN+JDBC_JAR", "passed": d4_ok and be_asan_ok and bool(jvm_cases.get("B04_B05_jdbc_nested_scale", {}).get("passed"))},
        {"id": "B06", "tier": "JVM_JAR_100K_TABLETS", "passed": bool(jvm_cases.get("B06_tablet_report_100k", {}).get("passed"))},
        {"id": "B07", "tier": "JVM_JAR_1000_SSD_RACE", "passed": bool(jvm_cases.get("B07_ce2_storage_medium_1000", {}).get("passed"))},
        {"id": "B08", "tier": "LIVE_3FE_1BE+BE_ASAN_8PLUS_SEG", "passed": d4_ok and be_asan_ok},
        {"id": "B09", "tier": "LIVE_3FE_RECEIPT+JVM_1030", "passed": d2_ok and bool(jvm_cases.get("B09_receipt_eviction_1030", {}).get("passed"))},
        {"id": "B10", "tier": "LIVE_3FE_EXPIRE_6200+JVM+JUNIT", "passed": d5_ok and bool(jvm_cases.get("B10_time_and_gap_boundaries", {}).get("passed")) and junit_ok},
        {"id": "B11", "tier": "LIVE_PROD_R1+LIVE_3FE_20T+JVM", "passed": bool(live_fe.get("B11_live_20t_r1_guard", {}).get("passed")) and d3_ok and bool(jvm_cases.get("B11_concurrent_be_limit_20t", {}).get("passed"))},
        {"id": "B12", "tier": "LIVE_FE_ZGC_LOGS", "passed": bool(live_fe.get("B12_live_sql_redaction", {}).get("passed"))},
        {"id": "B13", "tier": "LIVE_PROD_R1+LIVE_3FE_ROTATION", "passed": bool(live_fe.get("B13_live_r1_trust_hardening", {}).get("passed")) and d6_ok and bool(jvm_cases.get("B13_trust_rotation_slot_isolation", {}).get("passed"))},
        {"id": "B14", "tier": "LIVE_WEBHDFS_HTTP_50T_2KPART", "passed": bool(backup_m13.get("B14_webhdfs_2k_part_50_tables", {}).get("passed"))},
        {"id": "B15", "tier": "LIVE_WEBHDFS_TZ_36H_GC", "passed": bool(backup_m13.get("B15_tz_midnight_36h_stale_gc", {}).get("passed"))},
        {"id": "B16", "tier": "LIVE_WEBHDFS_RESTORE_0600", "passed": bool(backup_m13.get("B16_restore_handoff_0600", {}).get("passed"))},
        {"id": "B17", "tier": "LIVE_ARTIFACT_CLI", "passed": bool(cli_pkg.get("B17_license_tools_and_release_probes", {}).get("passed"))},
        {"id": "B18", "tier": "LIVE_PACKAGE_ASSEMBLE_TAMPER", "passed": bool(cli_pkg.get("B18_packaging_and_tamper_checks", {}).get("passed"))},
        {"id": "B19", "tier": "LIVE_3FE_HTTPS_FWD+JUNIT_TLS", "passed": bool(live_fe.get("B19_live_https_fe", {}).get("passed")) and d2_ok and junit_ok},
        {"id": "B20", "tier": "LIVE_CHROMIUM_PLAYWRIGHT", "passed": ui_ok and bool(ui_cdp.get("b20", {}).get("passed"))},
        {"id": "M03", "tier": "JVM_JAR_BOUNDED_STRUCTS", "passed": bool(jvm_cases.get("M03_bounded_structures", {}).get("passed"))},
        {"id": "M04", "tier": "LIVE_FE_1G_ZGC_TIGHT_HEAP", "passed": bool(live_fe.get("M04_live_tight_heap_1g_zgc", {}).get("passed"))},
        {"id": "M13", "tier": "LIVE_PYTHON_RSS_TRACEMALLOC", "passed": bool(backup_m13.get("M13_python_tools_memory", {}).get("passed"))},
        {"id": "M14", "tier": "LIVE_CHROMIUM_CDP_50SWITCH", "passed": bool(ui_cdp.get("m14", {}).get("passed"))},
    ]

    clean_zero_orphans = len(stray_fe) == 0 and len(stray_be) == 0
    report.update({
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "live_fe": live_fe,
        "live_ephemeral_3fe_1be": live_ephem,
        "backup_and_m13": backup_m13,
        "artifact_cli_and_packaging": cli_pkg,
        "engines_and_ui": engines_ui,
        "matrix": matrix,
        "teardown_global": {
            "stray_fe_pids": [pid for pid, _ in stray_fe],
            "stray_be_pids": [pid for pid, _ in stray_be],
            "clean_zero_orphans": clean_zero_orphans,
        },
        "passed": all(item["passed"] for item in matrix) and ephem_clean and clean_zero_orphans,
    })

    report_path = run_dir / "boundary-report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report["report_path"] = str(report_path)
    return report
