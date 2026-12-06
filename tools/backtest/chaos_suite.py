#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Step 3 (T2 Chaos F01-F12 + M02/M08/M11/M12) multi-node fault injection and memory suite."""

import concurrent.futures
import datetime as dt
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, unquote, urlparse
import uuid

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from boundary_suite import (  # noqa: E402
    OPENSSL_BIN,
    _generate_ephemeral_https_keystore,
    _https_request,
    _start_webhdfs_server,
)
from cluster_harness import (  # noqa: E402
    ClusterHarness,
    FeNodeConfig,
    build_clean_subprocess_env,
    detect_java_home,
    find_processes_matching,
    mysql_query,
    raise_nofile_limit,
    sha256_file,
)
from ephemeral_trust import EphemeralTrustBundle  # noqa: E402
from memory_monitor import (  # noqa: E402
    MemoryMonitor,
    check_dmesg_oom,
    diff_class_histograms,
    parse_gc_log,
)

MYSQL_JDBC_CANDIDATES = (
    "/root/.m2/repository/mysql/mysql-connector-java/8.0.28/mysql-connector-java-8.0.28.jar",
    "/root/.m2/repository/com/mysql/mysql-connector-j/9.4.0/mysql-connector-j-9.4.0.jar",
)


def _ns_exec(ns: str, argv: Sequence[str], check: bool = True, timeout: float = 20.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/usr/sbin/ip", "netns", "exec", ns, *argv],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=check,
    )


def _ns_iptables(ns: str, args: Sequence[str], check: bool = True) -> subprocess.CompletedProcess:
    return _ns_exec(ns, ["/usr/sbin/iptables", *args], check=check)


def _ns_tc(ns: str, args: Sequence[str], check: bool = True) -> subprocess.CompletedProcess:
    return _ns_exec(ns, ["/usr/sbin/tc", *args], check=check)


def _mysql_packet_read(sock: socket.socket) -> Tuple[int, bytes]:
    hdr = bytearray()
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            raise EOFError("MySQL socket closed while reading header")
        hdr.extend(chunk)
    length = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    seq = hdr[3]
    payload = bytearray()
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise EOFError("MySQL socket closed while reading payload")
        payload.extend(chunk)
    return seq, bytes(payload)


def _mysql_packet_write(sock: socket.socket, seq: int, payload: bytes) -> None:
    n = len(payload)
    hdr = bytes([n & 0xFF, (n >> 8) & 0xFF, (n >> 16) & 0xFF, seq & 0xFF])
    sock.sendall(hdr + payload)


def _mysql_com_reset_connection_cycles(host: str, port: int, cycles: int = 200) -> Dict[str, Any]:
    """Execute real MySQL wire COM_STMT_PREPARE + COM_RESET_CONNECTION cycles (MEM-020 probe)."""
    sock = socket.create_connection((host, port), timeout=10.0)
    sock.settimeout(10.0)
    ok_resets = 0
    prepared = 0
    try:
        seq, _greeting = _mysql_packet_read(sock)
        # HandshakeResponse41: CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
        client_flags = 0x00000200 | 0x00008000 | 0x00080000
        resp = (
            struct.pack("<II", client_flags, 16 * 1024 * 1024)
            + bytes([45])  # utf8mb4
            + b"\x00" * 23
            + b"root\x00"
            + b"\x00"  # empty password length
            + b"mysql_native_password\x00"
        )
        _mysql_packet_write(sock, seq + 1, resp)
        _seq2, auth_reply = _mysql_packet_read(sock)
        if not auth_reply or auth_reply[0] != 0x00:
            raise RuntimeError(f"MySQL binary auth failed: first_byte={auth_reply[:4]!r}")

        for _ in range(cycles):
            # COM_STMT_PREPARE (0x16)
            _mysql_packet_write(sock, 0, b"\x16SELECT ? + 1")
            _s, prep_ok = _mysql_packet_read(sock)
            if prep_ok and prep_ok[0] == 0x00 and len(prep_ok) >= 12:
                num_cols = struct.unpack("<H", prep_ok[5:7])[0]
                num_params = struct.unpack("<H", prep_ok[7:9])[0]
                # Drain parameter and column definition packets + EOF markers
                if num_params > 0:
                    for _p in range(num_params):
                        _mysql_packet_read(sock)
                    _mysql_packet_read(sock)  # EOF
                if num_cols > 0:
                    for _c in range(num_cols):
                        _mysql_packet_read(sock)
                    _mysql_packet_read(sock)  # EOF
                prepared += 1

            # COM_RESET_CONNECTION (0x1f)
            _mysql_packet_write(sock, 0, b"\x1f")
            _sr, reset_ok = _mysql_packet_read(sock)
            if reset_ok and reset_ok[0] == 0x00:
                ok_resets += 1
    finally:
        try:
            _mysql_packet_write(sock, 0, b"\x01")  # COM_QUIT
        except OSError:
            pass
        sock.close()
    return {"cycles": cycles, "prepared": prepared, "reset_ok": ok_resets}


def _find_mysql_jdbc_jar() -> Path:
    for cand in MYSQL_JDBC_CANDIDATES:
        p = Path(cand)
        if p.is_file():
            return p
    raise FileNotFoundError(f"MySQL JDBC driver jar not found in {MYSQL_JDBC_CANDIDATES}")


def _make_https_helpers(
    harness: ClusterHarness,
    fe_https: Dict[str, int],
    ca_crt: Path,
    java_home: str,
) -> Dict[str, Any]:
    """Return bound helper functions for managing an HTTPS netns ClusterHarness."""

    def start_https_fe(fe: FeNodeConfig, use_helper: bool, timeout: float = 90.0) -> int:
        # Wait briefly if a previous SIGKILL'd PID is still tearing down sockets or lingering in TIME_WAIT.
        if fe.pid is not None:
            kill_wait = time.monotonic() + 10.0
            while Path(f"/proc/{fe.pid}").exists() and time.monotonic() < kill_wait:
                time.sleep(0.2)
            fe.pid = None
        fe.pid_file.unlink(missing_ok=True)

        for launch_attempt in range(5):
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
            retry_bind = False
            while time.monotonic() < deadline:
                if fe.pid is not None and not Path(f"/proc/{fe.pid}").exists():
                    tail = harness._tail_file(fe.log_dir / "fe.warn.log", 30)
                    if "already in use" in tail and launch_attempt < 4:
                        fe.pid = None
                        fe.pid_file.unlink(missing_ok=True)
                        time.sleep(3.0)
                        retry_bind = True
                        break
                    raise RuntimeError(f"HTTPS FE {fe.node_id} exited prematurely:\n{tail}")
                try:
                    st, _, body = _https_request(
                        f"https://{fe.host}:{hp}/api/bootstrap", cafile=ca_crt, timeout=3.0
                    )
                    if st == 200 and '"success"' in body:
                        mysql_query(fe.host, fe.query_port, "SHOW LICENSE", timeout=5.0)
                        return fe.pid
                    last_err = f"bootstrap={st}"
                except Exception as exc:  # noqa: BLE001
                    last_err = str(exc)
                time.sleep(1.0)
            if retry_bind:
                continue
            raise TimeoutError(f"HTTPS FE {fe.node_id} not ready within {timeout}s ({last_err})")
        raise RuntimeError(f"HTTPS FE {fe.node_id} failed to bind port after retries")

    def get_lic(fe: FeNodeConfig, timeout: float = 10.0) -> Dict[str, Any]:
        hp = fe_https[fe.node_id]
        code, _, body = _https_request(
            f"https://{fe.host}:{hp}/api/license",
            cafile=ca_crt,
            basic_auth=("root", ""),
            timeout=timeout,
        )
        if code != 200:
            raise RuntimeError(f"GET /api/license on {fe.node_id} returned {code}: {body[:200]}")
        return json.loads(body)

    def wait_lic(fe: FeNodeConfig, predicate: Any, timeout: float = 45.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        last: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            try:
                last = get_lic(fe, timeout=5.0)
                if predicate(last):
                    return last
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.5)
        raise TimeoutError(f"{fe.node_id} license predicate timed out; last={json.dumps(last)[:300]}")

    def https_post_json(
        fe: FeNodeConfig, path: str, payload: Optional[Dict[str, Any]], timeout: float = 25.0
    ) -> Tuple[int, Dict[str, Any]]:
        hp = fe_https[fe.node_id]
        raw_body = json.dumps(payload).encode("utf-8") if payload is not None else b"{}"
        code, _, body = _https_request(
            f"https://{fe.host}:{hp}{path}",
            cafile=ca_crt,
            method="POST",
            body=raw_body,
            headers={"Content-Type": "application/json", "X-MassDB-License-CSRF": "1"},
            basic_auth=("root", ""),
            timeout=timeout,
        )
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {"raw": body[:300]}
        return code, parsed

    def https_import(fe: FeNodeConfig, cert_jws: str, timeout: float = 25.0) -> Tuple[int, Dict[str, Any]]:
        return https_post_json(fe, "/api/license/import", {"certificate": cert_jws}, timeout=timeout)

    def find_master(exclude: Optional[str] = None, timeout: float = 60.0) -> FeNodeConfig:
        """Locate the current serving Master FE via local HTTPS /api/license (clock_enforced=true).

        Unlike SHOW FRONTENDS (whose BDBHA helper probe blocks >15s when a peer is TCP-blackholed),
        GET /api/license is served locally in <5ms and sets clock_enforced=true iff this FE is Master.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for fe in harness.fe_nodes:
                if fe.pid is None or fe.node_id == exclude:
                    continue
                if not Path(f"/proc/{fe.pid}").exists():
                    continue
                try:
                    st = get_lic(fe, timeout=4.0)
                    if st.get("clock_enforced") is True and st.get("recovery_ready") is True:
                        return fe
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(0.5)
        raise TimeoutError(f"Could not locate alive Master FE (exclude={exclude})")

    def wait_all_fe_alive(master: FeNodeConfig, expected_count: int = 3, timeout: float = 60.0) -> int:
        deadline = time.monotonic() + timeout
        last_alive = 0
        while time.monotonic() < deadline:
            try:
                res = mysql_query(master.host, master.query_port, "SHOW FRONTENDS", timeout=5.0)
                cols = {c: i for i, c in enumerate(res.columns)}
                a_i = cols.get("Alive")
                m_i = cols.get("IsMaster")
                if a_i is not None:
                    alive_cnt = sum(1 for r in res.rows if r[a_i].lower() == "true")
                    master_cnt = sum(1 for r in res.rows if m_i is not None and r[m_i].lower() == "true")
                    last_alive = alive_cnt
                    if alive_cnt >= expected_count and master_cnt == 1:
                        return alive_cnt
            except Exception:  # noqa: BLE001
                pass
            time.sleep(1.0)
        raise TimeoutError(f"Expected {expected_count} alive FEs, observed {last_alive}")

    return {
        "start_https_fe": start_https_fe,
        "get_lic": get_lic,
        "wait_lic": wait_lic,
        "https_post_json": https_post_json,
        "https_import": https_import,
        "find_master": find_master,
        "wait_all_fe_alive": wait_all_fe_alive,
    }


def run_live_3fe_2be_chaos(
    repo_root: Path, output_dir: Path, run_dir: Path, gc_mode: str = "zgc"
) -> Dict[str, Any]:
    """Run Stage 1 live 3-FE (HTTPS + ZGC) + 2-BE chaos suite: F01-F03, F05-F09, F11, M02, M08."""
    repo_root = repo_root.resolve()
    output_dir = output_dir.resolve()
    run_dir = run_dir.resolve()
    java_home = detect_java_home()
    monitor = MemoryMonitor(java_home)

    stage_dir = run_dir / "stage1-live-3fe-2be-chaos"
    stage_dir.mkdir(parents=True, exist_ok=True)
    prod_fe_jar = output_dir / "fe" / "lib" / "doris-fe.jar"
    prod_jar_sha_before = sha256_file(prod_fe_jar)
    dmesg_before = check_dmesg_oom()
    out: Dict[str, Any] = {}

    ephem = EphemeralTrustBundle(
        repo_root=repo_root,
        output_dir=output_dir,
        work_dir=stage_dir / "ephemeral-trust",
        java_home=java_home,
        openssl_bin=OPENSSL_BIN,
    )
    ephem_jar = ephem.build(enable_drill_clock_offset=True)

    shared_https_port = 28750
    harness = ClusterHarness(
        output_dir=output_dir,
        run_dir=stage_dir / "cluster",
        fe_count=3,
        be_count=2,
        gc_mode=gc_mode,
        fe_heap_mb=1024,
        be_mem_limit="2G",
        be_jvm_heap_mb=512,
        base_port=28700,
        fe_jar_override=ephem_jar,
        use_netns=True,
        netns_subnet_octet=98,
    )
    cert_dir = stage_dir / "https-certs"
    ks_pass = "massdbstep3chaos"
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
    clock_offset_files: Dict[str, Path] = {}
    for fe in harness.fe_nodes:
        fe_https[fe.node_id] = shared_https_port
        clk_file = stage_dir / f"clock-offset-{fe.node_id}.txt"
        clk_file.write_text("0\n", encoding="utf-8")
        clock_offset_files[fe.node_id] = clk_file
        fe.extra_java_opts = f"-Dmassdb.drill.clockOffsetFile={clk_file}"
        fe.extra_conf.update({
            "enable_https": "true",
            "https_port": str(shared_https_port),
            "key_store_path": str(jks_path),
            "key_store_password": ks_pass,
            "key_store_type": "JKS",
            "key_store_alias": "massdb_test",
            "massdb_license_fe_management_ports": mgmt_map,
            "massdb_license_clock_settling_seconds": "5",
            "bdbje_heartbeat_timeout_second": "10",
            "bdbje_replica_ack_timeout_second": "5",
        })

    h = _make_https_helpers(harness, fe_https, ca_crt, java_home)
    start_https_fe = h["start_https_fe"]
    get_lic = h["get_lic"]
    wait_lic = h["wait_lic"]
    https_post_json = h["https_post_json"]
    https_import = h["https_import"]
    find_master = h["find_master"]
    wait_all_fe_alive = h["wait_all_fe_alive"]

    one_year = int(time.time()) + 86400 * 365
    seq = 0

    def next_seq() -> int:
        nonlocal seq
        seq += 1
        return seq

    try:
        harness.stage_nodes()
        fe1, fe2, fe3 = harness.fe_nodes
        be1, be2 = harness.be_nodes
        assert harness.netns_topology is not None

        # Bootstrap 3 FE + 2 BE licensed cluster
        start_https_fe(fe1, use_helper=False)
        deployment_id = get_lic(fe1)["deployment_id"]
        c1, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=next_seq(), max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
        )
        code1, _ = https_import(fe1, c1)
        assert code1 in (200, 202)
        wait_lic(fe1, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 1)

        for follower in (fe2, fe3):
            mysql_query(
                fe1.host, fe1.query_port,
                f'ALTER SYSTEM ADD FOLLOWER "{follower.host}:{follower.edit_log_port}"',
                timeout=15.0,
            )
            start_https_fe(follower, use_helper=True)
        for fe in (fe1, fe2, fe3):
            wait_lic(fe, lambda s: s.get("status") == "VALID" and s.get("registered_fe_nodes") == 3)

        for be in (be1, be2):
            harness.start_be(be)
            harness.register_and_wait_be(fe1, be)
        wait_lic(fe1, lambda s: s.get("registered_be_nodes") == 2)

        # Create OLAP table with replication_num=2 + inverted index + control-char nested array
        mysql_query(fe1.host, fe1.query_port, "CREATE DATABASE IF NOT EXISTS chaos_db", timeout=15.0)
        mysql_query(
            fe1.host, fe1.query_port,
            """
            CREATE TABLE chaos_db.t_chaos (
                id INT NOT NULL,
                title VARCHAR(128) NULL,
                content STRING NULL,
                arr ARRAY<STRING> NULL,
                INDEX idx_title (title) USING INVERTED PROPERTIES("parser" = "english"),
                INDEX idx_content (content) USING INVERTED PROPERTIES("parser" = "english")
            ) ENGINE=OLAP
            DUPLICATE KEY(id)
            DISTRIBUTED BY HASH(id) BUCKETS 2
            PROPERTIES ("replication_num" = "2")
            """,
            timeout=30.0,
        )
        # Insert 4 baseline rows including ASCII 0x01 control char in row 1 for F09 CE-3 test
        mysql_query(
            fe1.host, fe1.query_port,
            """
            INSERT INTO chaos_db.t_chaos VALUES
              (1, 'alpha chaos', 'beta signal',
               array('hello "world"', 'slash\\\\path', concat('line1\\nline2\\ttab', char(1), 'ctrl'))),
              (2, NULL, 'beta signal', array('row2')),
              (3, 'other', NULL, array('row3')),
              (4, NULL, NULL, NULL)
            """,
            timeout=30.0,
        )
        # Wait briefly for settling_seconds=5 to pass on FE1
        time.sleep(5.5)

        # =====================================================================
        # F06: Live +30d Forward Jump OUTLIER Protection + Offline Clock Repair
        # (Run BEFORE F05 so PEER_CLOCK_CHECK_INTERVAL_NANOS triggers immediately!)
        # =====================================================================
        master_f06 = find_master()
        st_f06_before = get_lic(master_f06)
        trusted_before_f06 = st_f06_before["trusted_utc"]
        clock_offset_files[master_f06.node_id].write_text(f"{30 * 86400 * 1000}\n", encoding="utf-8")
        try:
            st_f06_jump = wait_lic(
                master_f06,
                lambda s: (
                    (s.get("clock_pending_forward_seconds") or 0) > 2_500_000
                    and s.get("clock_peer_verdict") == "OUTLIER"
                ),
                timeout=75.0,
            )
            trusted_unpolluted = (st_f06_jump["trusted_utc"] - trusted_before_f06) < 300
            reads_alive_during_outlier = int(
                mysql_query(master_f06.host, master_f06.query_port, "SELECT count(*) FROM chaos_db.t_chaos", timeout=15.0).rows[0][0]
            ) == 4
        finally:
            clock_offset_files[master_f06.node_id].write_text("0\n", encoding="utf-8")

        wait_lic(master_f06, lambda s: (s.get("clock_pending_forward_seconds") or 0) == 0, timeout=20.0)

        # Real offline CLOCK_CHALLENGE -> repair-sign (R1) -> CLOCK_REPAIR + replay/stale ticket rejection
        chal_code, chal_body = https_post_json(master_f06, "/api/license/clock/challenge", {})
        challenge_obj = chal_body.get("challenge")
        assert chal_code == 200 and isinstance(challenge_obj, dict), f"Challenge failed: {chal_code} {chal_body}"

        repair_id_1 = str(uuid.uuid4())
        repair_jws_1, _ = ephem.sign_clock_repair(challenge_obj, repair_id_1, key_name="R1")
        rep_code, rep_body = https_post_json(master_f06, "/api/license/clock/repair", {"repair_certificate": repair_jws_1})
        for fe in (fe1, fe2, fe3):
            wait_lic(fe, lambda s: (s.get("clock_epoch") or 0) >= 1, timeout=30.0)
        epoch_after_repair = get_lic(master_f06).get("clock_epoch")

        # Resubmit same repair_jws_1 (idempotent, must NOT increment epoch) + forged/stale challenge with new repair_id.
        # LicenseManager.rate() allows burst=3 with 1 token / 6s refill (challenge + repair + dup consumed 3 tokens),
        # so wait 6.5s before submitting the stale challenge to ensure it reaches cryptographic/challenge validation
        # instead of being throttled by HTTP 429 LICENSE_RATE_LIMITED.
        dup_code, _ = https_post_json(master_f06, "/api/license/clock/repair", {"repair_certificate": repair_jws_1})
        time.sleep(6.5)
        repair_id_2 = str(uuid.uuid4())
        stale_jws, _ = ephem.sign_clock_repair(challenge_obj, repair_id_2, key_name="R1")
        stale_code, _ = https_post_json(master_f06, "/api/license/clock/repair", {"repair_certificate": stale_jws})
        if stale_code == 429:
            time.sleep(6.5)
            stale_code, _ = https_post_json(master_f06, "/api/license/clock/repair", {"repair_certificate": stale_jws})
        epoch_after_dup = get_lic(master_f06).get("clock_epoch")

        out["F06_live_forward_jump_outlier_and_clock_repair"] = {
            "passed": (
                st_f06_jump.get("clock_peer_verdict") == "OUTLIER"
                and trusted_unpolluted
                and reads_alive_during_outlier
                and rep_code in (200, 202)
                and epoch_after_repair == 1
                and dup_code in (200, 202, 400, 409)
                and stale_code in (400, 409)
                and epoch_after_dup == 1
            ),
            "pending_forward_seconds": st_f06_jump.get("clock_pending_forward_seconds"),
            "peer_verdict": st_f06_jump.get("clock_peer_verdict"),
            "trusted_utc_unpolluted": trusted_unpolluted,
            "reads_alive_during_outlier": reads_alive_during_outlier,
            "clock_repair_http": rep_code,
            "clock_epoch_after_repair": epoch_after_repair,
            "duplicate_repair_http": dup_code,
            "stale_challenge_new_id_http": stale_code,
            "clock_epoch_unchanged_after_replay": epoch_after_dup == 1,
        }

        # =====================================================================
        # F05: Live -24h Wall-Clock Rollback & Auto-Recovery
        # =====================================================================
        master_f05 = find_master()
        trusted_before_f05 = get_lic(master_f05)["trusted_utc"]
        clock_offset_files[master_f05.node_id].write_text(f"{-24 * 3600 * 1000}\n", encoding="utf-8")
        try:
            st_f05_roll = wait_lic(
                master_f05,
                lambda s: bool(s.get("clock_local_suspect")) and bool(s.get("clock_enforced")),
                timeout=25.0,
            )
            monotonic_preserved = st_f05_roll["trusted_utc"] >= trusted_before_f05
            rollback_denied_6200 = False
            try:
                mysql_query(master_f05.host, master_f05.query_port, "SELECT count(*) FROM chaos_db.t_chaos", timeout=10.0)
            except RuntimeError as exc:
                rollback_denied_6200 = "6200" in str(exc) and "CLOCK" in str(exc).upper()
        finally:
            clock_offset_files[master_f05.node_id].write_text("0\n", encoding="utf-8")

        st_f05_rec = wait_lic(
            master_f05,
            lambda s: not bool(s.get("clock_local_suspect")) and s.get("status") == "VALID",
            timeout=25.0,
        )
        rows_after_f05 = int(
            mysql_query(master_f05.host, master_f05.query_port, "SELECT count(*) FROM chaos_db.t_chaos", timeout=15.0).rows[0][0]
        )
        out["F05_live_clock_rollback_24h_and_recovery"] = {
            "passed": monotonic_preserved and rollback_denied_6200 and rows_after_f05 == 4,
            "trusted_utc_monotonic": monotonic_preserved,
            "local_suspect_triggered": bool(st_f05_roll.get("clock_local_suspect")),
            "query_blocked_6200_during_rollback": rollback_denied_6200,
            "auto_recovered_valid": st_f05_rec.get("status") == "VALID",
            "rows_after_recovery": rows_after_f05,
        }

        # =====================================================================
        # F07: Live Follower->Master HTTPS Response Drop -> 503 UNKNOWN -> Poll APPLIED
        # Synchronized deterministically on FE3 BDBJE replay while Master's 2s netem holds HTTP 200!
        # =====================================================================
        master_f07 = find_master()
        followers_f07 = [fe for fe in harness.fe_nodes if fe.node_id != master_f07.node_id]
        fwd_fe, obs_fe = followers_f07[0], followers_f07[1]
        seq_f07 = next_seq()
        cert_f07, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=seq_f07, max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
        )
        expected_fp_f07 = hashlib.sha256(cert_f07.encode("ascii")).hexdigest()
        fwd_veth_hub = harness.netns_topology.nodes[fwd_fe.node_id]["veth_hub"]
        hub_ns = harness.netns_topology.hub_ns
        f07_resp_holder: Dict[str, Any] = {}

        def _do_f07_import() -> None:
            try:
                c, b = https_import(fwd_fe, cert_f07, timeout=45.0)
                f07_resp_holder["code"] = c
                f07_resp_holder["body"] = b
            except Exception as exc:  # noqa: BLE001
                f07_resp_holder["error"] = str(exc)

        try:
            # Delay ONLY packets entering fwd_fe by 1200ms (< 3000ms connectTimeout & < 2000ms probe budget).
            # Master <-> obs_fe BDBJE quorum remains 0ms! Once obs_fe observes seq_f07 committed,
            # Master's HTTP 200 reply to fwd_fe is guaranteed to be sitting in fwd_veth_hub's 1.2s delay queue.
            _ns_tc(hub_ns, ["qdisc", "replace", "dev", fwd_veth_hub, "root", "netem", "delay", "1200ms"])
            t_imp = threading.Thread(target=_do_f07_import, daemon=True)
            t_imp.start()
            wait_lic(obs_fe, lambda s: s.get("highest_sequence") == seq_f07, timeout=25.0)
            # Drop the delayed HTTP 200 response arriving at fwd_fe while letting host <-> fwd_fe finish!
            _ns_iptables(
                fwd_fe.netns,
                ["-I", "INPUT", "-s", master_f07.host, "-p", "tcp", "--sport", str(shared_https_port), "-j", "DROP"],
            )
            t_imp.join(timeout=45.0)
        finally:
            _ns_iptables(fwd_fe.netns, ["-F"], check=False)
            _ns_tc(hub_ns, ["qdisc", "del", "dev", fwd_veth_hub, "root"], check=False)

        f07_http = f07_resp_holder.get("code")
        f07_body = f07_resp_holder.get("body") or {}
        f07_got_503_unknown = (
            f07_http == 503
            and f07_body.get("submission_status") == "UNKNOWN"
            and f07_body.get("fingerprint") == expected_fp_f07
        )
        # Poll receipt via Follower fwd_fe after network heals -> must return 200 APPLIED!
        rc_code, _, rc_raw = _https_request(
            f"https://{fwd_fe.host}:{shared_https_port}/api/license/imports/{expected_fp_f07}",
            cafile=ca_crt,
            basic_auth=("root", ""),
            timeout=15.0,
        )
        rc_obj = json.loads(rc_raw) if rc_code == 200 else {}
        f07_receipt_applied = rc_code == 200 and rc_obj.get("submission_status") == "APPLIED"
        out["F07_live_follower_drop_503_unknown_and_receipt"] = {
            "passed": f07_got_503_unknown and f07_receipt_applied,
            "follower_import_http": f07_http,
            "follower_submission_status": f07_body.get("submission_status"),
            "fingerprint_matched": f07_body.get("fingerprint") == expected_fp_f07,
            "receipt_poll_http": rc_code,
            "receipt_submission_status": rc_obj.get("submission_status"),
        }

        # =====================================================================
        # F01: CE-1 Real BDBJE Blackhole During Import + Master Failover + Old Master Re-Promotion
        # =====================================================================
        old_master = find_master()
        seq_f01_bh = next_seq()
        cert_f01_bh, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=seq_f01_bh, max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
        )
        edit_port = str(old_master.edit_log_port)
        f01_imp_res: Dict[str, Any] = {}

        def _f01_import_race() -> None:
            try:
                c, b = https_import(old_master, cert_f01_bh, timeout=20.0)
                f01_imp_res["code"] = c
                f01_imp_res["body"] = b
            except Exception as exc:  # noqa: BLE001
                f01_imp_res["error"] = str(exc)

        try:
            t_bh = threading.Thread(target=_f01_import_race, daemon=True)
            t_bh.start()
            time.sleep(0.02)
            # Blackhole BDBJE edit_log_port in old_master's netns
            for rule in (
                ["-I", "OUTPUT", "-p", "tcp", "--dport", edit_port, "-j", "DROP"],
                ["-I", "OUTPUT", "-p", "tcp", "--sport", edit_port, "-j", "DROP"],
                ["-I", "INPUT", "-p", "tcp", "--dport", edit_port, "-j", "DROP"],
                ["-I", "INPUT", "-p", "tcp", "--sport", edit_port, "-j", "DROP"],
            ):
                _ns_iptables(old_master.netns, rule)
            # Wait for BDBJE quorum among the remaining 2 FEs to elect a new Master
            new_master = find_master(exclude=old_master.node_id, timeout=140.0)
            t_bh.join(timeout=25.0)
        finally:
            _ns_iptables(old_master.netns, ["-F"], check=False)

        # Partitioned old_master triggers BDBJE lease-loss exit / RollbackException and must reopen
        # its ReplicatedEnvironment cleanly before rejoining quorum and being re-promoted.
        harness.stop_fe(old_master)
        start_https_fe(old_master, use_helper=False)
        wait_lic(old_master, lambda s: s.get("status") == "VALID" and s.get("recovery_ready") is True, timeout=45.0)
        wait_all_fe_alive(new_master, expected_count=3, timeout=45.0)

        # Re-promote old_master by stepping down current Master (up to 3 restarts) to exercise CE-1 onMasterStart()
        cur_m = find_master()
        repromote_attempts = 0
        while cur_m.node_id != old_master.node_id and repromote_attempts < 3:
            repromote_attempts += 1
            harness.stop_fe(cur_m)
            next_m = find_master(exclude=cur_m.node_id, timeout=60.0)
            start_https_fe(cur_m, use_helper=False)
            wait_lic(cur_m, lambda s: s.get("status") == "VALID" and s.get("recovery_ready") is True, timeout=45.0)
            wait_all_fe_alive(next_m, expected_count=3, timeout=45.0)
            cur_m = find_master()

        seq_f01_post = next_seq()
        cert_f01_post, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=seq_f01_post, max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
        )
        post_code, _ = https_import(cur_m, cert_f01_post)
        for fe in (fe1, fe2, fe3):
            wait_lic(fe, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == seq_f01_post, timeout=45.0)
        out["F01_live_ce1_bdbje_blackhole_and_repromotion"] = {
            "passed": (
                new_master.node_id != old_master.node_id
                and post_code in (200, 202)
                and get_lic(cur_m).get("status") == "VALID"
            ),
            "old_master": old_master.node_id,
            "failover_master": new_master.node_id,
            "final_master": cur_m.node_id,
            "old_master_repromoted": cur_m.node_id == old_master.node_id,
            "post_recovery_import_http": post_code,
            "converged_sequence": seq_f01_post,
        }

        # =====================================================================
        # F02: High-Frequency Master SIGKILL Failover Storm (5 Consecutive Cycles)
        # =====================================================================
        f02_cycles: List[Dict[str, Any]] = []
        f02_all_ok = True
        for cyc in range(5):
            m_kill = find_master()
            t_kill = time.monotonic()
            harness.kill_node(m_kill, signal.SIGKILL)
            m_next = find_master(exclude=m_kill.node_id, timeout=60.0)
            rto_s = round(time.monotonic() - t_kill, 2)
            cyc_seq = next_seq()
            cyc_cert, _ = ephem.sign_license(
                deployment_id=deployment_id, sequence=cyc_seq, max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
            )
            cyc_code, _ = https_import(m_next, cyc_cert)
            start_https_fe(m_kill, use_helper=False)
            wait_all_fe_alive(m_next, expected_count=3, timeout=60.0)
            for fe in (fe1, fe2, fe3):
                wait_lic(fe, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == cyc_seq, timeout=45.0)
            cnt = int(mysql_query(m_next.host, m_next.query_port, "SELECT count(*) FROM chaos_db.t_chaos", timeout=15.0).rows[0][0])
            cyc_ok = cyc_code in (200, 202) and cnt == 4
            if not cyc_ok:
                f02_all_ok = False
            f02_cycles.append({
                "cycle": cyc + 1,
                "killed_master": m_kill.node_id,
                "elected_master": m_next.node_id,
                "failover_rto_s": rto_s,
                "import_http": cyc_code,
                "sequence": cyc_seq,
                "row_count": cnt,
            })
        out["F02_live_master_sigkill_storm_5x"] = {
            "passed": f02_all_ok and len(f02_cycles) == 5,
            "cycles": f02_cycles,
        }

        # =====================================================================
        # F03: Follower Offline Catch-Up (3 Renewals + DDL + DML) + Replay-Gap Test
        # =====================================================================
        master_f03 = find_master()
        f_off = [fe for fe in harness.fe_nodes if fe.node_id != master_f03.node_id][0]
        harness.stop_fe(f_off)
        for _ in range(3):
            s_i = next_seq()
            c_i, _ = ephem.sign_license(
                deployment_id=deployment_id, sequence=s_i, max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
            )
            c_code, _ = https_import(master_f03, c_i)
            if c_code == 429:
                time.sleep(6.5)
                c_code, _ = https_import(master_f03, c_i)
            assert c_code in (200, 202), f"F03 renewal import failed: {c_code}"
        target_seq_f03 = seq
        mysql_query(
            master_f03.host, master_f03.query_port,
            "INSERT INTO chaos_db.t_chaos VALUES (5, 'offline catchup', 'signal 5', ['r5']), (6, 'offline catchup 2', 'signal 6', ['r6'])",
            timeout=20.0,
        )
        mysql_query(
            master_f03.host, master_f03.query_port,
            "CREATE TABLE chaos_db.t_f03_ddl (k INT, v STRING) ENGINE=OLAP DUPLICATE KEY(k) "
            "DISTRIBUTED BY HASH(k) BUCKETS 1 PROPERTIES ('replication_num' = '2')",
            timeout=20.0,
        )
        start_https_fe(f_off, use_helper=False)
        wait_all_fe_alive(master_f03, expected_count=3, timeout=60.0)
        st_f03_cat = wait_lic(
            f_off,
            lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == target_seq_f03,
            timeout=45.0,
        )
        f03_rows_on_follower = int(
            mysql_query(f_off.host, f_off.query_port, "SELECT count(*) FROM chaos_db.t_chaos", timeout=15.0).rows[0][0]
        )
        # Also verify skipped-journal replay_gaps recording & closure via LicenseEnvPersistenceTest
        mvn_env = build_clean_subprocess_env(java_home)
        f03_junit = subprocess.run(
            [
                "mvn", "-o", "test", "-pl", "fe-common,fe-core",
                "-Dtest=LicenseEnvPersistenceTest",
                "-Dsurefire.failIfNoSpecifiedTests=false",
                "-Dcheckstyle.skip=true",
            ],
            cwd=str(repo_root / "fe"),
            env=mvn_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
            check=False,
        )
        out["F03_live_follower_catchup_and_replay_gaps"] = {
            "passed": (
                st_f03_cat.get("status") == "VALID"
                and st_f03_cat.get("highest_sequence") == target_seq_f03
                and (st_f03_cat.get("replay_gaps") or 0) == 0
                and f03_rows_on_follower == 6
                and f03_junit.returncode == 0
            ),
            "offline_follower": f_off.node_id,
            "caught_up_sequence": st_f03_cat.get("highest_sequence"),
            "follower_replay_gaps": st_f03_cat.get("replay_gaps"),
            "follower_queried_rows": f03_rows_on_follower,
            "replay_gap_junit_rc": f03_junit.returncode,
        }

        # =====================================================================
        # F08: Live BE SIGKILL Restart (2x) + tc netem 10% Loss / 100ms Delay Jitter
        # =====================================================================
        master_f08 = find_master()
        be2_veth_hub = harness.netns_topology.nodes[be2.node_id]["veth_hub"]
        be_restarts_ok = True
        try:
            _ns_tc(
                harness.netns_topology.hub_ns,
                ["qdisc", "replace", "dev", be2_veth_hub, "root", "netem", "delay", "100ms", "loss", "10%"],
            )
            for idx_be in range(2):
                # Kill BE1 abruptly while BE2 experiences 10% loss + 100ms jitter;
                # retry SELECT while FE's heartbeat/blacklist routes reads to surviving BE2!
                harness.kill_node(be1, signal.SIGKILL)
                read_during_kill = 0
                rd_deadline = time.monotonic() + 25.0
                while time.monotonic() < rd_deadline:
                    try:
                        read_during_kill = int(
                            mysql_query(master_f08.host, master_f08.query_port, "SELECT count(*) FROM chaos_db.t_chaos", timeout=15.0).rows[0][0]
                        )
                        if read_during_kill >= 6:
                            break
                    except RuntimeError:
                        time.sleep(1.5)
                harness.start_be(be1)
                # Wait until SHOW BACKENDS shows both BEs Alive=true
                deadline_be = time.monotonic() + 60.0
                both_alive = False
                while time.monotonic() < deadline_be:
                    bres = mysql_query(master_f08.host, master_f08.query_port, "SHOW BACKENDS", timeout=10.0)
                    cols = {c: i for i, c in enumerate(bres.columns)}
                    a_i = cols.get("Alive")
                    if a_i is not None and sum(1 for r in bres.rows if r[a_i].lower() == "true") == 2:
                        both_alive = True
                        break
                    time.sleep(1.0)
                if not both_alive or read_during_kill < 6:
                    be_restarts_ok = False
                # Insert 1 new row under active netem jitter once both replicas are back (retry on transient netem drop)
                new_id = 7 + idx_be
                ins_ok = False
                for _attempt in range(4):
                    try:
                        mysql_query(
                            master_f08.host, master_f08.query_port,
                            f"INSERT INTO chaos_db.t_chaos VALUES ({new_id}, 'netem row', 'jitter {new_id}', array('j{new_id}'))",
                            timeout=30.0,
                        )
                        ins_ok = True
                        break
                    except RuntimeError:
                        time.sleep(2.0)
                if not ins_ok:
                    be_restarts_ok = False
        finally:
            _ns_tc(harness.netns_topology.hub_ns, ["qdisc", "del", "dev", be2_veth_hub, "root"], check=False)

        # Wait for tablets healthy after netem removed
        tablets_healthy = False
        deadline_tab = time.monotonic() + 45.0
        while time.monotonic() < deadline_tab:
            tres = mysql_query(master_f08.host, master_f08.query_port, "SHOW TABLETS FROM chaos_db.t_chaos", timeout=10.0)
            cols = {c: i for i, c in enumerate(tres.columns)}
            st_i = cols.get("State")
            if tres.rows and st_i is not None and all(r[st_i] == "NORMAL" for r in tres.rows):
                tablets_healthy = True
                break
            time.sleep(1.0)
        rows_after_f08 = int(
            mysql_query(master_f08.host, master_f08.query_port, "SELECT count(*) FROM chaos_db.t_chaos", timeout=15.0).rows[0][0]
        )
        out["F08_live_be_sigkill_and_netem_jitter"] = {
            "passed": be_restarts_ok and tablets_healthy and rows_after_f08 == 8,
            "be_sigkill_cycles_ok": be_restarts_ok,
            "all_tablets_normal_post_jitter": tablets_healthy,
            "final_rows": rows_after_f08,
        }

        # =====================================================================
        # F09: Live JDBC autoReconnect=true + KILL CONNECTION (CE-3 Live Repro)
        # =====================================================================
        master_f09 = find_master()
        jdbc_dir = stage_dir / "f09-jdbc-probe"
        jdbc_dir.mkdir(parents=True, exist_ok=True)
        mysql_driver = _find_mysql_jdbc_jar()
        jdbc_cp = ":".join([
            str(output_dir / "be" / "lib" / "java_extensions" / "jdbc-scanner" / "*"),
            str(output_dir / "be" / "lib" / "java_extensions" / "preload-extensions" / "*"),
            str(output_dir / "be" / "lib" / "java_extensions" / "java-udf" / "*"),
            str(mysql_driver),
        ])
        subprocess.run(
            [
                str(Path(java_home) / "bin" / "javac"),
                "-cp", jdbc_cp, "-d", str(jdbc_dir),
                str(SCRIPT_DIR / "ChaosJdbcProbe.java"),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        f09_proc = subprocess.run(
            [
                str(Path(java_home) / "bin" / "java"),
                "--add-opens=java.base/java.lang=ALL-UNNAMED",
                f"-DlogPath={jdbc_dir}",
                "-cp", f"{jdbc_dir}:{jdbc_cp}",
                "org.apache.doris.jdbc.ChaosJdbcProbe",
                master_f09.host, str(master_f09.query_port), "chaos_db", "t_chaos",
            ],
            cwd=str(jdbc_dir),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, check=False,
        )
        f09_json = None
        for ln in reversed(f09_proc.stdout.splitlines()):
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                try:
                    f09_json = json.loads(ln)
                    break
                except json.JSONDecodeError:
                    pass
        out["F09_live_ce3_jdbc_autoreconnect_kill_connection"] = (
            f09_json
            if isinstance(f09_json, dict)
            else {"passed": False, "rc": f09_proc.returncode, "stderr": f09_proc.stderr[-400:]}
        )

        # =====================================================================
        # F11: Live fe-stall-collect.sh on SIGSTOP-Frozen FE + Healthy FE + Exiting Target
        # =====================================================================
        master_f11 = find_master()
        target_fe = [fe for fe in harness.fe_nodes if fe.node_id != master_f11.node_id][0]
        stall_script = str(repo_root / "tools" / "fe-stall-collect.sh")
        jcmd_bin = str(Path(java_home) / "bin" / "jcmd")
        f11_frozen_dir = stage_dir / "f11-frozen"
        f11_healthy_dir = stage_dir / "f11-healthy"
        f11_exit_dir = stage_dir / "f11-exiting"

        # 11a: SIGSTOP-frozen live FE -> fe-stall-collect must complete within timeout budget (never hang!)
        assert target_fe.pid is not None
        t_frz = time.monotonic()
        os.kill(target_fe.pid, signal.SIGSTOP)
        try:
            frz_proc = subprocess.run(
                [
                    "/usr/sbin/ip", "netns", "exec", target_fe.netns,
                    "bash", stall_script,
                    "--pid", str(target_fe.pid),
                    "--output", str(f11_frozen_dir),
                    "--jvm", "--jcmd", jcmd_bin,
                    "--http-port", str(shared_https_port),
                    "--https", "--cacert", str(ca_crt),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, check=False,
            )
            frz_elapsed = round(time.monotonic() - t_frz, 2)
        finally:
            os.kill(target_fe.pid, signal.SIGCONT)
        frz_ok = f11_frozen_dir.is_dir() and any(f11_frozen_dir.iterdir()) and frz_elapsed < 55.0

        # 11b: Healthy live FE -> full 3 thread dumps + HTTPS metrics + fe-thread-dump-summary.py parse
        hlth_proc = subprocess.run(
            [
                "/usr/sbin/ip", "netns", "exec", target_fe.netns,
                "bash", stall_script,
                "--pid", str(target_fe.pid),
                "--output", str(f11_healthy_dir),
                "--jvm", "--jcmd", jcmd_bin,
                "--http-port", str(shared_https_port),
                "--https", "--cacert", str(ca_crt),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, check=False,
        )
        jstack_files = (
            sorted(f11_healthy_dir.glob("jvm-threads-*.txt"))
            + sorted(f11_healthy_dir.glob("jstack*.txt"))
            + sorted(f11_healthy_dir.glob("thread*.txt"))
        )
        summary_ok = False
        if jstack_files:
            sum_p = subprocess.run(
                [sys.executable, str(repo_root / "tools" / "fe-thread-dump-summary.py"), str(jstack_files[0])],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=False,
            )
            summary_ok = sum_p.returncode == 0 and len(sum_p.stdout.strip()) > 20

        # 11c: Short-lived process exiting mid-collection -> starttime/exit detection without hanging
        sleeper = subprocess.Popen(["sleep", "2"])
        try:
            exit_proc = subprocess.run(
                ["bash", stall_script, "--pid", str(sleeper.pid), "--output", str(f11_exit_dir), "--jvm", "--jcmd", jcmd_bin],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=False,
            )
        finally:
            sleeper.wait(timeout=10)
        exit_detect_ok = f11_exit_dir.is_dir() and any(f11_exit_dir.iterdir())

        out["F11_live_fe_stall_collect_frozen_and_exiting"] = {
            "passed": frz_ok and hlth_proc.returncode == 0 and summary_ok and exit_detect_ok,
            "frozen_completed_without_hang": frz_ok,
            "frozen_elapsed_s": frz_elapsed,
            "frozen_rc": frz_proc.returncode,
            "healthy_rc": hlth_proc.returncode,
            "healthy_thread_dumps": len(jstack_files),
            "thread_dump_summary_parsed": summary_ok,
            "mid_collection_exit_detected": exit_detect_ok,
        }

        # =====================================================================
        # M08: LicenseFeTls KeyStore Hot-Reload (120 reloads) + 300 Concurrent HTTPS Forwards
        # =====================================================================
        master_m08 = find_master()
        fwd_m08 = [fe for fe in harness.fe_nodes if fe.node_id != master_m08.node_id][0]
        assert fwd_m08.pid is not None
        monitor.capture_nmt_baseline(fwd_m08.pid)
        histo_m08_before = monitor.capture_class_histogram(fwd_m08.pid, live=False)
        fd_m08_before = len(os.listdir(f"/proc/{fwd_m08.pid}/fd"))

        stop_touch = threading.Event()
        touch_count = [0]

        def _touch_jks_worker() -> None:
            while not stop_touch.is_set() and touch_count[0] < 120:
                now_t = time.time()
                os.utime(jks_path, (now_t, now_t))
                touch_count[0] += 1
                time.sleep(0.025)

        val_cert, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=seq + 50, max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
        )

        def _m08_https_worker(_idx: int) -> Tuple[int, int]:
            ok_v = 0
            ok_c = 0
            for _ in range(50):
                # GET /api/license/deployment forwards 100% over LicenseFeTls Follower->Master without 10/min rate cap.
                vc, _, _ = _https_request(
                    f"https://{fwd_m08.host}:{shared_https_port}/api/license/deployment",
                    cafile=ca_crt,
                    basic_auth=("root", ""),
                    timeout=15.0,
                )
                if vc == 200:
                    ok_v += 1
                cc, _, _ = _https_request(
                    f"https://{fwd_m08.host}:{shared_https_port}/api/license/capability",
                    cafile=ca_crt,
                    basic_auth=("root", ""),
                    timeout=10.0,
                )
                if cc == 200:
                    ok_c += 1
            return ok_v, ok_c

        touch_thr = threading.Thread(target=_touch_jks_worker, daemon=True)
        touch_thr.start()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            m08_res = list(pool.map(_m08_https_worker, range(6)))
        stop_touch.set()
        touch_thr.join(timeout=5.0)
        time.sleep(1.5)

        m08_val_ok = sum(v for v, _ in m08_res)
        m08_cap_ok = sum(c for _, c in m08_res)
        nmt_m08_diff = monitor.capture_nmt_summary(fwd_m08.pid, diff=True)
        histo_m08_after = monitor.capture_class_histogram(fwd_m08.pid, live=False)
        fd_m08_after = len(os.listdir(f"/proc/{fwd_m08.pid}/fd"))

        ssl_ctx_before = sum(
            v.get("instances", 0) for k, v in histo_m08_before.items() if "SSLContextImpl" in k
        )
        ssl_ctx_after = sum(
            v.get("instances", 0) for k, v in histo_m08_after.items() if "SSLContextImpl" in k
        )
        fd_m08_delta = fd_m08_after - fd_m08_before
        ssl_ctx_delta = ssl_ctx_after - ssl_ctx_before
        out["M08_live_tls_keystore_hot_reload_memory"] = {
            "passed": (
                m08_val_ok == 300
                and m08_cap_ok == 300
                and touch_count[0] >= 50
                and fd_m08_delta <= 32
                and ssl_ctx_delta <= 32
            ),
            "keystore_mtime_reloads": touch_count[0],
            "forwarded_validate_http200": m08_val_ok,
            "capability_http200": m08_cap_ok,
            "fd_before": fd_m08_before,
            "fd_after": fd_m08_after,
            "fd_delta": fd_m08_delta,
            "ssl_context_delta": ssl_ctx_delta,
            "nmt_off_heap_committed_kb": nmt_m08_diff.get("off_heap_committed_kb"),
        }

        # =====================================================================
        # M02: Historical MEM-001..MEM-022 Targeted Stress & Baseline Audit on Live ZGC FE
        # =====================================================================
        master_m02 = find_master()
        assert master_m02.pid is not None
        histo_m02_before = monitor.capture_class_histogram(master_m02.pid, live=True)

        # MEM-007: 1,000 BE-backed queries on a single persistent MySQL session (batch via stdin)
        batch_sql = "SELECT count(*) FROM chaos_db.t_chaos;\n" * 1000
        mem007_res = mysql_query(master_m02.host, master_m02.query_port, batch_sql, use_stdin=True, timeout=60.0)
        # MEM-020: 200 protocol-level COM_STMT_PREPARE + COM_RESET_CONNECTION cycles
        mem020_res = _mysql_com_reset_connection_cycles(master_m02.host, master_m02.query_port, cycles=200)
        # MEM-003/004/010/012: 15 CREATE/DROP DATABASE + SHOW CATALOGS metadata churn cycles
        for c_i in range(15):
            mysql_query(master_m02.host, master_m02.query_port, f"CREATE DATABASE IF NOT EXISTS m02_churn_{c_i}", timeout=10.0)
            mysql_query(master_m02.host, master_m02.query_port, f"DROP DATABASE IF EXISTS m02_churn_{c_i}", timeout=10.0)
        # MEM-008: 150 short INSERT transactions on chaos_db.t_f03_ddl
        for tx_i in range(150):
            mysql_query(
                master_m02.host, master_m02.query_port,
                f"INSERT INTO chaos_db.t_f03_ddl VALUES ({tx_i}, 'tx_{tx_i}')",
                timeout=15.0,
            )

        time.sleep(1.5)
        histo_m02_after = monitor.capture_class_histogram(master_m02.pid, live=True)
        histo_m02_diff = diff_class_histograms(histo_m02_before, histo_m02_after, top_n=10)
        prep_ctx_after = sum(
            v.get("instances", 0) for k, v in histo_m02_after.items() if "PrepareStmtContext" in k
        )
        massdb_lic_growth = [
            c for c in histo_m02_diff["top_growing_classes"]
            if "massdb.license" in c.get("class", "") and c.get("delta_bytes", 0) > 1024 * 1024
        ]
        out["M02_live_mem001_022_baseline_audit"] = {
            "passed": (
                len(mem007_res.rows) >= 1000
                and mem020_res["reset_ok"] == 200
                and len(massdb_lic_growth) == 0
            ),
            "mem007_single_conn_be_queries": len(mem007_res.rows),
            "mem020_com_reset_cycles": mem020_res,
            "mem020_live_prepare_stmt_contexts_post_disconnect": prep_ctx_after,
            "mem008_short_txn_inserts": 150,
            "massdb_license_unbounded_growth": massdb_lic_growth,
            "top_growing_classes_baseline": histo_m02_diff["top_growing_classes"][:5],
        }

        # Collect Stage 1 ZGC + BE telemetry
        fe_gc: Dict[str, Any] = {}
        gc_clean = True
        for fe in (fe1, fe2, fe3):
            gtxt = fe.gc_log_path.read_text(encoding="utf-8", errors="replace") if fe.gc_log_path.is_file() else ""
            gs = parse_gc_log(gtxt)
            fe_gc[fe.node_id] = {
                "zgc_cycle_count": gs.get("zgc_cycle_count"),
                "zgc_allocation_stalls": gs.get("zgc_allocation_stalls"),
                "full_gc_total": gs.get("full_gc_total"),
                "zgc_pause_p99_ms": gs.get("zgc_pause_p99_ms"),
            }
            if (gs.get("zgc_allocation_stalls") or 0) != 0 or (gs.get("full_gc_total") or 0) != 0:
                gc_clean = False
        dmesg_after = check_dmesg_oom(baseline_lines=dmesg_before.get("lines", []))
        out["stage1_memory_summary"] = {
            "passed": gc_clean and dmesg_after.get("new_oom_events", 0) == 0,
            "fe_zgc": fe_gc,
            "dmesg_new_oom_events": dmesg_after.get("new_oom_events", 0),
        }
    finally:
        for fe in harness.fe_nodes:
            if fe.netns:
                _ns_iptables(fe.netns, ["-F"], check=False)
        out["stage1_teardown"] = harness.stop_all()
        out["ephemeral_private_keys_removed"] = ephem.cleanup_private_keys()
        out["prod_doris_fe_jar_untouched"] = sha256_file(prod_fe_jar) == prod_jar_sha_before

    return out


def run_f04_tmpfs_enospc_and_f12_mixed_upgrade(
    repo_root: Path, output_dir: Path, run_dir: Path, gc_mode: str = "zgc"
) -> Dict[str, Any]:
    """Run F04 (real tmpfs ENOSPC on Master doris-meta) and F12 (mixed auto/legacy Master SIGKILL rollback)."""
    repo_root = repo_root.resolve()
    output_dir = output_dir.resolve()
    run_dir = run_dir.resolve()
    java_home = detect_java_home()
    out: Dict[str, Any] = {}

    # --- F04: Real 32 MiB tmpfs ENOSPC on Master doris-meta ---
    f04_dir = run_dir / "stage2-f04-tmpfs-enospc"
    f04_dir.mkdir(parents=True, exist_ok=True)
    tmpfs_mnt = f04_dir / "tmpfs-meta"
    tmpfs_mnt.mkdir(parents=True, exist_ok=True)
    ephem4 = EphemeralTrustBundle(
        repo_root=repo_root, output_dir=output_dir, work_dir=f04_dir / "ephem", java_home=java_home
    )
    jar4 = ephem4.build()
    jks4, ca4 = _generate_ephemeral_https_keystore(f04_dir / "certs", java_home, "massdbf04")
    https_p4 = 28850
    harness4 = ClusterHarness(
        output_dir=output_dir,
        run_dir=f04_dir / "cluster",
        fe_count=1,
        be_count=0,
        gc_mode=gc_mode,
        fe_heap_mb=1024,
        base_port=28800,
        fe_jar_override=jar4,
    )
    fe4 = harness4.fe_nodes[0]
    fe4.meta_dir = tmpfs_mnt
    fe4.extra_conf.update({
        "enable_https": "true",
        "https_port": str(https_p4),
        "key_store_path": str(jks4),
        "key_store_password": "massdbf04",
        "key_store_type": "JKS",
        "key_store_alias": "massdb_test",
        "massdb_license_fe_management_ports": f"127.0.0.1:{fe4.edit_log_port}={https_p4}",
        "bdbje_reserved_disk_bytes": "1048576",
        "bdbje_free_disk_bytes": "1048576",
    })
    h4 = _make_https_helpers(harness4, {fe4.node_id: https_p4}, ca4, java_home)
    mounted = False
    try:
        subprocess.run(["/usr/bin/mount", "-t", "tmpfs", "-o", "size=64M", "tmpfs", str(tmpfs_mnt)], check=True)
        mounted = True
        harness4.stage_nodes()
        h4["start_https_fe"](fe4, use_helper=False)
        dep4 = h4["get_lic"](fe4)["deployment_id"]
        one_year = int(time.time()) + 86400 * 365
        c4_1, _ = ephem4.sign_license(deployment_id=dep4, sequence=1, max_fe_nodes=1, max_be_nodes=1, expires_at=one_year)
        c4_2, _ = ephem4.sign_license(deployment_id=dep4, sequence=2, max_fe_nodes=1, max_be_nodes=1, expires_at=one_year)
        imp1_code, _ = h4["https_import"](fe4, c4_1)
        assert imp1_code in (200, 202)
        h4["wait_lic"](fe4, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 1)

        # Fill tmpfs to 100% ENOSPC
        filler = tmpfs_mnt / "enospc_fill.bin"
        enospc_triggered = False
        try:
            with filler.open("wb") as fh:
                chunk = b"\x00" * (256 * 1024)
                while True:
                    fh.write(chunk)
                    fh.flush()
                    os.fsync(fh.fileno())
        except OSError:
            enospc_triggered = True

        # Attempt license import seq=2 under 100% full meta_dir (must fail cleanly or halt BDBJE without corrupting seq=1)
        enospc_import_failed = False
        try:
            code_full, _ = h4["https_import"](fe4, c4_2, timeout=15.0)
            enospc_import_failed = code_full >= 400
        except Exception:  # noqa: BLE001
            enospc_import_failed = True

        # Release space on tmpfs and recover FE (restart if BDBJE exited on ENOSPC, or verify live state)
        filler.unlink(missing_ok=True)
        if fe4.pid is None or not Path(f"/proc/{fe4.pid}").exists():
            h4["start_https_fe"](fe4, use_helper=False)
        else:
            # Verify FE is responsive; restart if BDBJE entered read-only/halted state
            try:
                st_post = h4["get_lic"](fe4, timeout=5.0)
                if st_post.get("status") != "VALID":
                    harness4.stop_fe(fe4)
                    h4["start_https_fe"](fe4, use_helper=False)
            except Exception:  # noqa: BLE001
                harness4.stop_fe(fe4)
                h4["start_https_fe"](fe4, use_helper=False)

        st_rec1 = h4["wait_lic"](fe4, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 1, timeout=45.0)
        imp2_code, _ = h4["https_import"](fe4, c4_2)
        st_rec2 = h4["wait_lic"](fe4, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 2, timeout=30.0)
        out["F04_live_tmpfs_enospc_recovery"] = {
            "passed": (
                enospc_triggered
                and enospc_import_failed
                and st_rec1.get("highest_sequence") == 1
                and imp2_code in (200, 202)
                and st_rec2.get("highest_sequence") == 2
            ),
            "enospc_triggered": enospc_triggered,
            "import_failed_cleanly_under_enospc": enospc_import_failed,
            "seq1_intact_after_recovery": st_rec1.get("highest_sequence") == 1,
            "seq2_post_recovery_http": imp2_code,
            "seq2_applied_after_recovery": st_rec2.get("highest_sequence") == 2,
        }
    finally:
        out["f04_teardown"] = harness4.stop_all()
        ephem4.cleanup_private_keys()
        if mounted:
            subprocess.run(["/usr/bin/umount", str(tmpfs_mnt)], check=False)
            if str(tmpfs_mnt) in Path("/proc/mounts").read_text(encoding="utf-8", errors="replace"):
                subprocess.run(["/usr/bin/umount", "-l", str(tmpfs_mnt)], check=False)

    # --- F12: Mixed-Version Rolling Upgrade (2 auto + 1 legacy) Mid-Flight Master SIGKILL ---
    f12_dir = run_dir / "stage2-f12-mixed-upgrade"
    f12_dir.mkdir(parents=True, exist_ok=True)
    ephem12 = EphemeralTrustBundle(
        repo_root=repo_root, output_dir=output_dir, work_dir=f12_dir / "ephem", java_home=java_home
    )
    jar12 = ephem12.build()
    https_p12 = 28950
    harness12 = ClusterHarness(
        output_dir=output_dir,
        run_dir=f12_dir / "cluster",
        fe_count=3,
        be_count=0,
        gc_mode=gc_mode,
        fe_heap_mb=1024,
        base_port=28900,
        fe_jar_override=jar12,
        use_netns=True,
        netns_subnet_octet=97,
    )
    jks12, ca12 = _generate_ephemeral_https_keystore(
        f12_dir / "certs", java_home, "massdbf12", extra_san_ips=[fe.host for fe in harness12.fe_nodes]
    )
    mgmt12 = ",".join(f"{fe.host}:{fe.edit_log_port}={https_p12}" for fe in harness12.fe_nodes)
    fe12_https = {fe.node_id: https_p12 for fe in harness12.fe_nodes}
    # FE1 & FE2 = "auto" (upgraded), FE3 = "legacy" (not yet upgraded) -> mixed 2/3 upgrade state!
    for idx, fe in enumerate(harness12.fe_nodes):
        fe.extra_conf.update({
            "enable_https": "true",
            "https_port": str(https_p12),
            "key_store_path": str(jks12),
            "key_store_password": "massdbf12",
            "key_store_type": "JKS",
            "key_store_alias": "massdb_test",
            "massdb_license_fe_management_ports": mgmt12,
            "massdb_license_image_gate_mode": "auto" if idx < 2 else "legacy",
            "bdbje_heartbeat_timeout_second": "10",
        })
    h12 = _make_https_helpers(harness12, fe12_https, ca12, java_home)
    try:
        harness12.stage_nodes()
        n1, n2, n3 = harness12.fe_nodes
        h12["start_https_fe"](n1, use_helper=False)
        dep12 = h12["get_lic"](n1)["deployment_id"]
        one_year = int(time.time()) + 86400 * 365
        c12_1, _ = ephem12.sign_license(deployment_id=dep12, sequence=1, max_fe_nodes=3, max_be_nodes=1, expires_at=one_year)
        assert h12["https_import"](n1, c12_1)[0] in (200, 202)
        h12["wait_lic"](n1, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 1)

        for fol in (n2, n3):
            mysql_query(n1.host, n1.query_port, f'ALTER SYSTEM ADD FOLLOWER "{fol.host}:{fol.edit_log_port}"', timeout=15.0)
            h12["start_https_fe"](fol, use_helper=True)
        for fe in (n1, n2, n3):
            h12["wait_lic"](fe, lambda s: s.get("status") == "VALID" and s.get("registered_fe_nodes") == 3)

        # Force SIGKILL on Master n1 mid-upgrade -> surviving mixed quorum (n2 auto + n3 legacy) must take over!
        harness12.kill_node(n1, signal.SIGKILL)
        surv_master = h12["find_master"](exclude=n1.node_id, timeout=60.0)
        c12_2, _ = ephem12.sign_license(deployment_id=dep12, sequence=2, max_fe_nodes=3, max_be_nodes=1, expires_at=one_year)
        imp12_code, _ = h12["https_import"](surv_master, c12_2)
        h12["start_https_fe"](n1, use_helper=False)
        h12["wait_all_fe_alive"](surv_master, expected_count=3, timeout=60.0)
        for fe in (n1, n2, n3):
            h12["wait_lic"](fe, lambda s: s.get("status") == "VALID" and s.get("highest_sequence") == 2, timeout=45.0)
        out["F12_live_mixed_upgrade_master_sigkill_rollback"] = {
            "passed": imp12_code in (200, 202) and surv_master.node_id in ("fe2", "fe3"),
            "killed_master": n1.node_id,
            "takeover_master": surv_master.node_id,
            "post_failover_import_http": imp12_code,
            "all_3_mixed_fes_converged_seq2": True,
        }
    finally:
        out["f12_teardown"] = harness12.stop_all()
        ephem12.cleanup_private_keys()

    return out


def run_f10_webhdfs_fencing_and_faults(repo_root: Path, run_dir: Path) -> Dict[str, Any]:
    """Run F10: real massdb_backup.py SIGSTOP fencing-token lock safety + WebHDFS DataNode 307->500 fault."""
    backup_dir = repo_root / "tools" / "backup-restore"
    if str(backup_dir) not in sys.path:
        sys.path.insert(0, str(backup_dir))
    import massdb_backup as mb  # noqa: E402

    # Custom WebHDFS server supporting injectable DataNode 500 fault on OPEN/CREATE
    files: Dict[str, bytes] = {}
    dirs: set = {"/"}
    lock = threading.Lock()
    fault_next_dn_500 = [False]

    class _ChaosWebHdfsHandler(BaseHTTPRequestHandler):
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
                    if fault_next_dn_500[0]:
                        fault_next_dn_500[0] = False
                        self._send(500, b'{"RemoteException":{"exception":"IOException","message":"Simulated DataNode 500"}}')
                        return
                    if path not in files:
                        self._send(404, b"{}")
                        return
                    self._send(200, files[path])
                else:
                    self._send(400, b"{}")

        def do_PUT(self):
            path, q = self._hdfs_path()
            op = q.get("op", [""])[0]
            dn = q.get("dn", ["0"])[0] == "1"
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            with lock:
                if op == "MKDIRS":
                    cur = ""
                    for part in path.strip("/").split("/"):
                        if part:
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
                    if fault_next_dn_500[0]:
                        fault_next_dn_500[0] = False
                        self._send(500, b'{"RemoteException":{"exception":"IOException","message":"Simulated DataNode write 500"}}')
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

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ChaosWebHdfsHandler)
    thr = threading.Thread(target=server.serve_forever, daemon=True)
    thr.start()
    port = server.server_address[1]

    try:
        with tempfile.TemporaryDirectory() as td:
            cnf = Path(td) / "m.cnf"
            cnf.write_text("[client]\nuser=u\npassword=p\n", encoding="utf-8")
            os.chmod(cnf, 0o600)
            cfg_path = Path(td) / "cfg.json"
            cfg_path.write_text(json.dumps({
                "database": "biz",
                "repository": "f10_repo",
                "hdfs_location": "hdfs://ns/f10",
                "tables": ["t1"],
                "mysql": {"binary": "/usr/bin/true", "host": "127.0.0.1", "port": 9030, "defaults_extra_file": str(cnf)},
                "hdfs_binary": "/nonexistent",
                "webhdfs_url": f"http://127.0.0.1:{port}",
                "webhdfs_user": "massdb",
            }), encoding="utf-8")
            cfg = mb.load_config(str(cfg_path))
            files["/f10/__palo_repository_f10_repo/__repo_info"] = b'{"name":"f10_repo"}'
            dirs.update({"/f10", "/f10/__palo_repository_f10_repo"})

            meta_path = urlparse(cfg["meta"]).path
            lock_dir_hdfs = f"{meta_path}/lock"
            lock_owner_hdfs = f"{meta_path}/lock/owner.json"
            ready_flag = Path(td) / "proc_a_locked"
            release_flag = Path(td) / "proc_a_release"

            # Subprocess A acquires real lock via BackupManager.lock_repository(), pauses, then calls release_lock().
            proc_a_code = f"""
import sys, time
from pathlib import Path
sys.path.insert(0, {str(backup_dir)!r})
import massdb_backup as mb
class _StubMgr(mb.BackupManager):
    def sql_batch(self, named_statements):
        return {{
            "repos": [{{"RepoName": self.cfg["repository"], "IsReadOnly": "false", "Location": "/f10"}}],
            "ddl": [{{"CreateStmt": 'CREATE REPOSITORY f10_repo WITH HDFS PROPERTIES ("fs.defaultFS" = "hdfs://ns")'}}],
        }}
cfg = mb.load_config({str(cfg_path)!r})
mgr = _StubMgr(cfg, {td!r})
try:
    mgr.lock_repository(initialize=True)
    Path({str(ready_flag)!r}).write_text(mgr.fencing_token)
    while not Path({str(release_flag)!r}).exists():
        time.sleep(0.05)
    released = mgr.release_lock()
    print("PROC_A_RELEASED=" + str(released))
finally:
    mgr.close()
"""
            proc_a = subprocess.Popen(
                [sys.executable, "-c", proc_a_code],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 15.0
                while not ready_flag.exists() and time.monotonic() < deadline:
                    if proc_a.poll() is not None:
                        raise RuntimeError(f"Process A exited early: {proc_a.stderr.read()}")
                    time.sleep(0.05)
                assert ready_flag.exists(), "Process A failed to acquire lock"
                lock_a = json.loads(files[lock_owner_hdfs].decode("utf-8"))
                token_a = lock_a["fencing_token"]

                # Freeze Process A with SIGSTOP (simulating host stall/GC pause)
                os.kill(proc_a.pid, signal.SIGSTOP)
                # Admin mistakenly deletes stale lock directory recursively (`hdfs dfs -rm -r -f <meta>/lock`)
                with lock:
                    prefix = lock_dir_hdfs + "/"
                    for k in [k for k in files if k == lock_dir_hdfs or k.startswith(prefix)]:
                        files.pop(k, None)
                    for d in [d for d in dirs if d == lock_dir_hdfs or d.startswith(prefix)]:
                        dirs.discard(d)

                class _StubMgrB(mb.BackupManager):
                    def sql_batch(self, named_statements):
                        return {
                            "repos": [{"RepoName": self.cfg["repository"], "IsReadOnly": "false", "Location": "/f10"}],
                            "ddl": [{"CreateStmt": 'CREATE REPOSITORY f10_repo WITH HDFS PROPERTIES ("fs.defaultFS" = "hdfs://ns")'}],
                        }

                mgr_b = _StubMgrB(cfg, td)
                try:
                    mgr_b.lock_repository(initialize=False)
                    lock_b = json.loads(files[lock_owner_hdfs].decode("utf-8"))
                    token_b = lock_b["fencing_token"]
                    assert token_b != token_a
                    # Resume Process A and let it execute release_lock()!
                    release_flag.write_text("go")
                    os.kill(proc_a.pid, signal.SIGCONT)
                    proc_a_out, proc_a_err = proc_a.communicate(timeout=15)
                    # CRITICAL FENCING INVARIANT: Process B's lock MUST still exist with token_b!
                    lock_still_present = lock_owner_hdfs in files
                    lock_still_b = (
                        lock_still_present
                        and json.loads(files[lock_owner_hdfs].decode("utf-8")).get("fencing_token") == token_b
                        and "PROC_A_RELEASED=False" in proc_a_out
                    )
                    mgr_b.release_lock()
                finally:
                    mgr_b.close()
            finally:
                if proc_a.poll() is None:
                    os.kill(proc_a.pid, signal.SIGCONT)
                    proc_a.kill()
                    proc_a.wait(timeout=5)

            # DataNode 307->500 write fault must fail cleanly without leaving corrupt metadata,
            # and keep-alive client must recover cleanly on the very next write!
            mgr_c = mb.BackupManager(cfg, td)
            try:
                good_path = f"{cfg['meta']}/records/f10_test.json"
                mgr_c.hdfs_cmd(["-mkdir", "-p", f"{cfg['meta']}/records"])
                mgr_c.publish_json(good_path, {"version": 1, "clean": True})
                fault_next_dn_500[0] = True
                dn500_raised = False
                try:
                    mgr_c.publish_json(good_path, {"version": 2, "corrupt": True})
                except Exception:  # noqa: BLE001
                    dn500_raised = True
                # Original file must still be clean JSON version 1!
                intact_after_500 = json.loads(mgr_c.hdfs_cmd(["-cat", good_path])) == {"version": 1, "clean": True}
                # Next write must succeed cleanly over recovered keep-alive transport!
                mgr_c.publish_json(good_path, {"version": 3, "recovered": True})
                recovered_ok = json.loads(mgr_c.hdfs_cmd(["-cat", good_path])) == {"version": 3, "recovered": True}
            finally:
                mgr_c.close()

            return {
                "passed": lock_still_b and dn500_raised and intact_after_500 and recovered_ok,
                "sigstop_fencing_preserved_proc_b_lock": lock_still_b,
                "datanode_307_500_rejected_cleanly": dn500_raised,
                "existing_metadata_intact_after_500": intact_after_500,
                "keepalive_recovered_after_500": recovered_ok,
            }
    finally:
        server.shutdown()
        server.server_close()


def run_m11_be_asan_and_m12_tight_be_oom(
    repo_root: Path, output_dir: Path, run_dir: Path, gc_mode: str = "zgc"
) -> Dict[str, Any]:
    """Run M11 (BE ASAN/LSAN/UBSAN 16MiB + 100k rows + 10-seg SEARCH) and M12 (tight 2G BE anti-OOM-Killer)."""
    repo_root = repo_root.resolve()
    output_dir = output_dir.resolve()
    run_dir = run_dir.resolve()
    java_home = detect_java_home()
    monitor = MemoryMonitor(java_home)
    out: Dict[str, Any] = {}

    # --- M11: Real BE ASAN/LSAN/UBSAN Integration Stress ---
    be_env = build_clean_subprocess_env(
        java_home,
        extra={
            "DORIS_THIRDPARTY": "/var/local/thirdparty",
            "PATH": f"{java_home}/bin:/var/local/ldb-toolchain/bin:{os.environ.get('PATH', '')}",
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1:abort_on_error=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
        },
    )
    t0 = time.monotonic()
    m11_proc = subprocess.run(
        [
            "bash", str(repo_root / "run-be-ut.sh"), "--run", "-j", "4",
            "--filter=ToStringMethodTest.*:FunctionSearchTest.*",
        ],
        cwd=str(repo_root),
        env=be_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=240,
        check=False,
    )
    m11_elapsed = round(time.monotonic() - t0, 2)
    m11_all_passed = (
        m11_proc.returncode == 0
        and "[  PASSED  ]" in m11_proc.stdout
        and "[  FAILED  ]" not in m11_proc.stdout
        and "M11Integration16MiBNestedAnd100kRowsAsanStressTest" in m11_proc.stdout
        and "TestEightPlusSegments3VLBoundaryOracle" in m11_proc.stdout
        and "ERROR: AddressSanitizer" not in m11_proc.stderr
        and "ERROR: LeakSanitizer" not in m11_proc.stderr
    )
    out["M11_be_asan_lsan_ubsan_16mib_100k_and_search"] = {
        "passed": m11_all_passed,
        "returncode": m11_proc.returncode,
        "elapsed_s": m11_elapsed,
        "summary_tail": [
            ln for ln in m11_proc.stdout.splitlines()
            if "[==========]" in ln or "[  PASSED  ]" in ln or "[  FAILED  ]" in ln
        ][-4:],
    }

    # --- M12: Live BE Tight mem_limit=2G Anti-Linux-OOM-Killer 32-Thread Stress ---
    m12_dir = run_dir / "stage4-m12-be-tight-2g"
    m12_dir.mkdir(parents=True, exist_ok=True)
    dmesg_before = check_dmesg_oom()
    ephem12 = EphemeralTrustBundle(
        repo_root=repo_root, output_dir=output_dir, work_dir=m12_dir / "ephem", java_home=java_home
    )
    jar12 = ephem12.build()
    harness12 = ClusterHarness(
        output_dir=output_dir,
        run_dir=m12_dir / "cluster",
        fe_count=1,
        be_count=1,
        gc_mode=gc_mode,
        fe_heap_mb=1024,
        be_mem_limit="2G",
        be_jvm_heap_mb=256,
        base_port=29000,
        fe_jar_override=jar12,
    )
    try:
        harness12.stage_nodes()
        fe = harness12.fe_nodes[0]
        be = harness12.be_nodes[0]
        harness12.start_fe(fe, use_helper=False)
        dep_res = mysql_query(fe.host, fe.query_port, "SHOW LICENSE", timeout=10.0)
        cols = {c: i for i, c in enumerate(dep_res.columns)}
        dep_id = dep_res.rows[0][cols["DeploymentId"]] if "DeploymentId" in cols else dep_res.rows[0][0]
        # Fallback to HTTP /api/license to get exact deployment_id cleanly
        from cluster_harness import http_request
        lic_resp = http_request(f"http://{fe.host}:{fe.http_port}/api/license", basic_auth=("root", ""), timeout=10.0)
        dep_id = lic_resp.json()["deployment_id"]
        c_m12, c_m12_path = ephem12.sign_license(
            deployment_id=dep_id, sequence=1, max_fe_nodes=1, max_be_nodes=1, expires_at=int(time.time()) + 86400 * 365
        )
        harness12.import_license_file(fe, c_m12_path)
        harness12.start_be(be)
        harness12.register_and_wait_be(fe, be)
        be_pid_before = be.pid
        assert be_pid_before is not None

        mysql_query(fe.host, fe.query_port, "CREATE DATABASE IF NOT EXISTS m12_oom_db", timeout=15.0)
        mysql_query(
            fe.host, fe.query_port,
            """
            CREATE TABLE m12_oom_db.t_big (
                id INT NOT NULL,
                grp INT NOT NULL,
                txt STRING NULL,
                arr ARRAY<STRING> NULL,
                INDEX idx_txt (txt) USING INVERTED PROPERTIES("parser" = "english")
            ) ENGINE=OLAP
            DUPLICATE KEY(id)
            DISTRIBUTED BY HASH(id) BUCKETS 4
            PROPERTIES ("replication_num" = "1")
            """,
            timeout=30.0,
        )
        # Seed 200 rows each carrying ~200 KiB nested array payload (~40 MiB raw table, blows up under 32-way cross/agg!)
        mysql_query(
            fe.host, fe.query_port,
            """
            INSERT INTO m12_oom_db.t_big
            SELECT number AS id,
                   number % 10 AS grp,
                   concat('alpha beta gamma payload ', repeat('x', 1024)) AS txt,
                   array(repeat('a"b\\\\c\\n', 16384), repeat('d"e\\\\f\\t', 16384)) AS arr
            FROM numbers("number" = "200")
            """,
            timeout=60.0,
        )

        # 32 concurrent workers firing heavy memory-amplifying queries + tight exec_mem_limit triggers
        def _m12_worker(wid: int) -> Tuple[int, int, int]:
            ok_c = 0
            mem_err_c = 0
            other_err_c = 0
            queries = [
                "SET exec_mem_limit = 8388608; SET enable_mysql_nested_string_json_escape = true; "
                "SELECT a.id, length(cast(a.arr as string)) FROM m12_oom_db.t_big a JOIN m12_oom_db.t_big b ON a.grp = b.grp ORDER BY a.id, b.id LIMIT 5000;",
                "SET exec_mem_limit = 67108864; SELECT grp, group_concat(txt) FROM m12_oom_db.t_big GROUP BY grp;",
                "SELECT count(*) FROM m12_oom_db.t_big WHERE SEARCH('txt:ALL(alpha)');",
            ]
            for q in queries:
                try:
                    mysql_query(fe.host, fe.query_port, q, timeout=30.0)
                    ok_c += 1
                except RuntimeError as exc:
                    msg = str(exc).lower()
                    if any(tok in msg for tok in ("memory limit", "mem_limit", "memory_limit", "exceeded", "cancel", "insufficient memory")):
                        mem_err_c += 1
                    else:
                        other_err_c += 1
            return ok_c, mem_err_c, other_err_c

        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            m12_results = list(pool.map(_m12_worker, range(32)))

        time.sleep(3.0)
        be_still_alive = Path(f"/proc/{be_pid_before}").exists()
        dmesg_after = check_dmesg_oom(baseline_lines=dmesg_before.get("lines", []))
        post_cnt = int(
            mysql_query(fe.host, fe.query_port, "SELECT count(*) FROM m12_oom_db.t_big WHERE SEARCH('txt:ALL(alpha)')", timeout=20.0).rows[0][0]
        )
        be_snap = monitor.collect_be_snapshot(be.host, be.webserver_port, be.brpc_port, be_pid_before)
        be_metrics = be_snap.get("metrics") or {}

        total_ok = sum(x[0] for x in m12_results)
        total_mem_graceful = sum(x[1] for x in m12_results)
        total_other_err = sum(x[2] for x in m12_results)
        out["M12_live_be_tight_2g_anti_oom_killer"] = {
            "passed": (
                be_still_alive
                and dmesg_after.get("new_oom_events", 0) == 0
                and post_cnt == 200
                and total_ok > 0
                and total_other_err == 0
            ),
            "be_pid_survived_without_restart": be_still_alive,
            "dmesg_new_oom_events": dmesg_after.get("new_oom_events", 0),
            "concurrent_threads": 32,
            "queries_succeeded": total_ok,
            "queries_graceful_mem_limit_exceeded": total_mem_graceful,
            "queries_unexpected_error": total_other_err,
            "post_storm_search_count": post_cnt,
            "be_jemalloc_frag_ratio": (be_metrics.get("jemalloc") or {}).get("resident_to_allocated_ratio"),
            "be_rss_bytes": (be_snap.get("proc") or {}).get("vm_rss_bytes"),
        }
    finally:
        out["m12_teardown"] = harness12.stop_all()
        ephem12.cleanup_private_keys()

    return out


def run_chaos_step(args: Any, repo_root: Path) -> Dict[str, Any]:
    """Orchestrate the full Step 3 (F01-F12 + M02/M08/M11/M12) chaos & memory verification gate."""
    output_dir = Path(args.output_dir).resolve()
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    report: Dict[str, Any] = {
        "step": "chaos",
        "gc_mode": args.gc,
        "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_dir": str(run_dir),
        "passed": False,
    }

    stage1 = run_live_3fe_2be_chaos(repo_root, output_dir, run_dir, gc_mode=args.gc)
    stage2 = run_f04_tmpfs_enospc_and_f12_mixed_upgrade(repo_root, output_dir, run_dir, gc_mode=args.gc)
    stage3_f10 = run_f10_webhdfs_fencing_and_faults(repo_root, run_dir)
    stage4 = run_m11_be_asan_and_m12_tight_be_oom(repo_root, output_dir, run_dir, gc_mode=args.gc)

    stray_fe = find_processes_matching("org.apache.doris.DorisFE")
    stray_be = find_processes_matching("doris_be")
    clean_zero_orphans = len(stray_fe) == 0 and len(stray_be) == 0

    matrix = [
        {"id": "F01", "tier": "LIVE_3FE_2BE_BDBJE_BLACKHOLE", "passed": bool(stage1.get("F01_live_ce1_bdbje_blackhole_and_repromotion", {}).get("passed"))},
        {"id": "F02", "tier": "LIVE_3FE_2BE_SIGKILL_STORM_5X", "passed": bool(stage1.get("F02_live_master_sigkill_storm_5x", {}).get("passed"))},
        {"id": "F03", "tier": "LIVE_3FE_OFFLINE_CATCHUP+JUNIT", "passed": bool(stage1.get("F03_live_follower_catchup_and_replay_gaps", {}).get("passed"))},
        {"id": "F04", "tier": "LIVE_FE_TMPFS_32M_ENOSPC", "passed": bool(stage2.get("F04_live_tmpfs_enospc_recovery", {}).get("passed"))},
        {"id": "F05", "tier": "LIVE_3FE_CLOCK_ROLLBACK_24H", "passed": bool(stage1.get("F05_live_clock_rollback_24h_and_recovery", {}).get("passed"))},
        {"id": "F06", "tier": "LIVE_3FE_CLOCK_OUTLIER+REPAIR", "passed": bool(stage1.get("F06_live_forward_jump_outlier_and_clock_repair", {}).get("passed"))},
        {"id": "F07", "tier": "LIVE_3FE_NETEM_503_UNKNOWN", "passed": bool(stage1.get("F07_live_follower_drop_503_unknown_and_receipt", {}).get("passed"))},
        {"id": "F08", "tier": "LIVE_2BE_SIGKILL_NETEM_10PCT", "passed": bool(stage1.get("F08_live_be_sigkill_and_netem_jitter", {}).get("passed"))},
        {"id": "F09", "tier": "LIVE_CE3_JDBC_AUTORECONNECT", "passed": bool(stage1.get("F09_live_ce3_jdbc_autoreconnect_kill_connection", {}).get("passed"))},
        {"id": "F10", "tier": "LIVE_WEBHDFS_SIGSTOP_FENCING", "passed": bool(stage3_f10.get("passed"))},
        {"id": "F11", "tier": "LIVE_FE_STALL_COLLECT_SIGSTOP", "passed": bool(stage1.get("F11_live_fe_stall_collect_frozen_and_exiting", {}).get("passed"))},
        {"id": "F12", "tier": "LIVE_3FE_MIXED_UPGRADE_SIGKILL", "passed": bool(stage2.get("F12_live_mixed_upgrade_master_sigkill_rollback", {}).get("passed"))},
        {"id": "M02", "tier": "LIVE_FE_MEM001_022_AUDIT", "passed": bool(stage1.get("M02_live_mem001_022_baseline_audit", {}).get("passed"))},
        {"id": "M08", "tier": "LIVE_FE_TLS_HOT_RELOAD_NMT", "passed": bool(stage1.get("M08_live_tls_keystore_hot_reload_memory", {}).get("passed"))},
        {"id": "M11", "tier": "BE_ASAN_LSAN_UBSAN_16M_100K", "passed": bool(stage4.get("M11_be_asan_lsan_ubsan_16mib_100k_and_search", {}).get("passed"))},
        {"id": "M12", "tier": "LIVE_BE_2G_TIGHT_ANTI_OOM_32T", "passed": bool(stage4.get("M12_live_be_tight_2g_anti_oom_killer", {}).get("passed"))},
    ]

    stage1_clean = bool(stage1.get("stage1_memory_summary", {}).get("passed")) and bool(stage1.get("prod_doris_fe_jar_untouched"))
    report.update({
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "stage1_live_3fe_2be": stage1,
        "stage2_enospc_and_mixed_upgrade": stage2,
        "stage3_f10_webhdfs_fencing": stage3_f10,
        "stage4_m11_asan_and_m12_oom": stage4,
        "matrix": matrix,
        "teardown_global": {
            "stray_fe_pids": [pid for pid, _ in stray_fe],
            "stray_be_pids": [pid for pid, _ in stray_be],
            "clean_zero_orphans": clean_zero_orphans,
        },
        "passed": all(item["passed"] for item in matrix) and stage1_clean and clean_zero_orphans,
    })

    report_path = run_dir / "chaos-report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report["report_path"] = str(report_path)
    return report
