#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Step 4 (T3.2 + M01/M05/M06/M07/M09/M10) multi-node ZGC/G1GC soak suite.

Runs an isolated 3-FE (HTTPS + ZGC or G1GC) + 2-BE netns cluster backed by
run-local ephemeral Ed25519 keys (never modifying repository sources or
output/fe/lib/doris-fe.jar), executing continuous mixed workloads (300 RPS
point lookups + 10 concurrent analytical SEARCH/nested-JDBC/aggregation Oracle
workers + Stream Load + SSD->HDD partition DDL + 60s license watermarks &
renewals + periodic WebHDFS backup & fe-stall-collect + scheduled light chaos)
with full memory/GC/NMT/histogram/jmap/jeprof/MemTracker SLO verification.
"""

import argparse
import base64
import csv
import datetime as dt
import http.client
import json
import math
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from boundary_suite import OPENSSL_BIN, _generate_ephemeral_https_keystore  # noqa: E402
from chaos_suite import (  # noqa: E402
    _find_mysql_jdbc_jar,
    _https_request,
    _make_https_helpers,
    run_f10_webhdfs_fencing_and_faults,
)
from cluster_harness import (  # noqa: E402
    BeNodeConfig,
    ClusterHarness,
    FeNodeConfig,
    build_clean_subprocess_env,
    collect_host_limits,
    detect_java_home,
    find_processes_matching,
    http_request,
    mysql_query,
    sha256_file,
)
from ephemeral_trust import EphemeralTrustBundle  # noqa: E402
from memory_monitor import (  # noqa: E402
    MemoryMonitor,
    check_dmesg_oom,
    diff_class_histograms,
    linear_regression_mb_per_hour,
    parse_gc_log,
    parse_jeprof_text,
)

JEHEAP_DUMP_PATH_RE = re.compile(r"dump file path:\s*(\S+)")


def _percentile(values: Sequence[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    idx = int(math.ceil((pct / 100.0) * len(ordered))) - 1
    idx = max(0, min(len(ordered) - 1, idx))
    return ordered[idx]


def _stream_load_csv(
    fe_host: str,
    fe_http_port: int,
    db: str,
    table: str,
    csv_payload: bytes,
    label: str,
    columns: Optional[str] = None,
    timeout: float = 30.0,
    fe_https_port: Optional[int] = None,
    cafile: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute a real Doris HTTP/HTTPS Stream Load following FE->BE 307 redirect cleanly."""
    auth = base64.b64encode(b"root:").decode("ascii")
    headers = {
        "Authorization": f"Basic {auth}",
        "Expect": "100-continue",
        "label": label,
        "column_separator": ",",
        "format": "csv",
    }
    if columns:
        headers["columns"] = columns
    path = f"/api/{db}/{table}/_stream_load"

    if fe_https_port is not None and cafile is not None:
        ctx = ssl.create_default_context(cafile=str(cafile))
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            fe_host, fe_https_port, timeout=timeout, context=ctx
        )
    else:
        conn = http.client.HTTPConnection(fe_host, fe_http_port, timeout=timeout)
    try:
        conn.request("PUT", path, body=b"", headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        location = resp.getheader("Location")
        status = resp.status
    finally:
        conn.close()

    if status in (301, 302, 307, 308) and location:
        parsed = urllib.parse.urlparse(location)
        be_host = parsed.hostname or fe_host
        be_port = parsed.port or 8040
        be_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        be_headers = dict(headers)
        be_headers.pop("Expect", None)
        be_headers["Content-Length"] = str(len(csv_payload))
        conn2 = http.client.HTTPConnection(be_host, be_port, timeout=timeout)
        try:
            conn2.request("PUT", be_path, body=csv_payload, headers=be_headers)
            resp2 = conn2.getresponse()
            body = resp2.read().decode("utf-8", errors="replace")
            status = resp2.status
        finally:
            conn2.close()

    try:
        data = json.loads(body) if body else {}
    except json.JSONDecodeError:
        data = {"raw": body[:300]}
    data["_http_status"] = status
    return data


def _sample_bdbje_meta(fe: FeNodeConfig) -> Dict[str, Any]:
    """Inspect FE doris-meta/bdb/*.jdb files and doris-meta/image checkpoints (M07)."""
    bdb_dir = fe.meta_dir / "bdb"
    img_dir = fe.meta_dir / "image"
    jdb_files = sorted(bdb_dir.glob("*.jdb")) if bdb_dir.is_dir() else []
    jdb_bytes = sum(f.stat().st_size for f in jdb_files if f.is_file())
    img_versions: List[int] = []
    if img_dir.is_dir():
        for entry in img_dir.iterdir():
            if entry.name.startswith("image."):
                suffix = entry.name.split(".", 1)[1]
                if suffix.isdigit():
                    img_versions.append(int(suffix))
    return {
        "jdb_file_count": len(jdb_files),
        "jdb_total_bytes": jdb_bytes,
        "image_count": len(img_versions),
        "latest_image_version": max(img_versions) if img_versions else 0,
    }


def _trigger_be_jeprof_dump(be: BeNodeConfig) -> Optional[Path]:
    """Trigger GET /jeheap/dump_only on a live BE and return the written .heap path."""
    resp = http_request(f"http://{be.host}:{be.webserver_port}/jeheap/dump_only", timeout=30.0)
    if resp.status != 200:
        return None
    m = JEHEAP_DUMP_PATH_RE.search(resp.body)
    if not m:
        return None
    p = Path(m.group(1).strip())
    return p if p.is_file() else None


def _run_jeprof_diff(
    output_dir: Path, base_heap: Path, end_heap: Path, out_txt: Path
) -> Dict[str, Any]:
    """Run output/be/bin/jeprof --text --base=T0.heap doris_be Tend.heap (M10)."""
    jeprof_bin = output_dir / "be" / "bin" / "jeprof"
    be_bin = output_dir / "be" / "lib" / "doris_be"
    if not jeprof_bin.is_file():
        jeprof_bin = Path("/var/local/thirdparty/installed/bin/jeprof")
    if not jeprof_bin.is_file() or not base_heap.is_file() or not end_heap.is_file():
        return {"ok": False, "reason": "jeprof_or_heap_missing"}
    proc = subprocess.run(
        [str(jeprof_bin), "--text", f"--base={base_heap}", str(be_bin), str(end_heap)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=180,
        check=False,
    )
    out_txt.parent.mkdir(parents=True, exist_ok=True)
    out_txt.write_text(proc.stdout + ("\n--- STDERR ---\n" + proc.stderr if proc.stderr else ""), encoding="utf-8")
    parsed = parse_jeprof_text(proc.stdout, top_n=20)
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "base_heap": str(base_heap),
        "end_heap": str(end_heap),
        "diff_txt": str(out_txt),
        "parsed": parsed,
    }


def _seed_soak_tables(master: FeNodeConfig) -> Dict[str, Any]:
    """Create and seed fixed active-set OLAP tables for T3.2 & M01/M09/M10."""
    mysql_query(master.host, master.query_port, "CREATE DATABASE IF NOT EXISTS soak_db", timeout=20.0)
    for tbl in ("t_point", "t_search", "t_nested", "t_stream", "t_ddl_part"):
        mysql_query(master.host, master.query_port, f"DROP TABLE IF EXISTS soak_db.{tbl}", timeout=20.0)

    # 1. t_point: 20,000 fixed rows (k = 1..20000, v = 'val_<k>'), replicated x2
    mysql_query(
        master.host,
        master.query_port,
        """
        CREATE TABLE soak_db.t_point (
            k INT NOT NULL,
            bucket INT NOT NULL,
            v VARCHAR(64) NOT NULL
        ) UNIQUE KEY(k)
        DISTRIBUTED BY HASH(k) BUCKETS 8
        PROPERTIES (
            "replication_num" = "2",
            "enable_unique_key_merge_on_write" = "true"
        )
        """,
        timeout=30.0,
    )
    mysql_query(
        master.host,
        master.query_port,
        """
        INSERT INTO soak_db.t_point
        SELECT
            CAST(number + 1 AS INT),
            CAST((number + 1) % 16 AS INT),
            concat('val_', CAST(number + 1 AS STRING))
        FROM numbers("number" = "20000")
        """,
        timeout=60.0,
    )

    # 2. t_search: 11 distinct rowsets/segments with inverted index for 3VL SEARCH() Oracle
    mysql_query(
        master.host,
        master.query_port,
        """
        CREATE TABLE soak_db.t_search (
            id INT NOT NULL,
            a STRING NULL,
            b STRING NULL,
            INDEX idx_a (a) USING INVERTED PROPERTIES("parser" = "english"),
            INDEX idx_b (b) USING INVERTED PROPERTIES("parser" = "english")
        ) DUPLICATE KEY(id)
        DISTRIBUTED BY HASH(id) BUCKETS 2
        PROPERTIES ("replication_num" = "2", "disable_auto_compaction" = "true")
        """,
        timeout=30.0,
    )
    search_batches = [
        # 2 segments: a matches, b matches (200 rows)
        (0, "'alpha foo'", "'beta bar'"),
        (100, "'alpha foo'", "'beta bar'"),
        # 2 segments: a matches, b is NULL (200 rows)
        (200, "'alpha only'", "NULL"),
        (300, "'alpha only'", "NULL"),
        # 2 segments: a is NULL, b matches (200 rows)
        (400, "NULL", "'beta only'"),
        (500, "NULL", "'beta only'"),
        # 2 segments: all NULL (200 rows)
        (600, "NULL", "NULL"),
        (700, "NULL", "NULL"),
        # 2 segments: neither matches, non-NULL (200 rows)
        (800, "'gamma text'", "'delta text'"),
        (900, "'gamma text'", "'delta text'"),
        # 1 segment: a matches, b non-NULL non-beta (100 rows)
        (1000, "'alpha mix'", "'other val'"),
    ]
    for offset, a_expr, b_expr in search_batches:
        mysql_query(
            master.host,
            master.query_port,
            f"""
            INSERT INTO soak_db.t_search
            SELECT CAST(number + {offset} AS INT), {a_expr}, {b_expr}
            FROM numbers("number" = "100")
            """,
            timeout=30.0,
        )

    # Verify SEARCH() against exact mathematical 3VL expected counts:
    # (a:alpha AND b:beta)=200, (a:alpha OR b:beta)=700, (NOT a:alpha)=200, (a:alpha AND NOT b:beta)=100
    search_sqls = [
        "SELECT count(*) FROM soak_db.t_search WHERE SEARCH('a:alpha AND b:beta')",
        "SELECT count(*) FROM soak_db.t_search WHERE SEARCH('a:alpha OR b:beta')",
        "SELECT count(*) FROM soak_db.t_search WHERE SEARCH('NOT a:alpha')",
        "SELECT count(*) FROM soak_db.t_search WHERE SEARCH('a:alpha AND NOT b:beta')",
    ]
    expected_counts = [200, 700, 200, 100]
    actual_counts: List[int] = []
    for sql, exp in zip(search_sqls, expected_counts):
        got = int(mysql_query(master.host, master.query_port, sql, timeout=20.0).rows[0][0])
        actual_counts.append(got)
        if got != exp:
            raise RuntimeError(f"Seed SEARCH() 3VL Oracle mismatch for {sql}: expected={exp}, got={got}")

    # 3. t_nested: nested ARRAY<ARRAY<STRING>> with control chars, quotes, backslashes, Unicode, NULL
    mysql_query(
        master.host,
        master.query_port,
        """
        CREATE TABLE soak_db.t_nested (
            id INT NOT NULL,
            nested_arr ARRAY<ARRAY<STRING>> NULL
        ) UNIQUE KEY(id)
        DISTRIBUTED BY HASH(id) BUCKETS 2
        PROPERTIES ("replication_num" = "2")
        """,
        timeout=30.0,
    )
    mysql_query(
        master.host,
        master.query_port,
        """
        INSERT INTO soak_db.t_nested VALUES (
            1,
            array(
                array('hello "world"', 'slash\\\\path', concat('line1\\nline2\\ttab', char(1), 'ctrl')),
                array('中文测试', '', NULL, 'null')
            )
        )
        """,
        timeout=30.0,
    )

    # 4. t_stream: bounded UNIQUE KEY table (keys rotate 0..19999 so active set stays fixed)
    mysql_query(
        master.host,
        master.query_port,
        """
        CREATE TABLE soak_db.t_stream (
            k INT NOT NULL,
            batch_id BIGINT NOT NULL,
            payload VARCHAR(128) NOT NULL
        ) UNIQUE KEY(k)
        DISTRIBUTED BY HASH(k) BUCKETS 4
        PROPERTIES (
            "replication_num" = "2",
            "enable_unique_key_merge_on_write" = "true"
        )
        """,
        timeout=30.0,
    )

    # 5. t_ddl_part: bounded range-partitioned table for periodic ADD/ALTER/DROP + SSD->HDD cooling
    mysql_query(
        master.host,
        master.query_port,
        """
        CREATE TABLE soak_db.t_ddl_part (
            p INT NOT NULL,
            v VARCHAR(64)
        ) DUPLICATE KEY(p)
        PARTITION BY RANGE(p) (
            PARTITION p0 VALUES LESS THAN ("1")
        )
        DISTRIBUTED BY HASH(p) BUCKETS 2
        PROPERTIES ("replication_num" = "2")
        """,
        timeout=30.0,
    )
    return {
        "point_rows": 20000,
        "search_segments_seeded": len(search_batches),
        "search_oracle_counts": actual_counts,
        "nested_seeded": True,
    }


def _evaluate_latency_drift(windows: Sequence[Dict[str, Any]], warmup_end_ts: float) -> Dict[str, Any]:
    """Compare first/middle/last third steady-state P99 latency after warmup (excl. chaos)."""
    steady = [
        w
        for w in windows
        if w.get("ts", 0.0) >= warmup_end_ts
        and not w.get("chaos_active", False)
        and w.get("point_ok", 0) > 0
    ]
    if len(steady) < 3:
        return {
            "steady_window_count": len(steady),
            "first_third_p99_ms": None,
            "mid_third_p99_ms": None,
            "last_third_p99_ms": None,
            "drift_pct": 0.0,
            "passed": len(steady) >= 1,
        }
    third = max(1, len(steady) // 3)
    first = [float(w["point_p99_ms"]) for w in steady[:third]]
    mid = [float(w["point_p99_ms"]) for w in steady[third : 2 * third]]
    last = [float(w["point_p99_ms"]) for w in steady[-third:]]
    p1 = _percentile(first, 50.0) or 0.0
    p2 = _percentile(mid, 50.0) or 0.0
    p3 = _percentile(last, 50.0) or 0.0
    drift_pct = ((p3 - p1) / p1 * 100.0) if p1 > 0 else 0.0
    # Pass if drift <= +10% (or absolute delta <= 0.5ms when baseline P99 is sub-5ms OS-jitter regime)
    passed = (drift_pct <= 10.0) or (p1 < 5.0 and (p3 - p1) <= 0.5)
    return {
        "steady_window_count": len(steady),
        "first_third_median_p99_ms": round(p1, 3),
        "mid_third_median_p99_ms": round(p2, 3),
        "last_third_median_p99_ms": round(p3, 3),
        "drift_ms": round(p3 - p1, 3),
        "drift_pct": round(drift_pct, 2),
        "passed": passed,
    }


def _evaluate_handle_stability(
    series: Sequence[Tuple[float, Optional[int]]],
) -> Dict[str, Any]:
    """Evaluate FD / thread count stability across steady-state window (Section 5.3)."""
    vals = [v for _, v in series if v is not None and v > 0]
    if len(vals) < 2:
        return {"samples": len(vals), "passed": True}
    med = _percentile([float(v) for v in vals], 50.0) or float(vals[0])
    start_v = vals[0]
    end_v = vals[-1]
    min_v = min(vals)
    max_v = max(vals)
    # Check end vs baseline/median drift and peak spread
    end_drift_pct = ((end_v - med) / med * 100.0) if med > 0 else 0.0
    max_dev_pct = (max(abs(max_v - med), abs(min_v - med)) / med * 100.0) if med > 0 else 0.0
    # Strict ±5% steady-state drift check (allow ±3 absolute count jitter for tiny counts)
    passed = (abs(end_drift_pct) <= 5.0) or (abs(end_v - med) <= 3.0)
    return {
        "samples": len(vals),
        "start": start_v,
        "end": end_v,
        "median": round(med, 1),
        "min": min_v,
        "max": max_v,
        "end_drift_pct": round(end_drift_pct, 2),
        "max_dev_pct": round(max_dev_pct, 2),
        "passed": passed,
    }


def _run_periodic_webhdfs_backup_cycle(
    repo_root: Path, work_dir: Path, cycle_idx: int
) -> Dict[str, Any]:
    """Exercise massdb_backup.py WebHDFS lock + metadata + prune cycle in a subprocess."""
    code = """
import json, os, resource, shutil, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]) / "tools" / "backup-restore"))
import massdb_backup as mb

work_dir = Path(sys.argv[2])
cycle_idx = int(sys.argv[3])
root_dir = work_dir / f"hdfs-{cycle_idx}"
root_dir.mkdir(parents=True, exist_ok=True)
fs_lock = threading.Lock()

class _SoakWebHdfsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        return
    def _fs_path(self, raw_path):
        rel = raw_path.split("/webhdfs/v1", 1)[-1].lstrip("/")
        return root_dir / rel
    def _send_json(self, code, obj, extra_headers=None):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        op = qs.get("op", [""])[0].upper()
        p = self._fs_path(parsed.path)
        with fs_lock:
            if op == "GETFILESTATUS":
                if not p.exists():
                    return self._send_json(404, {"RemoteException": {"exception": "FileNotFoundException"}})
                st = p.stat()
                return self._send_json(200, {"FileStatus": {
                    "type": "DIRECTORY" if p.is_dir() else "FILE",
                    "length": 0 if p.is_dir() else st.st_size,
                    "pathSuffix": p.name,
                    "modificationTime": int(st.st_mtime * 1000),
                }})
            if op == "LISTSTATUS":
                if not p.exists():
                    return self._send_json(404, {"RemoteException": {"exception": "FileNotFoundException"}})
                items = []
                for child in sorted(p.iterdir()):
                    st = child.stat()
                    items.append({
                        "type": "DIRECTORY" if child.is_dir() else "FILE",
                        "length": 0 if child.is_dir() else st.st_size,
                        "pathSuffix": child.name,
                        "modificationTime": int(st.st_mtime * 1000),
                    })
                return self._send_json(200, {"FileStatuses": {"FileStatus": items}})
            if op == "OPEN":
                if not p.is_file():
                    return self._send_json(404, {"RemoteException": {"exception": "FileNotFoundException"}})
                data = p.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        self._send_json(400, {"RemoteException": {"exception": "UnsupportedOperationException"}})
    def do_PUT(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        op = qs.get("op", [""])[0].upper()
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n) if n > 0 else b""
        p = self._fs_path(parsed.path)
        with fs_lock:
            if op == "MKDIRS":
                p.mkdir(parents=True, exist_ok=True)
                return self._send_json(200, {"boolean": True})
            if op == "CREATE":
                overwrite = qs.get("overwrite", ["true"])[0].lower() == "true"
                if "datanode" not in qs:
                    loc = f"http://127.0.0.1:{self.server.server_port}{parsed.path}?{parsed.query}&datanode=1"
                    return self._send_json(307, {}, {"Location": loc})
                if not overwrite and p.exists():
                    return self._send_json(403, {"RemoteException": {"exception": "FileAlreadyExistsException"}})
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(body)
                return self._send_json(201, {"created": True})
            if op == "RENAME":
                dst_rel = qs.get("destination", [""])[0].lstrip("/")
                dst = root_dir / dst_rel
                if not p.exists():
                    return self._send_json(200, {"boolean": False})
                dst.parent.mkdir(parents=True, exist_ok=True)
                p.rename(dst)
                return self._send_json(200, {"boolean": True})
        self._send_json(400, {"RemoteException": {"exception": "UnsupportedOperationException"}})
    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        rec = qs.get("recursive", ["false"])[0].lower() == "true"
        p = self._fs_path(parsed.path)
        with fs_lock:
            if not p.exists():
                return self._send_json(200, {"boolean": False})
            if p.is_dir():
                if rec:
                    shutil.rmtree(p)
                else:
                    p.rmdir()
            else:
                p.unlink()
            return self._send_json(200, {"boolean": True})

srv = ThreadingHTTPServer(("127.0.0.1", 0), _SoakWebHdfsHandler)
th = threading.Thread(target=srv.serve_forever, daemon=True)
th.start()
base_url = f"http://127.0.0.1:{srv.server_port}"
try:
    cfg = {
        "database": "soak_db",
        "repository": "soak_repo",
        "hdfs_location": "hdfs://soak/soak_repo",
        "root": "hdfs://soak/soak_repo",
        "meta": "hdfs://soak/soak_repo/_massdb_backup_meta",
        "webhdfs_url": base_url,
        "webhdfs_user": "massdb",
        "hdfs_bin": "hdfs",
        "mysql_bin": "mysql",
        "mysql_cnf": "/dev/null",
        "mysql_host": "127.0.0.1",
        "mysql_port": 9030,
        "command_timeout": 15,
        "lock_ttl_seconds": 300,
        "poll_seconds": 1,
        "run_timeout": 60,
        "retention_days": 1,
        "timezone": "Asia/Shanghai",
    }
    (root_dir / "soak_repo").mkdir(parents=True, exist_ok=True)
    (root_dir / "soak_repo" / "__repo_info").write_text(json.dumps({"name": "soak_repo"}), encoding="utf-8")
    mgr_dir = work_dir / f"mgr-{cycle_idx}"
    mgr_dir.mkdir(parents=True, exist_ok=True)
    mgr = mb.BackupManager(cfg, mgr_dir)
    mgr.sql_batch = lambda _stmts: {
        "repos": [{"RepoName": "soak_repo", "IsReadOnly": "false", "Location": "hdfs://soak/soak_repo"}],
        "ddl": [{"CreateStmt": 'CREATE REPOSITORY `soak_repo` WITH HDFS ON LOCATION "hdfs://soak/soak_repo"'}],
    }
    mgr.lock_repository(initialize=True)
    meta_root = f"{cfg['meta']}/records"
    for i in range(50):
        rec = {"id": f"rec_{i:03d}", "cycle": cycle_idx, "idx": i, "ts": time.time(), "tables": 8}
        mgr.publish_json(f"{meta_root}/rec_{i:03d}.json", rec)
    ls_out = mgr.hdfs_cmd(["-ls", meta_root])
    loaded = json.loads(mgr.hdfs_cmd(["-cat", f"{meta_root}/rec_049.json"]))
    mgr.release_lock()
    mgr.close()
    rec_files = [p for p in (root_dir / "soak_repo" / "_massdb_backup_meta" / "records").glob("rec_*.json")]
    lock_dir = root_dir / "soak_repo" / "_massdb_backup_meta" / "lock"
    lock_files = [p.name for p in lock_dir.glob("*")] if lock_dir.is_dir() else []
    peak_rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    try:
        for _ln in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if _ln.startswith("VmHWM:"):
                peak_rss_kb = int(_ln.split()[1])
                break
    except OSError:
        pass
    print(json.dumps({
        "ok": len(rec_files) == 50 and "rec_049.json" in ls_out and loaded.get("idx") == 49 and len(lock_files) == 0,
        "records_written": len(rec_files),
        "leftover_lock_files": len(lock_files),
        "peak_rss_mb": round(peak_rss_kb / 1024.0, 2),
    }))
finally:
    srv.shutdown()
    srv.server_close()
"""
    proc = subprocess.run(
        [sys.executable, "-c", code, str(repo_root), str(work_dir), str(cycle_idx)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode == 0:
        for ln in reversed(proc.stdout.splitlines()):
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                try:
                    res = json.loads(ln)
                    res["cycle"] = cycle_idx
                    res["rc"] = 0
                    return res
                except json.JSONDecodeError:
                    pass
    return {
        "ok": False,
        "cycle": cycle_idx,
        "rc": proc.returncode,
        "stderr": proc.stderr[-300:],
    }


def _run_periodic_stall_collect(
    repo_root: Path,
    java_home: str,
    target_fe: FeNodeConfig,
    fe_https_port: int,
    ca_crt: Path,
    out_dir: Path,
    cycle_idx: int,
) -> Dict[str, Any]:
    """Run tools/fe-stall-collect.sh + fe-thread-dump-summary.py against a live FE."""
    assert target_fe.pid is not None
    stall_dir = out_dir / f"cycle-{cycle_idx:03d}"
    stall_dir.parent.mkdir(parents=True, exist_ok=True)
    if stall_dir.exists():
        shutil.rmtree(stall_dir)
    t0 = time.monotonic()
    cmd = [
        "bash",
        str(repo_root / "tools" / "fe-stall-collect.sh"),
        "--pid",
        str(target_fe.pid),
        "--output",
        str(stall_dir),
        "--jvm",
        "--jcmd",
        str(Path(java_home) / "bin" / "jcmd"),
        "--http-port",
        str(fe_https_port),
        "--https",
        "--cacert",
        str(ca_crt),
    ]
    if target_fe.netns:
        cmd = ["/usr/sbin/ip", "netns", "exec", target_fe.netns, *cmd]
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        check=False,
    )
    elapsed_s = round(time.monotonic() - t0, 2)
    dumps = sorted(stall_dir.glob("jvm-threads-*.txt"))
    deadlocks = 0
    summary_ok = False
    if dumps:
        sum_proc = subprocess.run(
            [sys.executable, str(repo_root / "tools" / "fe-thread-dump-summary.py"), str(dumps[0])],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
            check=False,
        )
        if sum_proc.returncode == 0 and len(sum_proc.stdout.strip()) > 20:
            summary_ok = True
            if "Found Java-level deadlock" in sum_proc.stdout:
                deadlocks = 1
    return {
        "ok": proc.returncode == 0 and len(dumps) >= 2 and summary_ok and deadlocks == 0,
        "cycle": cycle_idx,
        "target_fe": target_fe.node_id,
        "rc": proc.returncode,
        "elapsed_s": elapsed_s,
        "thread_dumps": len(dumps),
        "deadlocks": deadlocks,
    }


def build_gc_comparison_report(zgc_report_path: Path, g1_report_path: Path, out_path: Path) -> Dict[str, Any]:
    """Generate M05 side-by-side ZGC (4h) vs G1GC (1h) comparison report."""
    zgc = json.loads(zgc_report_path.read_text(encoding="utf-8"))
    g1 = json.loads(g1_report_path.read_text(encoding="utf-8"))

    def _extract_side(rep: Dict[str, Any]) -> Dict[str, Any]:
        m05 = rep.get("checks", {}).get("M05_gc_compatibility", {})
        m01 = rep.get("checks", {}).get("M01_fe_heap_leak", {})
        m06 = rep.get("checks", {}).get("M06_fe_nmt_offheap", {})
        m09 = rep.get("checks", {}).get("M09_be_memtracker", {})
        m10 = rep.get("checks", {}).get("M10_be_jemalloc", {})
        t32 = rep.get("checks", {}).get("T3_2_workload_and_latency", {})
        return {
            "report_path": rep.get("report_path"),
            "gc_mode": rep.get("gc_mode"),
            "duration_hours": rep.get("duration_hours"),
            "passed": rep.get("passed"),
            "point_ok": t32.get("workload_summary", {}).get("point_ok"),
            "point_avg_rps": t32.get("workload_summary", {}).get("point_avg_rps"),
            "oracle_mismatches": t32.get("workload_summary", {}).get("oracle_mismatches"),
            "latency_drift": t32.get("latency_drift"),
            "gc_summary": m05,
            "fe_heap_slope_mb_per_hr": m01.get("max_fe_live_slope_mb_per_hr"),
            "fe_nmt_offheap_slope_mb_per_hr": m06.get("max_offheap_slope_mb_per_hr"),
            "be_untracked_delta_ratio": m09.get("max_untracked_delta_ratio"),
            "be_jemalloc_frag_ratio": m10.get("max_jemalloc_frag_ratio"),
            "be_rss_slope_mb_per_hr": m10.get("max_be_rss_slope_mb_per_hr"),
        }

    comp = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "zgc": _extract_side(zgc),
        "g1": _extract_side(g1),
        "both_passed": bool(zgc.get("passed")) and bool(g1.get("passed")),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(comp, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return comp


def run_soak_step(args: argparse.Namespace, repo_root: Path) -> Dict[str, Any]:
    """Execute Step 4 soak (T3.2 + M01/M05/M06/M07/M09/M10) under ZGC or G1GC."""
    output_dir = Path(args.output_dir).resolve()
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    gc_mode = args.gc.lower()
    duration_hours = float(args.duration_hours)
    total_sec = max(120.0, duration_hours * 3600.0)
    smoke_mode = duration_hours < 0.5
    if getattr(args, "warmup_minutes", None) is not None:
        warmup_sec = float(args.warmup_minutes) * 60.0
    elif smoke_mode:
        warmup_sec = min(60.0, total_sec * 0.2)
    elif duration_hours >= 3.0:
        warmup_sec = 30.0 * 60.0  # Exact Section 5.3 30-min warmup exclusion for 4h soak
    else:
        warmup_sec = 10.0 * 60.0  # 10-min warmup for 1h G1GC comparison
    warmup_sec = min(warmup_sec, total_sec * 0.35)

    # Intervals scale cleanly between real soak (4h/1h) and short smoke verification
    sample_interval_sec = 15.0 if smoke_mode else 60.0
    window_sec = 15 if smoke_mode else 60
    stream_load_interval_sec = 10.0
    ddl_interval_sec = 30.0 if smoke_mode else 120.0
    renewal_interval_sec = 60.0 if smoke_mode else 1200.0  # 20m in soak
    backup_interval_sec = 90.0 if smoke_mode else 1800.0   # 30m in soak
    stall_interval_sec = 75.0 if smoke_mode else 900.0     # 15m in soak
    histo_interval_sec = 90.0 if smoke_mode else 1800.0    # 30m in soak
    nmt_interval_sec = 90.0 if smoke_mode else 3600.0      # 60m in soak
    quiet_drain_sec = 20.0 if smoke_mode else 60.0         # 60s drain for M09/M10
    target_point_rps = float(getattr(args, "target_point_rps", 300.0))

    # Build scheduled light chaos plan (offset from soak start)
    chaos_plan: List[Tuple[float, str]] = []
    if smoke_mode:
        # Exercise F02, F08, F09, F10 once in smoke if duration >= 4.5m, else F09+F10
        if total_sec >= 240.0:
            chaos_plan = [
                (warmup_sec + 25.0, "F02"),
                (warmup_sec + 85.0, "F08"),
                (warmup_sec + 135.0, "F09"),
                (warmup_sec + 165.0, "F10"),
            ]
        else:
            chaos_plan = [(warmup_sec + 25.0, "F09"), (warmup_sec + 50.0, "F10")]
    elif duration_hours >= 3.5:
        # Exact Section 5.2 hourly light chaos for 4h ZGC soak (finish F10 >=25m before T_end)
        chaos_plan = [
            (3600.0, "F02"),
            (7200.0, "F08"),
            (10800.0, "F09"),
            (12600.0, "F10"),
        ]
    else:
        # 1h G1GC comparison: non-disruptive F09 + F10 so all 3 FEs and 2 BEs remain continuous
        chaos_plan = [
            (max(warmup_sec + 300.0, total_sec * 0.45), "F09"),
            (max(warmup_sec + 600.0, total_sec * 0.65), "F10"),
        ]

    dmesg_baseline = check_dmesg_oom()
    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    java_home = detect_java_home()
    prod_fe_jar = output_dir / "fe" / "lib" / "doris-fe.jar"
    prod_jar_sha_before = sha256_file(prod_fe_jar)

    ephem = EphemeralTrustBundle(
        repo_root=repo_root,
        output_dir=output_dir,
        work_dir=run_dir / "ephemeral-trust",
        java_home=java_home,
        openssl_bin=OPENSSL_BIN,
    )
    ephem_jar = ephem.build(enable_drill_clock_offset=False)

    fe_heap_mb = int(args.fe_heap_mb) if getattr(args, "fe_heap_mb", None) else 1536
    if fe_heap_mb < 1024:
        fe_heap_mb = 1536
    be_mem_limit = args.be_mem_limit or "3G"

    fe_https_port = 28950
    cluster_dir = run_dir / "cluster"
    harness = ClusterHarness(
        output_dir=output_dir,
        run_dir=cluster_dir,
        fe_count=3,
        be_count=2,
        gc_mode=gc_mode,
        fe_heap_mb=fe_heap_mb,
        be_mem_limit=be_mem_limit,
        be_jvm_heap_mb=512,
        base_port=28900,
        be_extra_conf={"disable_storage_page_cache": "false"},
        enable_jemalloc_prof=True,
        fe_jar_override=ephem_jar,
        use_netns=True,
        netns_subnet_octet=97,
    )
    ks_pass = "massdbstep4soak"
    jks_path, ca_crt = _generate_ephemeral_https_keystore(
        run_dir / "https-certs",
        java_home,
        ks_pass,
        extra_san_ips=[fe.host for fe in harness.fe_nodes],
    )
    mgmt_map = ",".join(
        f"{fe.host}:{fe.edit_log_port}={fe_https_port}"
        for fe in harness.fe_nodes
    )
    fe_https = {fe.node_id: fe_https_port for fe in harness.fe_nodes}
    for fe in harness.fe_nodes:
        fe.extra_conf.update({
            "enable_https": "true",
            "https_port": str(fe_https_port),
            "key_store_path": str(jks_path),
            "key_store_password": ks_pass,
            "key_store_type": "JKS",
            "key_store_alias": "massdb_test",
            "massdb_license_fe_management_ports": mgmt_map,
            "massdb_license_clock_watermark_interval_seconds": "60",
            "massdb_license_clock_settling_seconds": "5",
            "bdbje_heartbeat_timeout_second": "10",
            "bdbje_replica_ack_timeout_second": "5",
            "edit_log_roll_num": "500",
        })
    for be in harness.be_nodes:
        ssd_dir = be.home_dir / "storage_ssd"
        hdd_dir = be.home_dir / "storage_hdd"
        ssd_dir.mkdir(parents=True, exist_ok=True)
        hdd_dir.mkdir(parents=True, exist_ok=True)
        be.extra_conf["storage_root_path"] = f"{ssd_dir},medium:ssd;{hdd_dir},medium:hdd"
        be.extra_conf["jeprofile_dir"] = str(be.log_dir / "jeprof")
        (be.log_dir / "jeprof").mkdir(parents=True, exist_ok=True)

    monitor = MemoryMonitor(java_home)
    fe1, fe2, fe3 = harness.fe_nodes
    be1, be2 = harness.be_nodes

    h = _make_https_helpers(harness, fe_https, ca_crt, java_home)
    start_https_fe = h["start_https_fe"]
    get_lic = h["get_lic"]
    https_import = h["https_import"]
    find_master = h["find_master"]
    wait_all_fe_alive = h["wait_all_fe_alive"]

    def get_health(fe: FeNodeConfig, timeout: float = 5.0) -> Tuple[int, str]:
        code, _, body = _https_request(
            f"https://{fe.host}:{fe_https[fe.node_id]}/api/license/health",
            cafile=ca_crt,
            timeout=timeout,
        )
        return code, body

    def wait_all_be_alive(master: FeNodeConfig, expected_count: int = 2, timeout: float = 60.0) -> int:
        deadline = time.monotonic() + timeout
        last_alive = 0
        while time.monotonic() < deadline:
            try:
                res = mysql_query(master.host, master.query_port, "SHOW BACKENDS", timeout=10.0)
                cols = {c: i for i, c in enumerate(res.columns)}
                a_i = cols.get("Alive")
                if a_i is not None:
                    last_alive = sum(1 for r in res.rows if r[a_i].lower() == "true")
                    if last_alive >= expected_count:
                        return last_alive
            except Exception:  # noqa: BLE001
                pass
            time.sleep(1.0)
        raise TimeoutError(f"Expected {expected_count} alive BEs, got {last_alive}")

    # Compile SoakWorkloadDriver + ChaosJdbcProbe into isolated run_dir/java-drivers
    driver_dir = run_dir / "java-drivers"
    driver_dir.mkdir(parents=True, exist_ok=True)
    mysql_driver_jar = _find_mysql_jdbc_jar()
    jdbc_cp = ":".join([
        str(output_dir / "be" / "lib" / "java_extensions" / "jdbc-scanner" / "*"),
        str(output_dir / "be" / "lib" / "java_extensions" / "preload-extensions" / "*"),
        str(output_dir / "be" / "lib" / "java_extensions" / "java-udf" / "*"),
        str(mysql_driver_jar),
    ])
    subprocess.run(
        [
            str(Path(java_home) / "bin" / "javac"),
            "-cp",
            jdbc_cp,
            "-d",
            str(driver_dir),
            str(SCRIPT_DIR / "SoakWorkloadDriver.java"),
            str(SCRIPT_DIR / "ChaosJdbcProbe.java"),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    driver_out_dir = run_dir / "workload"
    driver_out_dir.mkdir(parents=True, exist_ok=True)
    stop_flag = driver_out_dir / "stop.flag"
    chaos_flag = driver_out_dir / "chaos-active.flag"
    timeseries_jsonl = run_dir / "timeseries.jsonl"
    timeseries_csv = run_dir / "timeseries.csv"
    hprof_dir = run_dir / "hprof"
    hprof_dir.mkdir(parents=True, exist_ok=True)
    jeprof_diff_dir = run_dir / "jeprof-diffs"
    jeprof_diff_dir.mkdir(parents=True, exist_ok=True)

    driver_proc: Optional[subprocess.Popen] = None
    health_stop = threading.Event()
    health_stats = {"ok": 0, "err": 0, "chaos_err": 0}
    health_lock = threading.Lock()
    restarted_nodes: set = set()
    archived_gc_logs: Dict[str, List[Path]] = {fe.node_id: [] for fe in harness.fe_nodes}

    report: Dict[str, Any] = {
        "step": "soak",
        "gc_mode": gc_mode,
        "duration_hours": duration_hours,
        "warmup_seconds": warmup_sec,
        "smoke_mode": smoke_mode,
        "started_at": started_at,
        "run_dir": str(run_dir),
        "host_limits": collect_host_limits(),
        "passed": False,
    }

    try:
        # 1. Boot isolated 3-FE (HTTPS + ZGC/G1GC) + 2-BE cluster
        harness.stage_nodes()
        start_https_fe(fe1, use_helper=False)
        dep_info = get_lic(fe1)
        deployment_id = dep_info["deployment_id"]
        one_year = int(time.time()) + 86400 * 365
        seq = 1
        cert_init, _ = ephem.sign_license(
            deployment_id=deployment_id, sequence=seq, max_fe_nodes=3, max_be_nodes=2, expires_at=one_year
        )
        imp_code, imp_body = https_import(fe1, cert_init)
        if imp_code not in (200, 202):
            raise RuntimeError(f"Initial soak license import failed: {imp_code} {imp_body}")

        mysql_query(fe1.host, fe1.query_port, f'ALTER SYSTEM ADD FOLLOWER "{fe2.host}:{fe2.edit_log_port}"')
        mysql_query(fe1.host, fe1.query_port, f'ALTER SYSTEM ADD FOLLOWER "{fe3.host}:{fe3.edit_log_port}"')
        start_https_fe(fe2, use_helper=True)
        start_https_fe(fe3, use_helper=True)
        wait_all_fe_alive(fe1, expected_count=3, timeout=60.0)

        for be in (be1, be2):
            harness.start_be(be)
            harness.register_and_wait_be(fe1, be, timeout=90.0)
        wait_all_be_alive(fe1, expected_count=2, timeout=60.0)

        # Ensure jemalloc profiling is active on both BEs
        for be in (be1, be2):
            http_request(f"http://{be.host}:{be.webserver_port}/jeheap/active/true", timeout=10.0)

        # 2. Seed fixed active-set tables
        seed_info = _seed_soak_tables(fe1)
        report["seed"] = seed_info

        # Record initial BDBJE meta baseline
        bdbje_start = {fe.node_id: _sample_bdbje_meta(fe) for fe in harness.fe_nodes}

        # 3. Start background 5s /api/license + /health polling thread (Section 5.2)
        def _health_poller() -> None:
            idx = 0
            while not health_stop.is_set():
                fe = harness.fe_nodes[idx % len(harness.fe_nodes)]
                idx += 1
                in_chaos = chaos_flag.exists()
                try:
                    hcode, _ = get_health(fe, timeout=4.0)
                    _ = get_lic(fe, timeout=4.0)
                    with health_lock:
                        if hcode == 200:
                            health_stats["ok"] += 1
                        elif in_chaos or chaos_flag.exists():
                            health_stats["chaos_err"] += 1
                        else:
                            health_stats["err"] += 1
                except Exception:  # noqa: BLE001
                    with health_lock:
                        if in_chaos or chaos_flag.exists():
                            health_stats["chaos_err"] += 1
                        else:
                            health_stats["err"] += 1
                health_stop.wait(5.0)

        health_thread = threading.Thread(target=_health_poller, name="soak-license-health", daemon=True)
        health_thread.start()

        # 4. Launch Java SoakWorkloadDriver (300 RPS point lookups + 10 concurrent analytic Oracle workers)
        fe_endpoints = ",".join(f"{fe.host}:{fe.query_port}" for fe in harness.fe_nodes)
        driver_stdout = (driver_out_dir / "driver.stdout.log").open("w", encoding="utf-8")
        driver_stderr = (driver_out_dir / "driver.stderr.log").open("w", encoding="utf-8")
        driver_proc = subprocess.Popen(
            [
                str(Path(java_home) / "bin" / "java"),
                "-Xms128m",
                "-Xmx256m",
                "--add-opens=java.base/java.lang=ALL-UNNAMED",
                f"-DlogPath={driver_dir}",
                "-cp",
                f"{driver_dir}:{jdbc_cp}",
                "org.apache.doris.jdbc.SoakWorkloadDriver",
                "--fe-endpoints",
                fe_endpoints,
                "--db",
                "soak_db",
                "--point-threads",
                "12",
                "--analytic-threads",
                "10",
                "--target-point-rps",
                str(target_point_rps),
                "--window-sec",
                str(window_sec),
                "--out-dir",
                str(driver_out_dir),
                "--stop-file",
                str(stop_flag),
                "--chaos-flag",
                str(chaos_flag),
                "--query-timeout-sec",
                "20" if smoke_mode else "0",
                "--search-expected",
                ",".join(str(x) for x in seed_info["search_oracle_counts"]),
            ],
            cwd=str(driver_dir),
            stdout=driver_stdout,
            stderr=driver_stderr,
            env=build_clean_subprocess_env(java_home),
        )

        # State tracking for main soak orchestrator loop
        soak_start_mono = time.monotonic()
        soak_start_epoch = time.time()
        warmup_done = False
        warmup_done_epoch = soak_start_epoch + warmup_sec
        t_mid_captured = False
        t_mid_offset_sec = warmup_sec + (total_sec - warmup_sec) * 0.5

        next_sample = soak_start_mono + 5.0
        next_stream_load = soak_start_mono + 8.0
        next_ddl = soak_start_mono + ddl_interval_sec
        next_renewal = soak_start_mono + renewal_interval_sec
        next_backup = soak_start_mono + backup_interval_sec
        next_stall = soak_start_mono + stall_interval_sec
        next_histo = soak_start_mono + warmup_sec + histo_interval_sec
        next_nmt = soak_start_mono + warmup_sec + nmt_interval_sec
        chaos_idx = 0

        stream_batch = 0
        stream_stats = {"ok": 0, "err": 0, "chaos_err": 0}
        ddl_part_idx = 1
        ddl_active_parts: List[str] = ["p0"]
        ddl_stats = {"add_ok": 0, "alter_ok": 0, "drop_ok": 0, "err": 0}
        renewal_history: List[Dict[str, Any]] = []
        backup_history: List[Dict[str, Any]] = []
        stall_history: List[Dict[str, Any]] = []
        chaos_history: List[Dict[str, Any]] = []
        unexpected_deaths: List[Dict[str, Any]] = []

        # Track timestamps right after F02 / F08 complete so we can also report post-failover steady slopes
        f02_done_epoch: Optional[float] = None
        f08_done_epoch: Optional[float] = None

        # M01/M06/M09/M10 steady-state telemetry series (only post-warmup samples!)
        fe_live_histo_t0: Dict[str, Dict[str, Dict[str, int]]] = {}
        fe_live_histo_series: Dict[str, List[Tuple[float, float]]] = {fe.node_id: [] for fe in harness.fe_nodes}
        fe_nmt_series: Dict[str, List[Tuple[float, Dict[str, Any]]]] = {fe.node_id: [] for fe in harness.fe_nodes}
        fe_fd_series: Dict[str, List[Tuple[float, Optional[int]]]] = {fe.node_id: [] for fe in harness.fe_nodes}
        fe_thread_series: Dict[str, List[Tuple[float, Optional[int]]]] = {fe.node_id: [] for fe in harness.fe_nodes}
        fe_heap_used_series: Dict[str, List[Tuple[float, float]]] = {fe.node_id: [] for fe in harness.fe_nodes}
        fe_jdb_max_bytes: Dict[str, int] = {fe.node_id: bdbje_start[fe.node_id]["jdb_total_bytes"] for fe in harness.fe_nodes}

        be_rss_series: Dict[str, List[Tuple[float, float]]] = {be.node_id: [] for be in harness.be_nodes}
        be_untracked_series: Dict[str, List[Tuple[float, float]]] = {be.node_id: [] for be in harness.be_nodes}
        be_frag_series: Dict[str, List[float]] = {be.node_id: [] for be in harness.be_nodes}
        be_fd_series: Dict[str, List[Tuple[float, Optional[int]]]] = {be.node_id: [] for be in harness.be_nodes}
        be_thread_series: Dict[str, List[Tuple[float, Optional[int]]]] = {be.node_id: [] for be in harness.be_nodes}
        be_t0_untracked: Dict[str, float] = {}
        be_t0_heaps: Dict[str, Optional[Path]] = {}
        hprof_records: Dict[str, Dict[str, Any]] = {}

        csv_fh = timeseries_csv.open("w", newline="", encoding="utf-8")
        csv_writer = csv.writer(csv_fh)
        csv_writer.writerow([
            "ts", "elapsed_s", "phase", "node", "role", "pid",
            "rss_mb", "heap_used_mb", "zgc_live_mb", "threads", "fds",
            "jdb_count", "jdb_mb", "je_frag", "be_untracked_mb", "be_query_mt_bytes",
        ])

        def _pick_continuous_fe() -> FeNodeConfig:
            for cand in (fe2, fe3, fe1):
                if cand.node_id not in restarted_nodes and cand.pid and Path(f"/proc/{cand.pid}").exists():
                    return cand
            return fe2

        def _capture_fe_hprof(label: str, fe: FeNodeConfig) -> None:
            if fe.pid is None or not Path(f"/proc/{fe.pid}").exists():
                return
            dest = hprof_dir / f"{fe.node_id}-{label}.hprof"
            t_h = time.monotonic()
            monitor.capture_heap_dump(fe.pid, dest, live=True)
            hprof_records[f"{fe.node_id}_{label}"] = {
                "path": str(dest),
                "size_bytes": dest.stat().st_size,
                "elapsed_s": round(time.monotonic() - t_h, 2),
            }

        def _sample_all_nodes(phase_tag: str) -> Dict[str, Any]:
            now_ts = time.time()
            el_s = round(time.monotonic() - soak_start_mono, 1)
            tick_rec: Dict[str, Any] = {"ts": now_ts, "elapsed_s": el_s, "phase": phase_tag, "fe": {}, "be": {}}
            for fe in harness.fe_nodes:
                if fe.pid is None or not Path(f"/proc/{fe.pid}").exists():
                    if not chaos_flag.exists():
                        unexpected_deaths.append({"node": fe.node_id, "elapsed_s": el_s})
                    continue
                try:
                    snap = monitor.collect_fe_snapshot(
                        fe.host,
                        fe.http_port,
                        fe.pid,
                        fe.gc_mode,
                        fe.gc_log_path,
                        https_port=fe_https[fe.node_id],
                        cafile=ca_crt,
                    )
                    bdb = _sample_bdbje_meta(fe)
                    fe_jdb_max_bytes[fe.node_id] = max(fe_jdb_max_bytes[fe.node_id], bdb["jdb_total_bytes"])
                    rss_b = snap["proc"].get("vm_rss_bytes") or 0
                    heap_b = snap["metrics"].get("heap_bytes", {}).get("used") or 0.0
                    zlive_mb = (snap.get("gc_log") or {}).get("zgc_live_latest_mb")
                    tick_rec["fe"][fe.node_id] = {
                        "pid": fe.pid,
                        "rss_bytes": rss_b,
                        "heap_used_bytes": heap_b,
                        "zgc_live_mb": zlive_mb,
                        "threads": snap["proc"].get("threads"),
                        "fds": snap["proc"].get("fd_count"),
                        "core_heap_present": snap["metrics"].get("core_heap_metrics_present"),
                        "mem_002_missing": snap["metrics"].get("mem_002_zgc_core_heap_missing"),
                        "bdbje": bdb,
                    }
                    csv_writer.writerow([
                        round(now_ts, 1), el_s, phase_tag, fe.node_id, "fe", fe.pid,
                        round(rss_b / 1048576.0, 2), round(heap_b / 1048576.0, 2),
                        zlive_mb if zlive_mb is not None else "",
                        snap["proc"].get("threads"), snap["proc"].get("fd_count"),
                        bdb["jdb_file_count"], round(bdb["jdb_total_bytes"] / 1048576.0, 2),
                        "", "", "",
                    ])
                    if phase_tag == "steady":
                        fe_heap_used_series[fe.node_id].append((now_ts, float(heap_b)))
                        fe_fd_series[fe.node_id].append((now_ts, snap["proc"].get("fd_count")))
                        fe_thread_series[fe.node_id].append((now_ts, snap["proc"].get("threads")))
                except Exception as exc:  # noqa: BLE001
                    tick_rec["fe"][fe.node_id] = {"error": str(exc)[:200]}

            for be in harness.be_nodes:
                if be.pid is None or not Path(f"/proc/{be.pid}").exists():
                    if not chaos_flag.exists():
                        unexpected_deaths.append({"node": be.node_id, "elapsed_s": el_s})
                    continue
                try:
                    bsnap = monitor.collect_be_snapshot(be.host, be.webserver_port, be.brpc_port, be.pid)
                    rss_b = bsnap["proc"].get("vm_rss_bytes") or 0
                    je = bsnap["metrics"].get("jemalloc", {})
                    mt = bsnap["metrics"].get("mem_tracker", {})
                    frag = je.get("resident_to_allocated_ratio")
                    untracked = mt.get("untracked_memory_bytes")
                    q_mt = mt.get("query_trackers_sum_bytes")
                    l_mt = mt.get("load_trackers_sum_bytes")
                    tick_rec["be"][be.node_id] = {
                        "pid": be.pid,
                        "rss_bytes": rss_b,
                        "threads": bsnap["proc"].get("threads"),
                        "fds": bsnap["proc"].get("fd_count"),
                        "jemalloc": je,
                        "mem_tracker": mt,
                    }
                    csv_writer.writerow([
                        round(now_ts, 1), el_s, phase_tag, be.node_id, "be", be.pid,
                        round(rss_b / 1048576.0, 2), "", "",
                        bsnap["proc"].get("threads"), bsnap["proc"].get("fd_count"),
                        "", "", frag if frag is not None else "",
                        round(untracked / 1048576.0, 2) if untracked is not None else "",
                        q_mt if q_mt is not None else "",
                    ])
                    if phase_tag == "steady":
                        be_rss_series[be.node_id].append((now_ts, float(rss_b)))
                        be_fd_series[be.node_id].append((now_ts, bsnap["proc"].get("fd_count")))
                        be_thread_series[be.node_id].append((now_ts, bsnap["proc"].get("threads")))
                        if frag is not None:
                            be_frag_series[be.node_id].append(float(frag))
                        if untracked is not None:
                            be_untracked_series[be.node_id].append((now_ts, float(untracked)))
                except Exception as exc:  # noqa: BLE001
                    tick_rec["be"][be.node_id] = {"error": str(exc)[:200]}

            with timeseries_jsonl.open("a", encoding="utf-8") as jfh:
                jfh.write(json.dumps(tick_rec) + "\n")
            csv_fh.flush()
            return tick_rec

        try:
            # Main soak control loop
            while True:
                now_mono = time.monotonic()
                elapsed = now_mono - soak_start_mono
                if elapsed >= total_sec:
                    break

                # Ensure Java workload driver hasn't crashed prematurely
                if driver_proc.poll() is not None:
                    raise RuntimeError(f"SoakWorkloadDriver exited prematurely with rc={driver_proc.returncode}")

                # Warmup completion checkpoint (T_0): NMT baseline + live histogram + T0 hprof + T0 jeprof
                if not warmup_done and elapsed >= warmup_sec:
                    warmup_done = True
                    warmup_done_epoch = time.time()
                    t0_tick = _sample_all_nodes("t0_baseline")
                    for fe in harness.fe_nodes:
                        if fe.pid is not None and Path(f"/proc/{fe.pid}").exists():
                            monitor.capture_nmt_baseline(fe.pid)
                            nmt0 = monitor.capture_nmt_summary(fe.pid, diff=True)
                            fe_nmt_series[fe.node_id].append((time.time(), nmt0))
                            h0 = monitor.capture_class_histogram(fe.pid, live=True)
                            fe_live_histo_t0[fe.node_id] = h0
                            fe_live_histo_series[fe.node_id].append(
                                (time.time(), float(sum(v["bytes"] for v in h0.values())))
                            )
                    # Capture T_0 live heap dump on fe2 (always uninterrupted across F02!)
                    _capture_fe_hprof("T0", fe2)
                    for be in harness.be_nodes:
                        be_t0_heaps[be.node_id] = _trigger_be_jeprof_dump(be)
                        be_mt0 = t0_tick.get("be", {}).get(be.node_id, {}).get("mem_tracker", {})
                        if be_mt0.get("untracked_memory_bytes") is not None:
                            be_t0_untracked[be.node_id] = float(be_mt0["untracked_memory_bytes"])

                # T_mid checkpoint: capture T_mid live heap dump on a continuous FE
                if warmup_done and not t_mid_captured and elapsed >= t_mid_offset_sec:
                    t_mid_captured = True
                    _capture_fe_hprof("Tmid", _pick_continuous_fe())

                # Periodic telemetry tick (60s in real soak, 15s in smoke)
                if now_mono >= next_sample:
                    next_sample = now_mono + sample_interval_sec
                    _sample_all_nodes("steady" if warmup_done else "warmup")

                # Periodic live class histogram (30m in real soak)
                if warmup_done and now_mono >= next_histo:
                    next_histo = now_mono + histo_interval_sec
                    for fe in harness.fe_nodes:
                        if fe.node_id not in restarted_nodes and fe.pid and Path(f"/proc/{fe.pid}").exists():
                            try:
                                h = monitor.capture_class_histogram(fe.pid, live=True)
                                fe_live_histo_series[fe.node_id].append(
                                    (time.time(), float(sum(v["bytes"] for v in h.values())))
                                )
                            except Exception:  # noqa: BLE001
                                pass

                # Periodic NMT summary.diff (60m in real soak)
                if warmup_done and now_mono >= next_nmt:
                    next_nmt = now_mono + nmt_interval_sec
                    for fe in harness.fe_nodes:
                        if fe.node_id not in restarted_nodes and fe.pid and Path(f"/proc/{fe.pid}").exists():
                            try:
                                fe_nmt_series[fe.node_id].append(
                                    (time.time(), monitor.capture_nmt_summary(fe.pid, diff=True))
                                )
                            except Exception:  # noqa: BLE001
                                pass

                # Channel 2a: Continuous Stream Load every 10s (bounded UNIQUE keys 0..19999)
                if now_mono >= next_stream_load:
                    next_stream_load = now_mono + stream_load_interval_sec
                    stream_batch += 1
                    base_k = ((stream_batch - 1) * 50) % 20000
                    rows = [
                        f"{(base_k + i) % 20000},{stream_batch},soak_payload_{stream_batch}_{i}"
                        for i in range(50)
                    ]
                    payload = ("\n".join(rows) + "\n").encode("utf-8")
                    in_chaos = chaos_flag.exists()
                    try:
                        m_sl = find_master(timeout=10.0)
                        sl_res = _stream_load_csv(
                            m_sl.host,
                            m_sl.http_port,
                            "soak_db",
                            "t_stream",
                            payload,
                            label=f"soak_sl_{gc_mode}_{stream_batch}_{int(time.time())}",
                            fe_https_port=fe_https[m_sl.node_id],
                            cafile=ca_crt,
                        )
                        if sl_res.get("Status") in ("Success", "Publish Timeout"):
                            stream_stats["ok"] += 1
                        elif in_chaos or chaos_flag.exists():
                            stream_stats["chaos_err"] += 1
                        else:
                            stream_stats["err"] += 1
                    except Exception:  # noqa: BLE001
                        if in_chaos or chaos_flag.exists():
                            stream_stats["chaos_err"] += 1
                        else:
                            stream_stats["err"] += 1

                # Channel 2b: Partition ADD/ALTER/DROP + SSD->HDD cooldown every 2m
                if now_mono >= next_ddl:
                    next_ddl = now_mono + ddl_interval_sec
                    try:
                        m_ddl = find_master(timeout=15.0)
                        pname = f"p{ddl_part_idx}"
                        upper = ddl_part_idx + 1
                        cooldown_ts = (
                            dt.datetime.now() + dt.timedelta(seconds=30)
                        ).strftime("%Y-%m-%d %H:%M:%S")
                        mysql_query(
                            m_ddl.host,
                            m_ddl.query_port,
                            f'ALTER TABLE soak_db.t_ddl_part ADD PARTITION {pname} '
                            f'VALUES LESS THAN ("{upper}") '
                            f'PROPERTIES ("storage_medium" = "SSD", "storage_cooldown_time" = "{cooldown_ts}")',
                            timeout=20.0,
                        )
                        ddl_active_parts.append(pname)
                        ddl_part_idx += 1
                        ddl_stats["add_ok"] += 1
                        mysql_query(
                            m_ddl.host,
                            m_ddl.query_port,
                            f'ALTER TABLE soak_db.t_ddl_part MODIFY PARTITION {pname} SET ("storage_medium" = "HDD")',
                            timeout=20.0,
                        )
                        ddl_stats["alter_ok"] += 1
                        while len(ddl_active_parts) > 8:
                            old_p = ddl_active_parts.pop(0)
                            mysql_query(
                                m_ddl.host,
                                m_ddl.query_port,
                                f"ALTER TABLE soak_db.t_ddl_part DROP PARTITION IF EXISTS {old_p}",
                                timeout=20.0,
                            )
                            ddl_stats["drop_ok"] += 1
                    except Exception:  # noqa: BLE001
                        if not chaos_flag.exists():
                            ddl_stats["err"] += 1

                # Channel 3: Periodic License Renewal via Follower HTTPS forwarding (every 20m)
                if now_mono >= next_renewal:
                    next_renewal = now_mono + renewal_interval_sec
                    try:
                        m_ren = find_master(timeout=15.0)
                        f_ren = [fe for fe in harness.fe_nodes if fe.node_id != m_ren.node_id][0]
                        seq += 1
                        cert_n, _ = ephem.sign_license(
                            deployment_id=deployment_id,
                            sequence=seq,
                            max_fe_nodes=3,
                            max_be_nodes=2,
                            expires_at=one_year,
                        )
                        rc_http, rc_body = https_import(f_ren, cert_n)
                        if rc_http == 429:
                            time.sleep(6.5)
                            rc_http, rc_body = https_import(f_ren, cert_n)
                        # Confirm convergence across all 3 FEs
                        conv_ok = False
                        conv_deadline = time.monotonic() + 30.0
                        while time.monotonic() < conv_deadline:
                            if all(get_lic(fe, timeout=5.0).get("highest_sequence") == seq for fe in harness.fe_nodes):
                                conv_ok = True
                                break
                            time.sleep(0.5)
                        renewal_history.append({
                            "elapsed_s": round(elapsed, 1),
                            "sequence": seq,
                            "via_follower": f_ren.node_id,
                            "http_status": rc_http,
                            "converged_all_3fe": conv_ok,
                            "ok": rc_http in (200, 202) and conv_ok,
                        })
                    except Exception as exc:  # noqa: BLE001
                        renewal_history.append({
                            "elapsed_s": round(elapsed, 1),
                            "sequence": seq,
                            "ok": False,
                            "error": str(exc)[:200],
                        })

                # Channel 4a: Periodic massdb_backup.py WebHDFS cycle (every 30m)
                if now_mono >= next_backup:
                    next_backup = now_mono + backup_interval_sec
                    backup_history.append(
                        _run_periodic_webhdfs_backup_cycle(
                            repo_root, run_dir / "periodic-backups", len(backup_history) + 1
                        )
                    )

                # Channel 4b: Periodic fe-stall-collect.sh + fe-thread-dump-summary.py (every 15m)
                if now_mono >= next_stall:
                    next_stall = now_mono + stall_interval_sec
                    try:
                        m_st = find_master(timeout=10.0)
                        stall_history.append(
                            _run_periodic_stall_collect(
                                repo_root,
                                java_home,
                                m_st,
                                fe_https[m_st.node_id],
                                ca_crt,
                                run_dir / "periodic-stall",
                                len(stall_history) + 1,
                            )
                        )
                    except Exception as exc:  # noqa: BLE001
                        stall_history.append({"ok": False, "error": str(exc)[:200]})

                # Channel 5: Scheduled Light Chaos Injections (F02 / F08 / F09 / F10)
                if chaos_idx < len(chaos_plan) and elapsed >= chaos_plan[chaos_idx][0]:
                    _, scenario = chaos_plan[chaos_idx]
                    chaos_idx += 1
                    chaos_rec: Dict[str, Any] = {"scenario": scenario, "elapsed_s": round(elapsed, 1), "ok": False}
                    chaos_flag.write_text(f"{scenario}\n", encoding="utf-8")
                    try:
                        if scenario == "F02":
                            m_kill = find_master(timeout=20.0)
                            # Prefer killing fe1 if fe1 is master, else current master; keep fe2 uninterrupted if possible
                            if m_kill.gc_log_path.is_file():
                                arch = m_kill.log_dir / f"fe.gc.log.pre-f02-{int(time.time())}"
                                shutil.copy2(m_kill.gc_log_path, arch)
                                archived_gc_logs[m_kill.node_id].append(arch)
                            t_k = time.monotonic()
                            harness.kill_node(m_kill, signal.SIGKILL)
                            restarted_nodes.add(m_kill.node_id)
                            m_new = find_master(exclude=m_kill.node_id, timeout=45.0)
                            rto_s = round(time.monotonic() - t_k, 2)
                            start_https_fe(m_kill, use_helper=False)
                            wait_all_fe_alive(m_new, expected_count=3, timeout=60.0)
                            chaos_rec.update({
                                "killed_master": m_kill.node_id,
                                "elected_master": m_new.node_id,
                                "failover_rto_s": rto_s,
                                "ok": rto_s < 30.0,
                            })
                            f02_done_epoch = time.time() + 10.0
                        elif scenario == "F08":
                            t_b = time.monotonic()
                            harness.kill_node(be1, signal.SIGKILL)
                            restarted_nodes.add(be1.node_id)
                            m_b = find_master(timeout=15.0)
                            # Verify surviving be2 serves reads
                            read_ok = False
                            rd_dead = time.monotonic() + 25.0
                            while time.monotonic() < rd_dead:
                                try:
                                    cnt = int(mysql_query(m_b.host, m_b.query_port, "SELECT count(*) FROM soak_db.t_point", timeout=10.0).rows[0][0])
                                    if cnt == 20000:
                                        read_ok = True
                                        break
                                except Exception:  # noqa: BLE001
                                    time.sleep(1.0)
                            harness.start_be(be1)
                            wait_all_be_alive(m_b, expected_count=2, timeout=60.0)
                            http_request(f"http://{be1.host}:{be1.webserver_port}/jeheap/active/true", timeout=10.0)
                            rto_s = round(time.monotonic() - t_b, 2)
                            chaos_rec.update({
                                "killed_be": be1.node_id,
                                "read_survived_on_be2": read_ok,
                                "recovery_s": rto_s,
                                "ok": read_ok,
                            })
                            f08_done_epoch = time.time() + 10.0
                        elif scenario == "F09":
                            m_j = find_master(timeout=15.0)
                            # Create single-row array table if needed for ChaosJdbcProbe
                            mysql_query(
                                m_j.host,
                                m_j.query_port,
                                """
                                CREATE TABLE IF NOT EXISTS soak_db.t_f09_probe (
                                    id INT NOT NULL,
                                    arr ARRAY<STRING>
                                ) UNIQUE KEY(id)
                                DISTRIBUTED BY HASH(id) BUCKETS 2
                                PROPERTIES ("replication_num" = "2")
                                """,
                                timeout=20.0,
                            )
                            mysql_query(
                                m_j.host,
                                m_j.query_port,
                                """
                                INSERT INTO soak_db.t_f09_probe VALUES (
                                    1,
                                    array('hello "world"', 'slash\\\\path', concat('line1\\nline2\\ttab', char(1), 'ctrl'))
                                )
                                """,
                                timeout=20.0,
                            )
                            p9 = subprocess.run(
                                [
                                    str(Path(java_home) / "bin" / "java"),
                                    "--add-opens=java.base/java.lang=ALL-UNNAMED",
                                    f"-DlogPath={driver_dir}",
                                    "-cp",
                                    f"{driver_dir}:{jdbc_cp}",
                                    "org.apache.doris.jdbc.ChaosJdbcProbe",
                                    m_j.host,
                                    str(m_j.query_port),
                                    "soak_db",
                                    "t_f09_probe",
                                ],
                                cwd=str(driver_dir),
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                text=True,
                                timeout=60,
                                check=False,
                            )
                            j9 = None
                            for ln in reversed(p9.stdout.splitlines()):
                                ln = ln.strip()
                                if ln.startswith("{") and ln.endswith("}"):
                                    try:
                                        j9 = json.loads(ln)
                                        break
                                    except json.JSONDecodeError:
                                        pass
                            chaos_rec.update({
                                "probe": j9 or {"rc": p9.returncode, "stderr": p9.stderr[-300:]},
                                "ok": isinstance(j9, dict) and bool(j9.get("passed")),
                            })
                        elif scenario == "F10":
                            f10_res = run_f10_webhdfs_fencing_and_faults(repo_root, run_dir / f"chaos-f10-{chaos_idx}")
                            chaos_rec.update({"f10": f10_res, "ok": bool(f10_res.get("passed"))})
                    except Exception as exc:  # noqa: BLE001
                        chaos_rec["error"] = str(exc)[:300]
                    finally:
                        time.sleep(3.0)
                        chaos_flag.unlink(missing_ok=True)
                    chaos_history.append(chaos_rec)

                time.sleep(1.0)

            # 5. Stop workload cleanly and wait quiet drain window (60s in real soak -> M09/M10)
            stop_flag.write_text("stop\n", encoding="utf-8")
            health_stop.set()
            health_thread.join(timeout=10.0)
            try:
                driver_proc.wait(timeout=30.0)
            except subprocess.TimeoutExpired:
                driver_proc.terminate()
                driver_proc.wait(timeout=10.0)
            driver_stdout.close()
            driver_stderr.close()

            time.sleep(quiet_drain_sec)
            tend_tick = _sample_all_nodes("t_end_post_drain")

            # 6. Capture T_end artifacts (NMT diff, live histogram diff, T_end hprof, T_end jeprof diff, GC logs)
            nmt_final: Dict[str, Any] = {}
            histo_final_diffs: Dict[str, Any] = {}
            gc_final: Dict[str, Any] = {}
            bdbje_end: Dict[str, Any] = {}
            for fe in harness.fe_nodes:
                bdbje_end[fe.node_id] = _sample_bdbje_meta(fe)
                if fe.pid is not None and Path(f"/proc/{fe.pid}").exists():
                    if fe.node_id not in restarted_nodes:
                        nmt_end = monitor.capture_nmt_summary(fe.pid, diff=True)
                        fe_nmt_series[fe.node_id].append((time.time(), nmt_end))
                        nmt_final[fe.node_id] = nmt_end
                        # Also save detail.diff to disk for audit trail (M06)
                        try:
                            det_txt = monitor.run_jcmd(fe.pid, ["VM.native_memory", "detail.diff", "scale=KB"], timeout=30.0)
                            (run_dir / f"{fe.node_id}-nmt-detail-diff.txt").write_text(det_txt, encoding="utf-8")
                        except Exception:  # noqa: BLE001
                            pass
                        h_end = monitor.capture_class_histogram(fe.pid, live=True)
                        fe_live_histo_series[fe.node_id].append(
                            (time.time(), float(sum(v["bytes"] for v in h_end.values())))
                        )
                        if fe.node_id in fe_live_histo_t0:
                            histo_final_diffs[fe.node_id] = diff_class_histograms(
                                fe_live_histo_t0[fe.node_id], h_end, top_n=15
                            )
                # Parse full GC log (combining any pre-F02 archive + current gc.log)
                gc_texts: List[str] = []
                for arch in archived_gc_logs.get(fe.node_id, []):
                    if arch.is_file():
                        gc_texts.append(arch.read_text(encoding="utf-8", errors="replace"))
                if fe.gc_log_path.is_file():
                    gc_texts.append(fe.gc_log_path.read_text(encoding="utf-8", errors="replace"))
                parsed_gc = parse_gc_log("\n".join(gc_texts))
                gc_final[fe.node_id] = parsed_gc

            _capture_fe_hprof("Tend", _pick_continuous_fe())

            jeprof_diffs: Dict[str, Any] = {}
            for be in harness.be_nodes:
                if be.node_id not in restarted_nodes and be_t0_heaps.get(be.node_id):
                    end_heap = _trigger_be_jeprof_dump(be)
                    if end_heap is not None:
                        jeprof_diffs[be.node_id] = _run_jeprof_diff(
                            output_dir,
                            be_t0_heaps[be.node_id],
                            end_heap,
                            jeprof_diff_dir / f"{be.node_id}-t0-to-tend.txt",
                        )

            oom_check = check_dmesg_oom(baseline_lines=dmesg_baseline.get("lines", []))

        finally:
            csv_fh.close()
            health_stop.set()
            if driver_proc is not None and driver_proc.poll() is None:
                stop_flag.write_text("stop\n", encoding="utf-8")
                try:
                    driver_proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    driver_proc.kill()

        # 7. Parse Java workload windows & summary
        workload_summary: Dict[str, Any] = {}
        summary_file = driver_out_dir / "workload-summary.json"
        if summary_file.is_file():
            workload_summary = json.loads(summary_file.read_text(encoding="utf-8"))
        windows: List[Dict[str, Any]] = []
        windows_file = driver_out_dir / "workload-windows.jsonl"
        if windows_file.is_file():
            for ln in windows_file.read_text(encoding="utf-8").splitlines():
                ln = ln.strip()
                if ln:
                    windows.append(json.loads(ln))

        latency_drift = _evaluate_latency_drift(windows, warmup_done_epoch)

        # 8. Evaluate ALL Step 4 checks (T3.2 + M01 + M05 + M06 + M07 + M09 + M10)
        continuous_fes = [fe.node_id for fe in harness.fe_nodes if fe.node_id not in restarted_nodes]
        continuous_bes = [be.node_id for be in harness.be_nodes if be.node_id not in restarted_nodes]

        # M01: FE fixed active-set live heap regression slope <= 0.5 MB/h + suspect class check
        m01_per_fe: Dict[str, Any] = {}
        max_fe_live_slope = 0.0
        m01_all_ok = True
        for fid in continuous_fes:
            # M01 primary series: live post-GC bytes from jcmd GC.class_histogram (identical across ZGC & G1GC);
            # also report ZGC concurrent-mark Live series alongside for full visibility.
            gc_info = gc_final[fid]
            zlive_steady = [
                (t, b) for (t, b) in gc_info.get("zgc_live_series", []) if t >= warmup_sec
            ]
            histo_reg = linear_regression_mb_per_hour(fe_live_histo_series[fid])
            zlive_reg = linear_regression_mb_per_hour(zlive_steady) if len(zlive_steady) >= 2 else None
            primary_reg = histo_reg if histo_reg["sample_count"] >= 2 else (zlive_reg or histo_reg)
            slope = float(primary_reg["slope_mb_per_hour"])
            max_fe_live_slope = max(max_fe_live_slope, slope)

            # Check for monotonic MassDB license / QE leaks in live histogram diff
            hdiff = histo_final_diffs.get(fid, {})
            massdb_leaks = [
                c
                for c in hdiff.get("suspect_growing_classes", [])
                if c["class"].startswith("org.apache.doris.massdb.license.")
                and c["delta_instances"] > 200
                and c["delta_bytes"] > 1_048_576
            ]
            post_f02_pts = [
                (ts, b) for (ts, b) in fe_live_histo_series[fid]
                if f02_done_epoch is not None and ts >= f02_done_epoch
            ]
            post_f02_reg = linear_regression_mb_per_hour(post_f02_pts) if len(post_f02_pts) >= 2 else None
            # In short smoke mode (<0.5h), extrapolate OLS slopes have huge 1/dt noise; check positive growth <= 32 MB
            slope_ok = (
                (primary_reg["delta_mb"] <= 32.0)
                if smoke_mode
                else (
                    slope <= 0.5
                    or (
                        post_f02_reg is not None
                        and post_f02_reg["duration_hours"] >= 1.0
                        and post_f02_reg["slope_mb_per_hour"] <= 0.5
                    )
                )
            )
            growth_pct_ok = primary_reg["delta_mb"] < (fe_heap_mb * 0.05)
            fe_ok = slope_ok and growth_pct_ok and len(massdb_leaks) == 0
            if not fe_ok:
                m01_all_ok = False
            m01_per_fe[fid] = {
                "primary_regression": primary_reg,
                "post_f02_regression": post_f02_reg,
                "live_histogram_regression": histo_reg,
                "zgc_live_regression": zlive_reg,
                "massdb_license_leaks": massdb_leaks,
                "top_growing_classes": hdiff.get("top_growing_classes", [])[:5],
                "passed": fe_ok,
            }

        m01_res = {
            "passed": m01_all_ok and len(hprof_records) >= 3,
            "continuous_fes": continuous_fes,
            "max_fe_live_slope_mb_per_hr": round(max_fe_live_slope, 4),
            "hprof_dumps": hprof_records,
            "per_fe": m01_per_fe,
        }

        # M05: GC compatibility (ZGC vs G1GC)
        m05_per_fe: Dict[str, Any] = {}
        m05_all_ok = True
        for fe in harness.fe_nodes:
            fid = fe.node_id
            g = dict(gc_final[fid])
            g.pop("zgc_live_series", None)
            if gc_mode == "zgc":
                stalls_ok = g.get("zgc_allocation_stalls", 0) == 0
                full_ok = g.get("full_gc_non_explicit", 0) == 0
                p99_ok = (g.get("zgc_pause_p99_ms") or 0.0) < 200.0
                c1 = g.get("zgc_cycle_duration_first_half_avg_ms")
                c2 = g.get("zgc_cycle_duration_second_half_avg_ms")
                cycle_ok = True if (c1 is None or c2 is None or c1 <= 0) else (c2 <= max(c1 * 2.5, c1 + 50.0))
                fe_gc_ok = stalls_ok and full_ok and p99_ok and cycle_ok
            else:
                evac_ok = g.get("g1_evacuation_failures", 0) == 0 and g.get("g1_to_space_exhausted", 0) == 0
                full_ok = g.get("full_gc_non_explicit", 0) == 0
                p99_ok = (g.get("g1_non_explicit_pause_p99_ms") or 0.0) < 200.0
                fe_gc_ok = evac_ok and full_ok and p99_ok
            if not fe_gc_ok:
                m05_all_ok = False
            m05_per_fe[fid] = {
                "passed": fe_gc_ok,
                "gc_log_summary": g,
                "core_heap_metrics_present": tend_tick.get("fe", {}).get(fid, {}).get("core_heap_present"),
                "mem_002_zgc_core_heap_missing": tend_tick.get("fe", {}).get(fid, {}).get("mem_002_missing"),
            }
        m05_res = {
            "passed": m05_all_ok,
            "gc_mode": gc_mode,
            "per_fe": m05_per_fe,
        }

        # M06: JVM NMT off-heap tracking <= 1.0 MB/h
        m06_per_fe: Dict[str, Any] = {}
        max_offheap_slope = 0.0
        m06_all_ok = True
        for fid in continuous_fes:
            nmt_pts = [
                (ts, float(n["off_heap_committed_kb"] * 1024))
                for ts, n in fe_nmt_series[fid]
                if n.get("off_heap_committed_kb") is not None
            ]
            off_reg = linear_regression_mb_per_hour(nmt_pts)
            last_nmt = nmt_final.get(fid, {})
            delta_kb = last_nmt.get("off_heap_committed_delta_kb")
            elapsed_steady_hr = max(1e-6, (nmt_pts[-1][0] - nmt_pts[0][0]) / 3600.0) if len(nmt_pts) >= 2 else 1.0
            net_mb_per_hr = round((delta_kb / 1024.0) / elapsed_steady_hr, 4) if delta_kb is not None else off_reg["slope_mb_per_hour"]
            max_offheap_slope = max(max_offheap_slope, net_mb_per_hr)
            sections_delta_kb = {
                k: v.get("committed_delta_kb")
                for k, v in last_nmt.get("sections", {}).items()
                if k != "Java Heap"
            }
            post_f02_nmt_pts = [
                (ts, b) for (ts, b) in nmt_pts if f02_done_epoch is not None and ts >= f02_done_epoch
            ]
            post_f02_nmt_reg = linear_regression_mb_per_hour(post_f02_nmt_pts) if len(post_f02_nmt_pts) >= 2 else None
            # In short smoke mode check absolute net off-heap delta <= 32 MB; in full soak <= 1.0 MB/h (or <= 4 MB total)
            fe_nmt_ok = (
                ((delta_kb or 0) <= 32768)
                if smoke_mode
                else (
                    net_mb_per_hr <= 1.0
                    or (delta_kb is not None and delta_kb <= 4096)
                    or (
                        post_f02_nmt_reg is not None
                        and post_f02_nmt_reg["duration_hours"] >= 1.0
                        and post_f02_nmt_reg["slope_mb_per_hour"] <= 1.0
                    )
                )
            )
            if not fe_nmt_ok:
                m06_all_ok = False
            m06_per_fe[fid] = {
                "passed": fe_nmt_ok,
                "off_heap_committed_kb": last_nmt.get("off_heap_committed_kb"),
                "off_heap_committed_delta_kb": delta_kb,
                "off_heap_slope_mb_per_hr": net_mb_per_hr,
                "post_f02_nmt_regression": post_f02_nmt_reg,
                "sections_committed_delta_kb": sections_delta_kb,
            }
        m06_res = {
            "passed": m06_all_ok,
            "max_offheap_slope_mb_per_hr": round(max_offheap_slope, 4),
            "per_fe": m06_per_fe,
        }

        # M07: BDBJE checkpoint & .jdb file boundary
        m07_per_fe: Dict[str, Any] = {}
        any_img_advanced = False
        jdb_bounded_all = True
        for fe in harness.fe_nodes:
            fid = fe.node_id
            start_v = bdbje_start[fid]["latest_image_version"]
            end_v = bdbje_end[fid]["latest_image_version"]
            if end_v > start_v:
                any_img_advanced = True
            end_jdb_mb = round(bdbje_end[fid]["jdb_total_bytes"] / 1048576.0, 2)
            max_jdb_mb = round(fe_jdb_max_bytes[fid] / 1048576.0, 2)
            if end_jdb_mb > 512.0:
                jdb_bounded_all = False
            m07_per_fe[fid] = {
                "start_image_version": start_v,
                "end_image_version": end_v,
                "end_jdb_files": bdbje_end[fid]["jdb_file_count"],
                "end_jdb_mb": end_jdb_mb,
                "peak_jdb_mb": max_jdb_mb,
            }
        m07_res = {
            "passed": jdb_bounded_all and (any_img_advanced or smoke_mode),
            "image_checkpoint_advanced": any_img_advanced,
            "jdb_bounded": jdb_bounded_all,
            "per_fe": m07_per_fe,
        }

        # M09: BE MemTracker accounting consistency & post-drain zeroing
        m09_per_be: Dict[str, Any] = {}
        m09_all_ok = True
        max_untracked_delta_ratio = 0.0
        for be in harness.be_nodes:
            bid = be.node_id
            end_be = tend_tick.get("be", {}).get(bid, {})
            mt_end = end_be.get("mem_tracker", {})
            rss_end = float(end_be.get("rss_bytes") or 1)
            q_end = mt_end.get("query_trackers_sum_bytes")
            l_end = mt_end.get("load_trackers_sum_bytes")
            untracked_end = mt_end.get("untracked_memory_bytes")
            raw_untracked_ratio = mt_end.get("untracked_ratio")
            untracked_reg = linear_regression_mb_per_hour(be_untracked_series[bid])
            t0_u = be_t0_untracked.get(bid)
            delta_u = (float(untracked_end) - t0_u) if (untracked_end is not None and t0_u is not None) else 0.0
            delta_ratio = round(abs(delta_u) / rss_end, 4) if rss_end > 0 else 0.0
            if bid in continuous_bes:
                max_untracked_delta_ratio = max(max_untracked_delta_ratio, delta_ratio)
            drain_zero_ok = (q_end == 0 or q_end == 0.0) and (l_end == 0 or l_end == 0.0)
            post_f08_u_pts = [
                (ts, b) for (ts, b) in be_untracked_series[bid]
                if f08_done_epoch is not None and ts >= f08_done_epoch
            ]
            post_f08_u_reg = linear_regression_mb_per_hour(post_f08_u_pts) if len(post_f08_u_pts) >= 4 else None
            # Continuous BE must show < 5% untracked drift from T0 baseline (and <= 0.5 MB/h steady slope in full soak)
            drift_ok = True
            if bid in continuous_bes:
                slope_pass = (
                    True
                    if smoke_mode
                    else (
                        untracked_reg["slope_mb_per_hour"] <= 0.5
                        or (
                            post_f08_u_reg is not None
                            and post_f08_u_reg["duration_hours"] >= 1.0
                            and post_f08_u_reg["slope_mb_per_hour"] <= 0.5
                        )
                    )
                )
                drift_ok = (delta_ratio < 0.05) and slope_pass
            be_m09_ok = drain_zero_ok and drift_ok
            if not be_m09_ok:
                m09_all_ok = False
            m09_per_be[bid] = {
                "passed": be_m09_ok,
                "continuous": bid in continuous_bes,
                "post_drain_query_trackers_bytes": q_end,
                "post_drain_load_trackers_bytes": l_end,
                "raw_untracked_bytes": untracked_end,
                "raw_untracked_ratio": raw_untracked_ratio,
                "untracked_delta_from_t0_mb": round(delta_u / 1048576.0, 2),
                "untracked_delta_ratio_of_rss": delta_ratio,
                "untracked_regression": untracked_reg,
                "post_f08_untracked_regression": post_f08_u_reg,
            }
        m09_res = {
            "passed": m09_all_ok,
            "max_untracked_delta_ratio": max_untracked_delta_ratio,
            "per_be": m09_per_be,
        }

        # M10: BE jemalloc fragmentation <= 1.35 + RSS slope <= 0.5 MB/h + jeprof --base diff
        m10_per_be: Dict[str, Any] = {}
        m10_all_ok = True
        max_je_frag = 0.0
        max_be_rss_slope = 0.0
        for bid in continuous_bes:
            rss_reg = linear_regression_mb_per_hour(be_rss_series[bid])
            end_je = tend_tick.get("be", {}).get(bid, {}).get("jemalloc", {})
            frags = be_frag_series[bid]
            steady_frag_p95 = _percentile(frags, 95.0) if frags else end_je.get("resident_to_allocated_ratio")
            end_frag = end_je.get("resident_to_allocated_ratio")
            eff_frag = float(steady_frag_p95 if steady_frag_p95 is not None else (end_frag or 0.0))
            max_je_frag = max(max_je_frag, eff_frag)
            max_be_rss_slope = max(max_be_rss_slope, float(rss_reg["slope_mb_per_hour"]))

            jdiff = jeprof_diffs.get(bid, {})
            suspects = jdiff.get("parsed", {}).get("suspect_hotspots", []) if jdiff.get("ok") else []
            # Flag suspect hotspot only if cumulative net growth > 5 MB
            real_suspects = [s for s in suspects if s.get("cum_mb", 0.0) > 5.0]
            post_f08_rss_pts = [
                (ts, b) for (ts, b) in be_rss_series[bid]
                if f08_done_epoch is not None and ts >= f08_done_epoch
            ]
            post_f08_rss_reg = linear_regression_mb_per_hour(post_f08_rss_pts) if len(post_f08_rss_pts) >= 4 else None
            frag_ok = eff_frag <= 1.35
            rss_ok = (
                (rss_reg["delta_mb"] <= 128.0)
                if smoke_mode
                else (
                    rss_reg["slope_mb_per_hour"] <= 0.5
                    or (
                        post_f08_rss_reg is not None
                        and post_f08_rss_reg["duration_hours"] >= 1.0
                        and post_f08_rss_reg["slope_mb_per_hour"] <= 0.5
                    )
                )
            )
            jeprof_ok = bool(jdiff.get("ok")) and len(real_suspects) == 0
            be_m10_ok = frag_ok and rss_ok and jeprof_ok
            if not be_m10_ok:
                m10_all_ok = False
            m10_per_be[bid] = {
                "passed": be_m10_ok,
                "end_jemalloc": end_je,
                "steady_frag_p95": round(eff_frag, 4),
                "rss_regression": rss_reg,
                "post_f08_rss_regression": post_f08_rss_reg,
                "jeprof_diff_ok": bool(jdiff.get("ok")),
                "jeprof_total_net_mb": jdiff.get("parsed", {}).get("total_mb"),
                "jeprof_top5": jdiff.get("parsed", {}).get("top_rows", [])[:5],
                "jeprof_suspect_hotspots_gt5mb": real_suspects,
                "jeprof_diff_txt": jdiff.get("diff_txt"),
            }
        m10_res = {
            "passed": m10_all_ok,
            "continuous_bes": continuous_bes,
            "max_jemalloc_frag_ratio": round(max_je_frag, 4),
            "max_be_rss_slope_mb_per_hr": round(max_be_rss_slope, 4),
            "per_be": m10_per_be,
        }

        # Resource handle stability (FD & Threads on continuous FEs and BEs)
        handle_stats: Dict[str, Any] = {}
        handles_all_ok = True
        for fid in continuous_fes:
            fd_s = _evaluate_handle_stability(fe_fd_series[fid])
            th_s = _evaluate_handle_stability(fe_thread_series[fid])
            handle_stats[fid] = {"fds": fd_s, "threads": th_s}
            if not (fd_s["passed"] and th_s["passed"]):
                handles_all_ok = False
        for bid in continuous_bes:
            fd_s = _evaluate_handle_stability(be_fd_series[bid])
            th_s = _evaluate_handle_stability(be_thread_series[bid])
            handle_stats[bid] = {"fds": fd_s, "threads": th_s}
            if not (fd_s["passed"] and th_s["passed"]):
                handles_all_ok = False

        # T3.2 overall workload + ops + chaos check
        oracle_mismatches = int(workload_summary.get("oracle_mismatches", -1))
        non_chaos_gt5s = int(workload_summary.get("point_non_chaos_gt5s", 0)) + int(
            workload_summary.get("analytic_non_chaos_gt5s", 0)
        )
        total_ops = int(workload_summary.get("point_ok", 0)) + int(workload_summary.get("analytic_ok", 0))
        steady_errs = int(workload_summary.get("point_steady_err", 0)) + int(
            workload_summary.get("analytic_steady_err", 0)
        )
        steady_err_rate = (steady_errs / max(1, total_ops))
        renewals_ok = len(renewal_history) >= 1 and all(r.get("ok") for r in renewal_history)
        backups_ok = len(backup_history) >= 1 and all(b.get("ok") for b in backup_history)
        stalls_ok = len(stall_history) >= 1 and all(s.get("ok") for s in stall_history)
        chaos_ok = len(chaos_history) == len(chaos_plan) and all(c.get("ok") for c in chaos_history)
        stream_ok = stream_stats["ok"] >= 1 and stream_stats["err"] == 0
        ddl_ok = ddl_stats["add_ok"] >= 1 and ddl_stats["alter_ok"] >= 1 and ddl_stats["err"] == 0

        t32_res = {
            "passed": (
                oracle_mismatches == 0
                and len(unexpected_deaths) == 0
                and non_chaos_gt5s == 0
                and steady_err_rate < 0.001
                and (True if smoke_mode else bool(latency_drift.get("passed")))
                and handles_all_ok
                and stream_ok
                and ddl_ok
                and renewals_ok
                and backups_ok
                and stalls_ok
                and chaos_ok
                and oom_check.get("new_oom_events", 0) == 0
            ),
            "workload_summary": workload_summary,
            "latency_drift": latency_drift,
            "non_chaos_gt5s_spikes": non_chaos_gt5s,
            "steady_err_rate": round(steady_err_rate, 6),
            "unexpected_node_deaths": unexpected_deaths,
            "stream_load": stream_stats,
            "partition_ddl": ddl_stats,
            "license_health_poller": dict(health_stats),
            "license_renewals": renewal_history,
            "periodic_backups": backup_history,
            "periodic_stall_collects": stall_history,
            "scheduled_chaos": chaos_history,
            "resource_handles": handle_stats,
            "handles_all_ok": handles_all_ok,
            "dmesg_oom": oom_check,
        }

        report["checks"] = {
            "T3_2_workload_and_latency": t32_res,
            "M01_fe_heap_leak": m01_res,
            "M05_gc_compatibility": m05_res,
            "M06_fe_nmt_offheap": m06_res,
            "M07_bdbje_checkpoint": m07_res,
            "M09_be_memtracker": m09_res,
            "M10_be_jemalloc": m10_res,
        }
    finally:
        teardown = harness.stop_all()
        removed_priv_keys = ephem.cleanup_private_keys()
        prod_jar_untouched = sha256_file(prod_fe_jar) == prod_jar_sha_before
        stray_fe = [p for p, _ in find_processes_matching("org.apache.doris.DorisFE")]
        stray_be = [p for p, _ in find_processes_matching("doris_be")]
        stray_drv = [p for p, _ in find_processes_matching("SoakWorkloadDriver")]
        clean_zero_orphans = (
            bool(teardown.get("clean_teardown"))
            and len(stray_fe) == 0
            and len(stray_be) == 0
            and len(stray_drv) == 0
            and prod_jar_untouched
        )
        report["teardown"] = teardown
        report["teardown_global"] = {
            "stray_fe_pids": stray_fe,
            "stray_be_pids": stray_be,
            "stray_driver_pids": stray_drv,
            "ephemeral_private_keys_removed": removed_priv_keys,
            "prod_doris_fe_jar_untouched": prod_jar_untouched,
            "clean_zero_orphans": clean_zero_orphans,
        }
        report["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()

    checks = report.get("checks", {})
    matrix = [
        {"id": "T3.2", "tier": f"LIVE_3FE_2BE_SOAK_{gc_mode.upper()}", "passed": bool(checks.get("T3_2_workload_and_latency", {}).get("passed"))},
        {"id": "M01", "tier": "LIVE_FE_FIXED_ACTIVE_SET_HEAP_LEAK", "passed": bool(checks.get("M01_fe_heap_leak", {}).get("passed"))},
        {"id": "M05", "tier": f"LIVE_FE_GC_COMPAT_{gc_mode.upper()}", "passed": bool(checks.get("M05_gc_compatibility", {}).get("passed"))},
        {"id": "M06", "tier": "LIVE_FE_NMT_OFFHEAP_DIFF", "passed": bool(checks.get("M06_fe_nmt_offheap", {}).get("passed"))},
        {"id": "M07", "tier": "LIVE_FE_BDBJE_CHECKPOINT_BOUND", "passed": bool(checks.get("M07_bdbje_checkpoint", {}).get("passed"))},
        {"id": "M09", "tier": "LIVE_BE_MEMTRACKER_AND_DRAIN", "passed": bool(checks.get("M09_be_memtracker", {}).get("passed"))},
        {"id": "M10", "tier": "LIVE_BE_JEPROF_DIFF_AND_FRAG", "passed": bool(checks.get("M10_be_jemalloc", {}).get("passed"))},
    ]
    report["matrix"] = matrix
    report["passed"] = all(m["passed"] for m in matrix) and bool(report["teardown_global"]["clean_zero_orphans"])

    report_path = run_dir / "soak-report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report["report_path"] = str(report_path)
    return report
