#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Unified CLI entrypoint for MassDB SQL backtest, chaos, soak, and memory validation."""

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cluster_harness import (  # noqa: E402
    ClusterHarness,
    collect_host_limits,
    find_processes_matching,
    http_request,
    mysql_query,
    sha256_file,
)
from memory_monitor import (  # noqa: E402
    MemoryMonitor,
    check_dmesg_oom,
    diff_class_histograms,
    evaluate_memory_slos,
    linear_regression_mb_per_hour,
)


def _git_rev_parse(repo_root: Path) -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(repo_root), text=True, stderr=subprocess.DEVNULL
        )
        return out.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def collect_artifact_provenance(repo_root: Path, output_dir: Path) -> Dict[str, Any]:
    """Record Git commit and SHA-256 checksums of key FE/BE binaries."""
    tracked_files = {
        "fe_jar": output_dir / "fe" / "lib" / "doris-fe.jar",
        "be_binary": output_dir / "be" / "lib" / "doris_be",
        "jdbc_scanner_jar": (
            output_dir
            / "be"
            / "lib"
            / "java_extensions"
            / "jdbc-scanner"
            / "jdbc-scanner-jar-with-dependencies.jar"
        ),
    }
    artifacts: Dict[str, Any] = {}
    for key, path in tracked_files.items():
        if path.is_file():
            artifacts[key] = {
                "path": str(path),
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        else:
            artifacts[key] = {"path": str(path), "missing": True}
    return {
        "git_commit": _git_rev_parse(repo_root),
        "output_dir": str(output_dir.resolve()),
        "artifacts": artifacts,
    }


def verify_license_endpoints(host: str, http_port: int, query_port: int) -> Dict[str, Any]:
    """Verify SHOW LICENSE, SHOW LICENSE DEPLOYMENT, and /api/license/* HTTP endpoints."""
    sql_res = mysql_query(host, query_port, "SHOW LICENSE")
    deploy_res = mysql_query(host, query_port, "SHOW LICENSE DEPLOYMENT")
    health_resp = http_request(f"http://{host}:{http_port}/api/license/health", timeout=10.0)
    status_resp = http_request(
        f"http://{host}:{http_port}/api/license",
        basic_auth=("root", ""),
        timeout=10.0,
    )
    cap_resp = http_request(
        f"http://{host}:{http_port}/api/license/capability",
        basic_auth=("root", ""),
        timeout=10.0,
    )

    health_json = None
    try:
        health_json = health_resp.json()
    except Exception:  # noqa: BLE001
        pass

    status_json = None
    try:
        status_json = status_resp.json()
    except Exception:  # noqa: BLE001
        pass

    cap_json = None
    try:
        cap_json = cap_resp.json()
    except Exception:  # noqa: BLE001
        pass

    return {
        "show_license": {
            "columns": sql_res.columns,
            "row_count": len(sql_res.rows),
            "first_row": dict(zip(sql_res.columns, sql_res.rows[0])) if sql_res.rows else None,
            "elapsed_ms": round(sql_res.elapsed_ms, 2),
        },
        "show_license_deployment": {
            "columns": deploy_res.columns,
            "first_row": (
                dict(zip(deploy_res.columns, deploy_res.rows[0])) if deploy_res.rows else None
            ),
        },
        "health_endpoint": {
            "http_status": health_resp.status,
            "body": health_json,
            "valid_response": health_resp.status in (200, 503)
            and isinstance(health_json, dict)
            and health_json.get("status") in ("READY", "NOT_READY"),
        },
        "status_endpoint": {
            "http_status": status_resp.status,
            "keys": sorted(status_json.keys()) if isinstance(status_json, dict) else None,
            "status": status_json.get("status") if isinstance(status_json, dict) else None,
            "valid_response": status_resp.status == 200 and isinstance(status_json, dict),
        },
        "capability_endpoint": {
            "http_status": cap_resp.status,
            "body": cap_json,
            "valid_response": cap_resp.status == 200 and isinstance(cap_json, dict),
        },
    }


def run_unlicensed_fe_smoke(
    host: str,
    query_port: int,
    be_heartbeat_addr: str,
    loop_queries: int = 40,
) -> Dict[str, Any]:
    """Verify FE session variables, R1 BE-limit guard (6202), and FE SQL warmup without a license."""
    # Verify Phase 4.3 session variable exists and toggles cleanly
    var_res = mysql_query(
        host,
        query_port,
        (
            "SET enable_mysql_nested_string_json_escape = true; "
            "SHOW VARIABLES LIKE 'enable_mysql_nested_string_json_escape'"
        ),
    )
    nested_var_ok = any(
        len(row) >= 2
        and row[0] == "enable_mysql_nested_string_json_escape"
        and row[1].lower() == "true"
        for row in var_res.rows
    )

    # Verify unlicensed release binary strictly enforces LICENSE_BE_LIMIT_EXCEEDED (6202)
    be_guard_enforced = False
    be_guard_detail = ""
    try:
        mysql_query(host, query_port, f'ALTER SYSTEM ADD BACKEND "{be_heartbeat_addr}"')
        be_guard_detail = "unexpectedly_allowed"
    except RuntimeError as exc:
        be_guard_detail = str(exc)
        be_guard_enforced = "6202" in be_guard_detail and "LICENSE_BE_LIMIT_EXCEEDED" in be_guard_detail

    # Warmup loop of pure-FE SQL statements to exercise FE planner/ZGC/NMT/histogram
    latencies_ms: List[float] = []
    queries = (
        "SHOW FRONTENDS",
        "SHOW LICENSE",
        "SHOW VARIABLES LIKE 'enable_mysql_nested_string_json_escape'",
        "SHOW DATABASES",
    )
    for i in range(loop_queries):
        qres = mysql_query(host, query_port, queries[i % len(queries)])
        latencies_ms.append(qres.elapsed_ms)

    return {
        "mode": "unlicensed_release_binary",
        "nested_escape_var_toggle_ok": nested_var_ok,
        "unlicensed_be_limit_guard_6202_ok": be_guard_enforced,
        "unlicensed_be_limit_guard_detail": be_guard_detail[:240],
        "olap_e2e_skipped_reason": (
            "Release FE binary has pinned production trust roots only (R1); "
            "pass --license-file (or --signed-trust-manifest + --license-file) to register BE "
            "and execute licensed FE+BE OLAP SQL end-to-end."
        ),
        "loop_query_count": len(latencies_ms),
        "loop_query_avg_ms": round(sum(latencies_ms) / max(len(latencies_ms), 1), 2),
        "loop_query_max_ms": round(max(latencies_ms) if latencies_ms else 0.0, 2),
    }


def run_sql_and_nested_escape_smoke(host: str, query_port: int, loop_queries: int = 40) -> Dict[str, Any]:
    """Run OLAP write/probe, license guard check, and BE RFC 8259 nested JSON escape smoke."""
    mysql_query(host, query_port, "CREATE DATABASE IF NOT EXISTS backtest_smoke")
    mysql_query(host, query_port, "DROP TABLE IF EXISTS backtest_smoke.t_smoke")
    mysql_query(
        host,
        query_port,
        (
            "CREATE TABLE backtest_smoke.t_smoke ("
            "k INT, "
            "v VARCHAR(256), "
            "arr ARRAY<STRING>"
            ") DUPLICATE KEY(k) "
            "DISTRIBUTED BY HASH(k) BUCKETS 2 "
            'PROPERTIES ("replication_num" = "1")'
        ),
    )

    # OLAP write path to BE tablets (allowed even before license import)
    mysql_query(
        host,
        query_port,
        (
            "INSERT INTO backtest_smoke.t_smoke VALUES "
            "(1, 'hello', ['alpha', 'beta']), "
            "(2, 'special', ['a\"b', 'c\\\\d', 'e\\nf', 'tab\\there', '中文'])"
        ),
    )

    # OLAP table-probe read (SELECT 1 FROM t LIMIT 1 is allowed as health probe)
    probe_res = mysql_query(host, query_port, "SELECT 1 FROM backtest_smoke.t_smoke LIMIT 1")
    table_probe_ok = len(probe_res.rows) == 1 and probe_res.rows[0][0] == "1"

    # Protected read check: either succeeds (if licensed) or rejects with ERROR 6200 (LICENSE_MISSING)
    protected_read_outcome = "unknown"
    protected_read_ok = False
    try:
        cnt_res = mysql_query(host, query_port, "SELECT COUNT(*) AS cnt FROM backtest_smoke.t_smoke")
        cnt_val = int(cnt_res.rows[0][0]) if cnt_res.rows else -1
        protected_read_outcome = f"allowed_licensed(count={cnt_val})"
        protected_read_ok = cnt_val == 2
    except RuntimeError as exc:
        err_msg = str(exc)
        if "6200" in err_msg or "LICENSE_MISSING" in err_msg:
            protected_read_outcome = "blocked_by_license_guard_6200"
            protected_read_ok = True
        else:
            protected_read_outcome = f"unexpected_error: {err_msg}"
            protected_read_ok = False

    # End-to-end BE execution + RFC 8259 nested string JSON escape via numbers() TVF
    escaped_res = mysql_query(
        host,
        query_port,
        (
            "SET enable_mysql_nested_string_json_escape = true; "
            "SELECT array('a\"b', 'c\\\\d', 'e\\nf', 'tab\\there', '中文', cast(number as string)) "
            'FROM numbers("number" = "2") ORDER BY number'
        ),
    )
    raw_arr_text = escaped_res.rows[0][0] if escaped_res.rows else ""
    parsed_arr = None
    json_escape_ok = False
    try:
        parsed_arr = json.loads(raw_arr_text)
        json_escape_ok = parsed_arr == ['a"b', "c\\d", "e\nf", "tab\there", "中文", "0"]
    except Exception:  # noqa: BLE001
        json_escape_ok = False

    # Warmup loop queries executing on BE via numbers() to exercise FE planner + BE MemTracker + ZGC
    latencies_ms: List[float] = []
    for i in range(loop_queries):
        n = 500 + (i % 5) * 100
        qres = mysql_query(
            host,
            query_port,
            f'SELECT COUNT(*), SUM(number) FROM numbers("number" = "{n}")',
        )
        latencies_ms.append(qres.elapsed_ms)

    return {
        "olap_write_ok": True,
        "olap_table_probe_ok": table_probe_ok,
        "protected_read_outcome": protected_read_outcome,
        "protected_read_ok": protected_read_ok,
        "nested_json_escape_raw": raw_arr_text,
        "nested_json_escape_parsed": parsed_arr,
        "nested_json_escape_ok": json_escape_ok,
        "loop_query_count": len(latencies_ms),
        "loop_query_avg_ms": round(sum(latencies_ms) / max(len(latencies_ms), 1), 2),
        "loop_query_max_ms": round(max(latencies_ms) if latencies_ms else 0.0, 2),
    }


def run_smoke_step(args: argparse.Namespace, repo_root: Path) -> Dict[str, Any]:
    """Execute Step 1 Go/No-Go gate: isolated FE(ZGC/G1)+NMT + BE + SQL + teardown."""
    output_dir = Path(args.output_dir).resolve()
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    provenance = collect_artifact_provenance(repo_root, output_dir)
    host_limits = collect_host_limits()

    fe_extra_conf: Dict[str, str] = {}
    if args.signed_trust_manifest:
        fe_extra_conf["massdb_license_trust_manifest_signed"] = str(
            Path(args.signed_trust_manifest).resolve()
        )
    license_file = Path(args.license_file).resolve() if args.license_file else None
    licensed_mode = license_file is not None

    harness = ClusterHarness(
        output_dir=output_dir,
        run_dir=run_dir,
        fe_count=args.fe_count,
        be_count=args.be_count,
        gc_mode=args.gc,
        fe_heap_mb=args.fe_heap_mb,
        be_mem_limit=args.be_mem_limit,
        base_port=args.base_port,
        fe_extra_conf=fe_extra_conf,
    )
    monitor = MemoryMonitor(harness.java_home)

    report: Dict[str, Any] = {
        "step": "smoke",
        "gc_mode": args.gc,
        "licensed_mode": licensed_mode,
        "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_dir": str(run_dir),
        "provenance": provenance,
        "host_limits": host_limits,
        "passed": False,
    }

    teardown_result: Dict[str, Any] = {}
    dmesg_baseline = check_dmesg_oom()
    try:
        t_start = time.monotonic()
        harness.start_all(register_backends=licensed_mode, license_file=license_file)
        startup_sec = round(time.monotonic() - t_start, 2)

        fe = harness.fe_nodes[0]
        be = harness.be_nodes[0]
        assert fe.pid is not None and be.pid is not None

        # 1. Baseline FE NMT + class histogram + metrics
        nmt_baseline_out = monitor.capture_nmt_baseline(fe.pid)
        histo_before = monitor.capture_class_histogram(fe.pid, live=False)
        fe_snap_before = monitor.collect_fe_snapshot(
            fe.host, fe.http_port, fe.pid, fe.gc_mode, fe.gc_log_path
        )
        be_snap_before = monitor.collect_be_snapshot(
            be.host, be.webserver_port, be.brpc_port, be.pid
        )

        # 2. License SQL & HTTP checks
        license_checks = verify_license_endpoints(fe.host, fe.http_port, fe.query_port)

        # 3. Workload smoke: full licensed FE+BE OLAP vs unlicensed FE+standalone-BE verification
        if licensed_mode:
            sql_smoke = run_sql_and_nested_escape_smoke(fe.host, fe.query_port, loop_queries=40)
            sql_smoke["mode"] = "licensed_fe_be_e2e"
        else:
            be_addr = f"{be.host}:{be.heartbeat_service_port}"
            sql_smoke = run_unlicensed_fe_smoke(
                fe.host, fe.query_port, be_heartbeat_addr=be_addr, loop_queries=40
            )

        # Give BE bvar refresh thread a short beat to update MemTracker stats
        time.sleep(2.0)

        # 4. Post-workload FE & BE memory/GC/NMT/histogram diff
        nmt_diff = monitor.capture_nmt_summary(fe.pid, diff=True)
        histo_after = monitor.capture_class_histogram(fe.pid, live=False)
        histo_diff = diff_class_histograms(histo_before, histo_after, top_n=15)
        fe_snap_after = monitor.collect_fe_snapshot(
            fe.host, fe.http_port, fe.pid, fe.gc_mode, fe.gc_log_path
        )
        be_snap_after = monitor.collect_be_snapshot(
            be.host, be.webserver_port, be.brpc_port, be.pid
        )
        oom_check = check_dmesg_oom(baseline_lines=dmesg_baseline.get("lines", []))

        # Quick 2-point regression sanity (true leak slope is measured over steady-state soak)
        fe_heap_series = [
            (
                fe_snap_before["timestamp"],
                fe_snap_before["metrics"]["heap_bytes"].get("used", 0.0),
            ),
            (
                fe_snap_after["timestamp"],
                fe_snap_after["metrics"]["heap_bytes"].get("used", 0.0),
            ),
        ]
        be_rss_series = [
            (
                be_snap_before["timestamp"],
                float(be_snap_before["proc"].get("vm_rss_bytes") or 0),
            ),
            (
                be_snap_after["timestamp"],
                float(be_snap_after["proc"].get("vm_rss_bytes") or 0),
            ),
        ]

        gc_log_summary = fe_snap_after.get("gc_log") or {}
        slo_eval = evaluate_memory_slos(
            gc_summary=gc_log_summary,
            oom_events=oom_check.get("new_oom_events", 0),
            be_jemalloc_frag_ratio=None,  # Smoke runs <1m; steady-state SLO evaluated in soak
            be_untracked_ratio=None,
        )

        report.update(
            {
                "startup_seconds": startup_sec,
                "nodes": {
                    "fe": [
                        {
                            "node_id": n.node_id,
                            "pid": n.pid,
                            "http_port": n.http_port,
                            "query_port": n.query_port,
                            "gc_mode": n.gc_mode,
                            "heap_mb": n.heap_mb,
                            "gc_log": str(n.gc_log_path),
                        }
                        for n in harness.fe_nodes
                    ],
                    "be": [
                        {
                            "node_id": n.node_id,
                            "pid": n.pid,
                            "webserver_port": n.webserver_port,
                            "brpc_port": n.brpc_port,
                            "heartbeat_service_port": n.heartbeat_service_port,
                            "mem_limit": n.mem_limit,
                        }
                        for n in harness.be_nodes
                    ],
                },
                "license_checks": license_checks,
                "sql_smoke": sql_smoke,
                "fe_memory": {
                    "nmt_baseline_ack": "Baseline succeeded" in nmt_baseline_out,
                    "nmt_summary_diff": nmt_diff,
                    "before": fe_snap_before,
                    "after": fe_snap_after,
                    "class_histogram_diff": histo_diff,
                    "heap_series_summary": linear_regression_mb_per_hour(fe_heap_series),
                },
                "be_memory": {
                    "before": be_snap_before,
                    "after": be_snap_after,
                    "rss_series_summary": linear_regression_mb_per_hour(be_rss_series),
                },
                "dmesg_oom": oom_check,
                "memory_slo_smoke": slo_eval,
            }
        )
    finally:
        teardown_result = harness.stop_all()
        stray_fe = find_processes_matching("org.apache.doris.DorisFE")
        stray_be = find_processes_matching("doris_be")
        teardown_result["global_stray_fe_pids"] = [pid for pid, _ in stray_fe]
        teardown_result["global_stray_be_pids"] = [pid for pid, _ in stray_be]
        report["teardown"] = teardown_result
        report["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()

    # Evaluate Step 1 Go/No-Go criteria
    fe_after = report.get("fe_memory", {}).get("after", {})
    be_after = report.get("be_memory", {}).get("after", {})
    nmt_after = report.get("fe_memory", {}).get("nmt_summary_diff", {})
    lic = report.get("license_checks", {})
    sql = report.get("sql_smoke", {})

    gates: List[Dict[str, Any]] = [
        {
            "gate": "fe_boot_and_gc_log_captured",
            "passed": fe_after.get("gc_log") is not None
            and Path(report["nodes"]["fe"][0]["gc_log"]).is_file(),
        },
        {
            "gate": "fe_nmt_baseline_and_diff_ok",
            "passed": bool(report.get("fe_memory", {}).get("nmt_baseline_ack"))
            and nmt_after.get("total_committed_kb") is not None
            and nmt_after.get("off_heap_committed_kb") is not None,
        },
        {
            "gate": "fe_class_histogram_diff_ok",
            "passed": report.get("fe_memory", {})
            .get("class_histogram_diff", {})
            .get("total_after_bytes", 0)
            > 0,
        },
        {
            "gate": "fe_prometheus_heap_and_gc_metrics_ok",
            "passed": fe_after.get("metrics", {}).get("heap_bytes", {}).get("used", 0) > 0
            and len(fe_after.get("metrics", {}).get("gc", {})) > 0,
        },
        {
            "gate": "license_sql_and_http_ok",
            "passed": lic.get("show_license", {}).get("row_count", 0) >= 1
            and bool(lic.get("health_endpoint", {}).get("valid_response"))
            and bool(lic.get("status_endpoint", {}).get("valid_response"))
            and bool(lic.get("capability_endpoint", {}).get("valid_response")),
        },
        {
            "gate": "sql_and_security_smoke_ok",
            "passed": (
                (
                    bool(sql.get("olap_write_ok"))
                    and bool(sql.get("olap_table_probe_ok"))
                    and bool(sql.get("protected_read_ok"))
                    and bool(sql.get("nested_json_escape_ok"))
                )
                if licensed_mode
                else (
                    bool(sql.get("nested_escape_var_toggle_ok"))
                    and bool(sql.get("unlicensed_be_limit_guard_6202_ok"))
                    and sql.get("loop_query_count", 0) == 40
                )
            ),
        },
        {
            "gate": "be_memory_jemalloc_and_memtracker_metrics_ok",
            "passed": (
                be_after.get("metrics", {}).get("jemalloc", {}).get("allocated_bytes") is not None
                and be_after.get("metrics", {}).get("jemalloc", {}).get("resident_bytes") is not None
                and be_after.get("metrics", {})
                .get("mem_tracker", {})
                .get("all_tracked_sum_bytes")
                is not None
            ),
        },
        {
            "gate": "memory_slo_smoke_ok",
            "passed": bool(report.get("memory_slo_smoke", {}).get("passed")),
        },
        {
            "gate": "clean_zero_orphan_teardown",
            "passed": bool(teardown_result.get("clean_teardown"))
            and len(teardown_result.get("global_stray_fe_pids", [])) == 0
            and len(teardown_result.get("global_stray_be_pids", [])) == 0,
        },
    ]
    report["go_no_go_gates"] = gates
    report["passed"] = all(g["passed"] for g in gates)

    report_path = run_dir / "smoke-report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report["report_path"] = str(report_path)
    return report


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="MassDB SQL Backtest / Chaos / Soak / Memory Monitor Runner"
    )
    parser.add_argument(
        "--step",
        choices=("smoke", "boundary", "chaos", "soak", "ab"),
        default="smoke",
        help="Execution step to run (default: smoke)",
    )
    parser.add_argument(
        "--gc",
        choices=("zgc", "g1"),
        default="zgc",
        help="FE garbage collector mode (default: zgc)",
    )
    parser.add_argument(
        "--output-dir",
        default="output",
        help="Path to built FE/BE output directory (default: output)",
    )
    parser.add_argument(
        "--run-dir",
        default=None,
        help="Isolated runtime & report directory (default: .build-records/backtest-runs/<id>)",
    )
    parser.add_argument("--fe-count", type=int, default=1, help="Number of FE nodes (default: 1)")
    parser.add_argument("--be-count", type=int, default=1, help="Number of BE nodes (default: 1)")
    parser.add_argument("--fe-heap-mb", type=int, default=1024, help="FE heap size in MB (default: 1024)")
    parser.add_argument("--be-mem-limit", default="3G", help="BE mem_limit setting (default: 3G)")
    parser.add_argument("--base-port", type=int, default=28100, help="Starting TCP port (default: 28100)")
    parser.add_argument(
        "--license-file",
        default=None,
        help="Optional compact JWS license certificate to import via ADMIN IMPORT LICENSE",
    )
    parser.add_argument(
        "--signed-trust-manifest",
        default=None,
        help="Optional compact JWS trust manifest configured via massdb_license_trust_manifest_signed",
    )
    parser.add_argument(
        "--duration-hours", type=float, default=4.0, help="Soak duration in hours (default: 4.0)"
    )
    parser.add_argument(
        "--warmup-minutes",
        type=float,
        default=None,
        help="Optional warmup exclusion window in minutes for soak (default: 30m for >=3h, 10m for 1h)",
    )
    parser.add_argument(
        "--target-point-rps",
        type=float,
        default=300.0,
        help="Target point-lookup RPS for soak driver (default: 300.0)",
    )
    parser.add_argument(
        "--compare-gc-reports",
        nargs=2,
        metavar=("ZGC_REPORT", "G1_REPORT"),
        default=None,
        help="Generate M05 ZGC vs G1GC side-by-side comparison report from two soak-report.json files",
    )
    parser.add_argument(
        "--upstream-output-dir",
        default=".build-records/upstream-baseline-output",
        help="Path to clean unmodified upstream Doris 4.0.5 output directory for T3.1 A/B (default: .build-records/upstream-baseline-output)",
    )
    parser.add_argument(
        "--aa-pairs",
        type=int,
        default=5,
        help="Number of A/A noise calibration pairs for --step ab (default: 5)",
    )
    parser.add_argument(
        "--ab-pairs",
        type=int,
        default=5,
        help="Number of alternating A/B pairs (AB/BA/...) for --step ab (default: 5)",
    )
    parser.add_argument(
        "--ab-threads",
        type=int,
        default=16,
        help="Concurrent worker threads per workload for --step ab (default: 16)",
    )
    parser.add_argument(
        "--warmup-per-workload-sec",
        type=int,
        default=20,
        help="Warmup seconds per workload in --step ab (default: 20 x 6 = 120s)",
    )
    parser.add_argument(
        "--measure-per-workload-sec",
        type=int,
        default=50,
        help="Timed measurement seconds per workload in --step ab (default: 50 x 6 = 300s)",
    )
    parser.add_argument(
        "--settle-sec",
        type=int,
        default=2,
        help="Untimed settle seconds before each timed slice in --step ab (default: 2)",
    )
    parser.add_argument(
        "--min-samples-per-window",
        type=int,
        default=10000,
        help="Minimum successful query samples required per workload window in --step ab (default: 10000)",
    )
    parser.add_argument(
        "--fe-cpus",
        default="0-7",
        help="CPU core affinity list for FE in --step ab (default: 0-7)",
    )
    parser.add_argument(
        "--be-cpus",
        default="8-23",
        help="CPU core affinity list for BE in --step ab (default: 8-23)",
    )
    parser.add_argument(
        "--driver-cpus",
        default="24-31",
        help="CPU core affinity list for benchmark driver in --step ab (default: 24-31)",
    )
    parser.add_argument(
        "--ab-workloads",
        default=None,
        help="Optional comma-separated subset of workloads for --step ab",
    )
    parser.add_argument(
        "--continue-on-aa-noise",
        action="store_true",
        help="Still execute A/B pairs if A/A noise exceeds strict threshold (aa_noise_calibration.passed stays False)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse already-completed verified arm-record.json files in --run-dir for --step ab",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    repo_root = Path(__file__).resolve().parents[2]
    if not args.run_dir:
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        args.run_dir = str(
            repo_root / ".build-records" / "backtest-runs" / f"{args.step}-{args.gc}-{stamp}"
        )

    if args.compare_gc_reports:
        from soak_suite import build_gc_comparison_report  # noqa: E402

        zgc_p = Path(args.compare_gc_reports[0]).resolve()
        g1_p = Path(args.compare_gc_reports[1]).resolve()
        out_p = Path(args.run_dir).resolve() / "step4-zgc-vs-g1-comparison.json"
        comp = build_gc_comparison_report(zgc_p, g1_p, out_p)
        print(json.dumps(comp, indent=2, ensure_ascii=False))
        return 0 if comp["both_passed"] else 1

    if args.step == "smoke":
        report = run_smoke_step(args, repo_root)
        summary = {
            "step": report["step"],
            "gc_mode": report["gc_mode"],
            "passed": report["passed"],
            "report_path": report["report_path"],
            "gates": report["go_no_go_gates"],
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    if args.step == "boundary":
        from boundary_suite import run_boundary_step  # noqa: E402

        report = run_boundary_step(args, repo_root)
        summary = {
            "step": report["step"],
            "gc_mode": report["gc_mode"],
            "passed": report["passed"],
            "report_path": report["report_path"],
            "passed_count": sum(1 for item in report["matrix"] if item["passed"]),
            "total_count": len(report["matrix"]),
            "clean_zero_orphans": report["teardown_global"]["clean_zero_orphans"],
            "matrix": report["matrix"],
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    if args.step == "chaos":
        from chaos_suite import run_chaos_step  # noqa: E402

        report = run_chaos_step(args, repo_root)
        summary = {
            "step": report["step"],
            "gc_mode": report["gc_mode"],
            "passed": report["passed"],
            "report_path": report["report_path"],
            "passed_count": sum(1 for item in report["matrix"] if item["passed"]),
            "total_count": len(report["matrix"]),
            "clean_zero_orphans": report["teardown_global"]["clean_zero_orphans"],
            "matrix": report["matrix"],
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    if args.step == "soak":
        from soak_suite import run_soak_step  # noqa: E402

        report = run_soak_step(args, repo_root)
        summary = {
            "step": report["step"],
            "gc_mode": report["gc_mode"],
            "duration_hours": report["duration_hours"],
            "passed": report["passed"],
            "report_path": report["report_path"],
            "passed_count": sum(1 for item in report["matrix"] if item["passed"]),
            "total_count": len(report["matrix"]),
            "clean_zero_orphans": report["teardown_global"]["clean_zero_orphans"],
            "matrix": report["matrix"],
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    if args.step == "ab":
        from ab_benchmark_suite import run_ab_step  # noqa: E402

        report = run_ab_step(args, repo_root)
        summary = {
            "step": report["step"],
            "protocol": report["protocol"],
            "passed": report["passed"],
            "report_path": report["report_path"],
            "all_path_proofs_passed": report["all_path_proofs_passed"],
            "all_cpu_pinning_verified": report["all_cpu_pinning_verified"],
            "aa_passed": (
                report["aa_noise_calibration"]["passed"]
                if report.get("aa_noise_calibration") is not None
                else None
            ),
            "ab_passed": (
                report["ab_comparison"]["passed"]
                if report.get("ab_comparison") is not None
                else None
            ),
            "total_elapsed_sec": report["total_elapsed_sec"],
            "teardown_clean": report["teardown_global"]["clean"],
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    print(
        json.dumps(
            {
                "step": args.step,
                "status": "not_implemented_in_step1",
                "message": (
                    f"Step '{args.step}' is scheduled for subsequent staged execution "
                    "(Step 2=boundary, Step 3=chaos, Step 4=soak)."
                ),
            },
            indent=2,
        ),
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
