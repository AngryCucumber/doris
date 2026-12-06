#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""T3.1 single-machine serial alternating A/A noise calibration and A/B benchmark suite.

Compares unmodified upstream Doris 4.0.5 baseline A against candidate MassDB SQL B
under identical CPU core pinning (taskset), JVM/GC settings, BE mem_limit, and
anti-cheat path reachability proofs (LP001 SHORT-CIRCUIT, LP002 ServerPreparedStatement,
LP003 PhysicalSqlCache + Is Cached: Yes, LP004 CacheSourceOperator HitCache: 1 +
Is Cached: No, LP_NESTED_JDBC end-to-end MySQLJdbcExecutor decode, and LP_SEARCH
11-segment inverted-index SEARCH()).
"""

import argparse
import datetime as dt
import json
import math
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from chaos_suite import _find_mysql_jdbc_jar  # noqa: E402
from cluster_harness import (  # noqa: E402
    ClusterHarness,
    FeNodeConfig,
    build_clean_subprocess_env,
    collect_host_limits,
    detect_java_home,
    find_processes_matching,
    http_request,
    mysql_query,
    read_proc_cpus_allowed,
    sha256_file,
    wrap_with_taskset,
)
from ephemeral_trust import EphemeralTrustBundle  # noqa: E402
from memory_monitor import parse_gc_log  # noqa: E402

DEFAULT_WORKLOADS = ("LP001", "LP002", "LP003", "LP004", "LP_NESTED_JDBC", "LP_SEARCH")
BOOTSTRAP_RESAMPLES = 10_000
BOOTSTRAP_SEED = 20261206
CACHE_LAST_VERSION_INTERVAL_SEC = 5


def paired_bootstrap_delta_pct(
    a_values: Sequence[float],
    b_values: Sequence[float],
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> Dict[str, Any]:
    """Compute paired relative % delta (B vs A) and deterministic Bootstrap 95% CI."""
    if len(a_values) != len(b_values) or len(a_values) == 0:
        raise ValueError(f"Expected equal non-empty sequences, got {len(a_values)} vs {len(b_values)}")
    n = len(a_values)
    deltas: List[float] = []
    for a_val, b_val in zip(a_values, b_values):
        if a_val == 0.0:
            deltas.append(0.0 if b_val == 0.0 else float("inf"))
        else:
            deltas.append(((b_val - a_val) / a_val) * 100.0)

    mean_a = sum(a_values) / n
    mean_b = sum(b_values) / n
    mean_delta = sum(deltas) / n

    if n == 1:
        ci_low = mean_delta
        ci_high = mean_delta
    else:
        rng = random.Random(seed)
        boot_means: List[float] = []
        for _ in range(resamples):
            acc = 0.0
            for _ in range(n):
                acc += deltas[rng.randrange(n)]
            boot_means.append(acc / n)
        boot_means.sort()
        low_idx = max(0, min(resamples - 1, int(math.floor(0.025 * resamples))))
        high_idx = max(0, min(resamples - 1, int(math.ceil(0.975 * resamples)) - 1))
        ci_low = boot_means[low_idx]
        ci_high = boot_means[high_idx]

    half_width = (ci_high - ci_low) / 2.0
    max_abs = max(abs(ci_low), abs(ci_high))
    return {
        "pair_count": n,
        "mean_a": round(mean_a, 4),
        "mean_b": round(mean_b, 4),
        "mean_delta_pct": round(mean_delta, 4),
        "ci95_low_pct": round(ci_low, 4),
        "ci95_high_pct": round(ci_high, 4),
        "ci95_half_width_pct": round(half_width, 4),
        "ci95_max_abs_pct": round(max_abs, 4),
        "pair_deltas_pct": [round(d, 4) for d in deltas],
    }


def evaluate_aa_noise_calibration(
    aa_pairs: Sequence[Tuple[Dict[str, Any], Dict[str, Any]]],
    workloads: Sequence[str] = DEFAULT_WORKLOADS,
    qps_cpu_noise_limit_pct: float = 1.0,
    latency_noise_limit_pct: float = 2.0,
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> Dict[str, Any]:
    """Evaluate Section 5.1 A/A noise calibration gate across paired baseline runs."""
    per_workload: Dict[str, Any] = {}
    all_passed = True
    failed_checks: List[str] = []

    metrics_spec = (
        ("qps", qps_cpu_noise_limit_pct),
        ("p50_ms", latency_noise_limit_pct),
        ("p95_ms", latency_noise_limit_pct),
        ("p99_ms", latency_noise_limit_pct),
        ("fe_cpu_cores", qps_cpu_noise_limit_pct),
        ("be_cpu_cores", qps_cpu_noise_limit_pct),
        ("fe_cpu_ms_per_kq", qps_cpu_noise_limit_pct),
        ("be_cpu_ms_per_kq", qps_cpu_noise_limit_pct),
    )
    # Core Section 5.1 noise gates: throughput (qps), CPU (fe/be cpu ms/kq), P95, P99.
    gated_metrics = {
        "qps": qps_cpu_noise_limit_pct,
        "p95_ms": latency_noise_limit_pct,
        "p99_ms": latency_noise_limit_pct,
        "fe_cpu_ms_per_kq": qps_cpu_noise_limit_pct,
        "be_cpu_ms_per_kq": qps_cpu_noise_limit_pct,
    }

    for w_idx, w in enumerate(workloads):
        w_metrics: Dict[str, Any] = {}
        w_passed = True
        for m_idx, (metric_key, limit_pct) in enumerate(metrics_spec):
            vals_1 = [float(p[0]["workloads"][w][metric_key]) for p in aa_pairs]
            vals_2 = [float(p[1]["workloads"][w][metric_key]) for p in aa_pairs]
            stats = paired_bootstrap_delta_pct(
                vals_1, vals_2, resamples=resamples, seed=seed + w_idx * 100 + m_idx
            )
            stats["noise_limit_pct"] = limit_pct
            # Strict gate: full 95% CI must stay within [-limit, +limit].
            within_strict = stats["ci95_max_abs_pct"] <= limit_pct
            within_half_width = stats["ci95_half_width_pct"] <= limit_pct
            stats["within_strict_ci_limit"] = within_strict
            stats["within_half_width_limit"] = within_half_width
            w_metrics[metric_key] = stats
            if metric_key in gated_metrics and not within_strict:
                w_passed = False
                all_passed = False
                failed_checks.append(
                    f"{w}.{metric_key}: CI95=[{stats['ci95_low_pct']:+.2f}%, {stats['ci95_high_pct']:+.2f}%] "
                    f"(max_abs={stats['ci95_max_abs_pct']:.2f}% > {limit_pct:.1f}%)"
                )
        per_workload[w] = {
            "passed": w_passed,
            "metrics": w_metrics,
        }

    return {
        "pair_count": len(aa_pairs),
        "qps_cpu_noise_limit_pct": qps_cpu_noise_limit_pct,
        "latency_noise_limit_pct": latency_noise_limit_pct,
        "passed": all_passed,
        "failed_checks": failed_checks,
        "workloads": per_workload,
    }


def evaluate_ab_comparison(
    ab_pairs: Sequence[Tuple[Dict[str, Any], Dict[str, Any]]],
    workloads: Sequence[str] = DEFAULT_WORKLOADS,
    qps_regression_limit_pct: float = 1.0,
    cpu_increase_limit_pct: float = 2.0,
    latency_regression_limit_pct: float = 2.0,
    min_samples_per_window: int = 10_000,
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED + 10_000,
) -> Dict[str, Any]:
    """Evaluate Section 5.1 A/B paired Bootstrap 95% CI regression gates (B vs A)."""
    per_workload: Dict[str, Any] = {}
    all_passed = True
    failed_gates: List[str] = []
    total_oracle_mismatches = 0
    total_errors = 0

    all_metrics = (
        "qps",
        "mean_ms",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "p999_ms",
        "fe_cpu_cores",
        "be_cpu_cores",
        "fe_cpu_ms_per_kq",
        "be_cpu_ms_per_kq",
    )

    for w_idx, w in enumerate(workloads):
        w_metrics: Dict[str, Any] = {}
        for m_idx, metric_key in enumerate(all_metrics):
            a_vals = [float(pair[0]["workloads"][w][metric_key]) for pair in ab_pairs]
            b_vals = [float(pair[1]["workloads"][w][metric_key]) for pair in ab_pairs]
            w_metrics[metric_key] = paired_bootstrap_delta_pct(
                a_vals, b_vals, resamples=resamples, seed=seed + w_idx * 100 + m_idx
            )

        min_ok_a = min(int(pair[0]["workloads"][w]["ok_count"]) for pair in ab_pairs)
        min_ok_b = min(int(pair[1]["workloads"][w]["ok_count"]) for pair in ab_pairs)
        mismatches_w = sum(
            int(pair[0]["workloads"][w]["oracle_mismatches"])
            + int(pair[1]["workloads"][w]["oracle_mismatches"])
            for pair in ab_pairs
        )
        errors_w = sum(
            int(pair[0]["workloads"][w]["error_count"])
            + int(pair[1]["workloads"][w]["error_count"])
            for pair in ab_pairs
        )
        total_oracle_mismatches += mismatches_w
        total_errors += errors_w

        # Section 5.1 Gates:
        # 1) QPS regression <= 1%: CI95 lower bound >= -1.0%
        qps_ok = w_metrics["qps"]["ci95_low_pct"] >= -qps_regression_limit_pct
        # 2) FE/BE CPU cost per 1k queries increase <= 2%: CI95 upper bound <= +2.0%
        fe_cpu_ok = w_metrics["fe_cpu_ms_per_kq"]["ci95_high_pct"] <= cpu_increase_limit_pct
        be_cpu_ok = w_metrics["be_cpu_ms_per_kq"]["ci95_high_pct"] <= cpu_increase_limit_pct
        # 3) P95 and P99 latency regression <= 2%: CI95 upper bound <= +2.0%
        p95_ok = w_metrics["p95_ms"]["ci95_high_pct"] <= latency_regression_limit_pct
        p99_ok = w_metrics["p99_ms"]["ci95_high_pct"] <= latency_regression_limit_pct
        # 4) Oracle mismatches == 0, query errors == 0, min samples met
        oracle_ok = mismatches_w == 0 and errors_w == 0
        samples_ok = min_ok_a >= min_samples_per_window and min_ok_b >= min_samples_per_window

        gates = {
            "qps_regression_le_1pct": qps_ok,
            "fe_cpu_per_kq_increase_le_2pct": fe_cpu_ok,
            "be_cpu_per_kq_increase_le_2pct": be_cpu_ok,
            "p95_regression_le_2pct": p95_ok,
            "p99_regression_le_2pct": p99_ok,
            "zero_oracle_mismatches_and_errors": oracle_ok,
            "min_samples_per_window_met": samples_ok,
        }
        w_passed = all(gates.values())
        if not w_passed:
            all_passed = False
            for gname, gok in gates.items():
                if not gok:
                    failed_gates.append(f"{w}.{gname}")

        # Significant speedup classification (informational, does not alter pass/fail)
        significant_qps_gain = w_metrics["qps"]["ci95_low_pct"] > 0.0
        significant_p99_gain = w_metrics["p99_ms"]["ci95_high_pct"] < 0.0
        per_workload[w] = {
            "passed": w_passed,
            "gates": gates,
            "min_ok_samples_a": min_ok_a,
            "min_ok_samples_b": min_ok_b,
            "oracle_mismatches": mismatches_w,
            "error_count": errors_w,
            "significant_qps_improvement": significant_qps_gain,
            "significant_p99_improvement": significant_p99_gain,
            "metrics": w_metrics,
        }

    return {
        "pair_count": len(ab_pairs),
        "thresholds": {
            "qps_regression_limit_pct": qps_regression_limit_pct,
            "cpu_increase_limit_pct": cpu_increase_limit_pct,
            "latency_regression_limit_pct": latency_regression_limit_pct,
            "min_samples_per_window": min_samples_per_window,
        },
        "total_oracle_mismatches": total_oracle_mismatches,
        "total_errors": total_errors,
        "passed": all_passed,
        "failed_gates": failed_gates,
        "workloads": per_workload,
    }


def _check_no_stray_doris_processes() -> Dict[str, Any]:
    fe_pids = [pid for pid, _ in find_processes_matching("org.apache.doris.DorisFE")]
    be_pids = [pid for pid, _ in find_processes_matching("doris_be")]
    return {
        "stray_fe_pids": fe_pids,
        "stray_be_pids": be_pids,
        "clean": len(fe_pids) == 0 and len(be_pids) == 0,
    }


def _compile_ab_driver(
    repo_root: Path,
    candidate_output_dir: Path,
    build_dir: Path,
    java_home: str,
) -> Path:
    """Compile AbBenchmarkDriver.java once against standard ColumnType + MySQL JDBC."""
    classes_dir = build_dir / "ab_driver_classes"
    classes_dir.mkdir(parents=True, exist_ok=True)
    src = repo_root / "tools" / "backtest" / "AbBenchmarkDriver.java"
    mysql_jar = _find_mysql_jdbc_jar()
    ext_root = candidate_output_dir / "be" / "lib" / "java_extensions"
    cp_entries = [
        str(mysql_jar),
        str(ext_root / "jdbc-scanner" / "*"),
        str(ext_root / "preload-extensions" / "*"),
        str(ext_root / "java-udf" / "*"),
    ]
    javac = str(Path(java_home) / "bin" / "javac")
    proc = subprocess.run(
        [javac, "-cp", ":".join(cp_entries), "-d", str(classes_dir), str(src)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=build_clean_subprocess_env(java_home),
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to compile AbBenchmarkDriver.java (rc={proc.returncode}):\n"
            f"{proc.stderr or proc.stdout}"
        )
    return classes_dir


def _build_driver_classpath(classes_dir: Path, release_output_dir: Path) -> str:
    """Build runtime classpath loading the target release's own jdbc-scanner JAR."""
    mysql_jar = _find_mysql_jdbc_jar()
    ext_root = release_output_dir / "be" / "lib" / "java_extensions"
    entries = [
        str(classes_dir),
        str(mysql_jar),
        str(ext_root / "jdbc-scanner" / "*"),
        str(ext_root / "preload-extensions" / "*"),
        str(ext_root / "java-udf" / "*"),
    ]
    return ":".join(entries)


def _seed_ab_tables(master: FeNodeConfig, db: str = "ab_bench_db") -> Dict[str, Any]:
    """Create and deterministically seed identical T3.1 benchmark tables on an arm."""
    t0 = time.monotonic()
    mysql_query(master.host, master.query_port, f"CREATE DATABASE IF NOT EXISTS {db}", timeout=20.0)
    for tbl in ("t_point_sc", "t_cache", "t_nested", "t_nested_ctrl", "t_search"):
        mysql_query(master.host, master.query_port, f"DROP TABLE IF EXISTS {db}.{tbl}", timeout=20.0)

    # 1. t_point_sc: LP001/LP002 short-circuit row-store table (100,000 rows)
    mysql_query(
        master.host,
        master.query_port,
        f"""
        CREATE TABLE {db}.t_point_sc (
            k INT NOT NULL,
            v BIGINT NOT NULL,
            payload VARCHAR(64) NOT NULL
        ) UNIQUE KEY(k)
        DISTRIBUTED BY HASH(k) BUCKETS 8
        PROPERTIES (
            "replication_num" = "1",
            "enable_unique_key_merge_on_write" = "true",
            "store_row_column" = "true",
            "light_schema_change" = "true"
        )
        """,
        timeout=30.0,
    )
    mysql_query(
        master.host,
        master.query_port,
        f"""
        INSERT INTO {db}.t_point_sc
        SELECT
            CAST(number + 1 AS INT),
            CAST((number + 1) * 7 AS BIGINT),
            concat('row_', CAST(number + 1 AS STRING))
        FROM numbers("number" = "100000")
        """,
        timeout=60.0,
    )

    # 2. t_cache: LP003 (FE SQL Cache) & LP004 (BE Query Cache), 100,000 rows, 1024 groups
    mysql_query(
        master.host,
        master.query_port,
        f"""
        CREATE TABLE {db}.t_cache (
            k INT NOT NULL,
            grp INT NOT NULL,
            v BIGINT NOT NULL
        ) DUPLICATE KEY(k)
        DISTRIBUTED BY HASH(k) BUCKETS 8
        PROPERTIES (
            "replication_num" = "1"
        )
        """,
        timeout=30.0,
    )
    mysql_query(
        master.host,
        master.query_port,
        f"""
        INSERT INTO {db}.t_cache
        SELECT
            CAST(number + 1 AS INT),
            CAST(number % 1024 AS INT),
            CAST(number + 1 AS BIGINT)
        FROM numbers("number" = "100000")
        """,
        timeout=60.0,
    )

    # 3. t_nested: LP_NESTED_JDBC apples-to-apples nested ARRAY<ARRAY<STRING>> (200 rows)
    mysql_query(
        master.host,
        master.query_port,
        f"""
        CREATE TABLE {db}.t_nested (
            id INT NOT NULL,
            arr ARRAY<ARRAY<STRING>> NULL
        ) UNIQUE KEY(id)
        DISTRIBUTED BY HASH(id) BUCKETS 4
        PROPERTIES (
            "replication_num" = "1"
        )
        """,
        timeout=30.0,
    )
    mysql_query(
        master.host,
        master.query_port,
        f"""
        INSERT INTO {db}.t_nested
        SELECT
            id,
            array(
                array(concat('r', id, '_a0'), concat('r', id, '_a1'), concat('r', id, '_a2'), concat('r', id, '_a3')),
                array(concat('r', id, '_b0'), concat('r', id, '_b1'), concat('r', id, '_b2'), concat('r', id, '_b3')),
                array(concat('r', id, '_c0'), concat('r', id, '_c1'), concat('r', id, '_c2'), concat('r', id, '_c3')),
                array(concat('中文_', id), concat('tag_', id), concat('ok_', id), concat('end_', id))
            )
        FROM (
            SELECT CAST(number + 1 AS INT) AS id
            FROM numbers("number" = "200")
        ) t
        """,
        timeout=60.0,
    )

    # 4. t_nested_ctrl: Proof-only control-char RFC 8259 correctness probe (1 row)
    mysql_query(
        master.host,
        master.query_port,
        f"""
        CREATE TABLE {db}.t_nested_ctrl (
            id INT NOT NULL,
            arr ARRAY<ARRAY<STRING>> NULL
        ) UNIQUE KEY(id)
        DISTRIBUTED BY HASH(id) BUCKETS 1
        PROPERTIES ("replication_num" = "1")
        """,
        timeout=30.0,
    )
    mysql_query(
        master.host,
        master.query_port,
        f"""
        INSERT INTO {db}.t_nested_ctrl VALUES (
            1,
            array(
                array('hello "world"', 'slash\\\\path', concat('line1\\nline2\\ttab', char(1), 'ctrl')),
                array('中文测试', '', NULL, 'null')
            )
        )
        """,
        timeout=30.0,
    )

    # 5. t_search: 11 distinct rowsets/segments with inverted indexes (2,200 rows)
    mysql_query(
        master.host,
        master.query_port,
        f"""
        CREATE TABLE {db}.t_search (
            id INT NOT NULL,
            a STRING NULL,
            b STRING NULL,
            c STRING NULL,
            INDEX idx_a (a) USING INVERTED PROPERTIES("parser" = "english"),
            INDEX idx_b (b) USING INVERTED PROPERTIES("parser" = "english"),
            INDEX idx_c (c) USING INVERTED PROPERTIES("parser" = "english")
        ) DUPLICATE KEY(id)
        DISTRIBUTED BY HASH(id) BUCKETS 2
        PROPERTIES (
            "replication_num" = "1",
            "disable_auto_compaction" = "true"
        )
        """,
        timeout=30.0,
    )
    search_batches = [
        # 2 segments: a=apple, b=banana (400 rows)
        (0, "'apple'", "'banana'", "'red'"),
        (200, "'apple'", "'banana'", "'red'"),
        # 2 segments: a=apple, b=NULL (400 rows)
        (400, "'apple'", "NULL", "'blue'"),
        (600, "'apple'", "NULL", "'blue'"),
        # 2 segments: a=NULL, b=banana (400 rows)
        (800, "NULL", "'banana'", "'red'"),
        (1000, "NULL", "'banana'", "'red'"),
        # 2 segments: a=NULL, b=NULL (400 rows)
        (1200, "NULL", "NULL", "NULL"),
        (1400, "NULL", "NULL", "NULL"),
        # 2 segments: a=grape, b=pear (400 rows)
        (1600, "'grape'", "'pear'", "'green'"),
        (1800, "'grape'", "'pear'", "'green'"),
        # 1 segment: a=apple, b=orange (200 rows -> exact SQL 3VL Oracle for a:apple AND NOT b:banana)
        (2000, "'apple'", "'orange'", "'green'"),
    ]
    for base_id, a_expr, b_expr, c_expr in search_batches:
        mysql_query(
            master.host,
            master.query_port,
            f"""
            INSERT INTO {db}.t_search
            SELECT
                CAST(number + {base_id} + 1 AS INT),
                {a_expr},
                {b_expr},
                {c_expr}
            FROM numbers("number" = "200")
            """,
            timeout=30.0,
        )

    seed_elapsed = time.monotonic() - t0
    return {
        "seed_elapsed_sec": round(seed_elapsed, 2),
        "tables": ["t_point_sc", "t_cache", "t_nested", "t_nested_ctrl", "t_search"],
    }


def _run_java_driver(
    java_home: str,
    classpath: str,
    driver_cpus: Optional[str],
    work_dir: Path,
    driver_args: Sequence[str],
    timeout_sec: float,
) -> Dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    java_bin = str(Path(java_home) / "bin" / "java")
    cmd = [
        java_bin,
        "-Xms512m",
        "-Xmx1024m",
        "-Dfile.encoding=UTF-8",
        f"-DlogPath={work_dir}",
        "--add-opens=java.base/java.lang=ALL-UNNAMED",
        "-cp",
        classpath,
        "org.apache.doris.jdbc.AbBenchmarkDriver",
        *driver_args,
    ]
    cmd = wrap_with_taskset(cmd, driver_cpus)
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(work_dir),
        env=build_clean_subprocess_env(java_home),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    elapsed = time.monotonic() - t0
    if proc.returncode != 0:
        raise RuntimeError(
            f"AbBenchmarkDriver failed (rc={proc.returncode}, elapsed={elapsed:.1f}s):\n"
            f"stdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-2000:]}"
        )
    return {
        "elapsed_sec": round(elapsed, 2),
        "stdout_tail": proc.stdout[-500:].strip(),
        "stderr_tail": proc.stderr[-500:].strip(),
    }


def _collect_release_provenance(release_label: str, output_dir: Path, git_commit: Optional[str]) -> Dict[str, Any]:
    tracked = {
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
    for key, path in tracked.items():
        if path.is_file():
            artifacts[key] = {
                "path": str(path.resolve()),
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        else:
            artifacts[key] = {"path": str(path), "missing": True}
    return {
        "release_label": release_label,
        "git_commit": git_commit,
        "output_dir": str(output_dir.resolve()),
        "artifacts": artifacts,
    }


def run_single_arm(
    *,
    arm_id: str,
    variant: str,
    release_output_dir: Path,
    run_dir: Path,
    classes_dir: Path,
    java_home: str,
    gc_mode: str,
    fe_heap_mb: int,
    be_mem_limit: str,
    base_port: int,
    fe_cpus: Optional[str],
    be_cpus: Optional[str],
    driver_cpus: Optional[str],
    threads: int,
    warmup_per_workload_sec: int,
    measure_per_workload_sec: int,
    settle_sec: int,
    workloads: Sequence[str],
    fe_jar_override: Optional[Path] = None,
    trust_bundle: Optional[EphemeralTrustBundle] = None,
    license_sequence: int = 1,
    keep_runtime_dir: bool = False,
) -> Dict[str, Any]:
    """Execute one completely isolated serial arm (boot -> seed -> proof -> warmup -> measure -> teardown)."""
    pre_check = _check_no_stray_doris_processes()
    if not pre_check["clean"]:
        raise RuntimeError(f"Refusing to start arm {arm_id}: stray Doris processes exist: {pre_check}")

    arm_runtime_dir = run_dir / "arms" / arm_id
    arm_result_dir = run_dir / "results" / arm_id
    arm_driver_dir = arm_result_dir / "driver"
    arm_result_dir.mkdir(parents=True, exist_ok=True)
    arm_driver_dir.mkdir(parents=True, exist_ok=True)

    enable_nested_escape = variant == "B"
    expected_decoder = (
        "massdb_streaming_decodeArrayText" if variant == "B" else "upstream_gson_convertArray"
    )

    fe_extra_conf = {
        "cache_enable_sql_mode": "true",
        "cache_enable_partition_mode": "true",
        "cache_last_version_interval_second": str(CACHE_LAST_VERSION_INTERVAL_SEC),
    }

    harness = ClusterHarness(
        output_dir=release_output_dir,
        run_dir=arm_runtime_dir,
        fe_count=1,
        be_count=1,
        gc_mode=gc_mode,
        fe_heap_mb=fe_heap_mb,
        be_mem_limit=be_mem_limit,
        be_jvm_heap_mb=512,
        enable_jemalloc_prof=False,
        base_port=base_port,
        java_home=java_home,
        fe_extra_conf=fe_extra_conf,
        fe_jar_override=fe_jar_override,
        use_netns=False,
        fe_cpu_affinity=fe_cpus,
        be_cpu_affinity=be_cpus,
        enable_nmt=False,
    )

    arm_started_iso = dt.datetime.now().isoformat(timespec="seconds")
    arm_t0 = time.monotonic()
    fe_cpus_actual: Optional[str] = None
    be_cpus_actual: Optional[str] = None
    seed_info: Dict[str, Any] = {}
    proof_data: Dict[str, Any] = {}
    bench_data: Dict[str, Any] = {}
    fe_gc_summary: Dict[str, Any] = {}
    teardown_info: Dict[str, Any] = {}

    try:
        if variant == "B" and trust_bundle is not None:
            harness.stage_nodes()
            fe = harness.fe_nodes[0]
            be = harness.be_nodes[0]
            harness.start_fe(fe, use_helper=False)
            lic_resp = http_request(
                f"http://{fe.host}:{fe.http_port}/api/license",
                basic_auth=("root", ""),
                timeout=15.0,
            )
            if lic_resp.status != 200:
                raise RuntimeError(
                    f"GET /api/license failed on {arm_id}: status={lic_resp.status} body={lic_resp.body[:200]}"
                )
            deployment_id = lic_resp.json()["deployment_id"]
            _cert_str, cert_path = trust_bundle.sign_license(
                deployment_id=deployment_id,
                sequence=license_sequence,
                max_fe_nodes=1,
                max_be_nodes=1,
                expires_at=int(time.time()) + 30 * 86400,
                license_id=f"ab-bench-{arm_id}",
            )
            harness.import_license_file(fe, cert_path)
            harness.start_be(be)
            harness.register_and_wait_be(fe, be)
        else:
            harness.start_all(register_backends=True, license_file=None)
            fe = harness.fe_nodes[0]
            be = harness.be_nodes[0]
        assert fe.pid is not None and be.pid is not None
        fe_cpus_actual = read_proc_cpus_allowed(fe.pid)
        be_cpus_actual = read_proc_cpus_allowed(be.pid)

        # Seed identical datasets and wait past cache_last_version_interval_second for LP003.
        seed_info = _seed_ab_tables(fe, db="ab_bench_db")
        time.sleep(CACHE_LAST_VERSION_INTERVAL_SEC + 3.0)

        classpath = _build_driver_classpath(classes_dir, release_output_dir)
        clk_tck = os.sysconf("SC_CLK_TCK")

        # Anti-cheat execution path proof
        proof_json_path = arm_result_dir / "path-proof.json"
        proof_art_dir = arm_result_dir / "proof-artifacts"
        _run_java_driver(
            java_home=java_home,
            classpath=classpath,
            driver_cpus=driver_cpus,
            work_dir=arm_driver_dir,
            driver_args=[
                "--mode", "proof",
                "--arm-label", arm_id,
                "--fe-host", fe.host,
                "--fe-port", str(fe.query_port),
                "--fe-http-port", str(fe.http_port),
                "--db", "ab_bench_db",
                "--enable-nested-escape", "true" if enable_nested_escape else "false",
                "--out-json", str(proof_json_path),
                "--artifacts-dir", str(proof_art_dir),
            ],
            timeout_sec=120.0,
        )
        proof_data = json.loads(proof_json_path.read_text(encoding="utf-8"))
        if not proof_data.get("all_passed"):
            raise RuntimeError(f"Arm {arm_id} failed anti-cheat path proof: {json.dumps(proof_data)}")
        if proof_data.get("decoder_impl") != expected_decoder:
            raise RuntimeError(
                f"Arm {arm_id} loaded wrong MySQLJdbcExecutor implementation: "
                f"expected={expected_decoder}, got={proof_data.get('decoder_impl')}"
            )

        # Timed warmup + measurement slices
        bench_json_path = arm_result_dir / "benchmark.json"
        expected_run_sec = len(workloads) * (warmup_per_workload_sec + measure_per_workload_sec + settle_sec)
        _run_java_driver(
            java_home=java_home,
            classpath=classpath,
            driver_cpus=driver_cpus,
            work_dir=arm_driver_dir,
            driver_args=[
                "--mode", "run",
                "--arm-label", arm_id,
                "--fe-host", fe.host,
                "--fe-port", str(fe.query_port),
                "--fe-http-port", str(fe.http_port),
                "--db", "ab_bench_db",
                "--threads", str(threads),
                "--warmup-per-workload-sec", str(warmup_per_workload_sec),
                "--measure-per-workload-sec", str(measure_per_workload_sec),
                "--settle-sec", str(settle_sec),
                "--fe-pid", str(fe.pid),
                "--be-pid", str(be.pid),
                "--clk-tck", str(clk_tck),
                "--enable-nested-escape", "true" if enable_nested_escape else "false",
                "--workloads", ",".join(workloads),
                "--out-json", str(bench_json_path),
            ],
            timeout_sec=max(300.0, expected_run_sec + 300.0),
        )
        bench_data = json.loads(bench_json_path.read_text(encoding="utf-8"))

        if fe.gc_log_path.is_file():
            fe_gc_summary = parse_gc_log(fe.gc_log_path.read_text(encoding="utf-8", errors="replace"))
    finally:
        teardown_info = harness.stop_all(grace_seconds=20.0)
        post_check = _check_no_stray_doris_processes()
        teardown_info["global_post_check"] = post_check
        if not keep_runtime_dir and arm_runtime_dir.exists():
            shutil.rmtree(arm_runtime_dir, ignore_errors=True)

    if not teardown_info.get("clean_teardown") or not teardown_info["global_post_check"]["clean"]:
        raise RuntimeError(f"Arm {arm_id} left stray processes after teardown: {teardown_info}")

    arm_record = {
        "arm_id": arm_id,
        "variant": variant,
        "started_at": arm_started_iso,
        "elapsed_sec": round(time.monotonic() - arm_t0, 2),
        "cpu_pinning": {
            "fe_requested": fe_cpus,
            "fe_actual": fe_cpus_actual,
            "be_requested": be_cpus,
            "be_actual": be_cpus_actual,
            "driver_requested": driver_cpus,
            "fe_match": (fe_cpus is None or fe_cpus_actual == fe_cpus),
            "be_match": (be_cpus is None or be_cpus_actual == be_cpus),
        },
        "seed_info": seed_info,
        "path_proof": proof_data,
        "benchmark": bench_data,
        "fe_gc_summary": fe_gc_summary,
        "teardown": teardown_info,
    }
    (arm_result_dir / "arm-record.json").write_text(
        json.dumps(arm_record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return arm_record


def run_ab_step(args: argparse.Namespace, repo_root: Path) -> Dict[str, Any]:
    """Orchestrate full T3.1 serial alternating A/A noise calibration + A/B comparison."""
    candidate_output_dir = (repo_root / args.output_dir).resolve()
    upstream_output_dir = (repo_root / args.upstream_output_dir).resolve()
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    java_home = detect_java_home()

    if not (upstream_output_dir / "fe" / "lib" / "doris-fe.jar").is_file():
        raise FileNotFoundError(
            f"Upstream baseline A FE package missing at {upstream_output_dir / 'fe' / 'lib' / 'doris-fe.jar'}"
        )
    if not (upstream_output_dir / "be" / "lib" / "doris_be").is_file():
        raise FileNotFoundError(
            f"Upstream baseline A BE binary missing at {upstream_output_dir / 'be' / 'lib' / 'doris_be'}"
        )

    cand_fe_jar_path = candidate_output_dir / "fe" / "lib" / "doris-fe.jar"
    cand_fe_jar_sha_before = sha256_file(cand_fe_jar_path)

    try:
        cand_commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(repo_root), text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:  # noqa: BLE001
        cand_commit = None

    workloads = tuple(
        w.strip() for w in args.ab_workloads.split(",") if w.strip()
    ) if getattr(args, "ab_workloads", None) else DEFAULT_WORKLOADS

    classes_dir = _compile_ab_driver(
        repo_root=repo_root,
        candidate_output_dir=candidate_output_dir,
        build_dir=run_dir / "build",
        java_home=java_home,
    )

    # Build run-local ephemeral Ed25519 trust bundle for Candidate B (zero repo mutation).
    resume_mode = bool(getattr(args, "resume", False))
    trust_bundle: Optional[EphemeralTrustBundle] = None
    b_fe_jar: Optional[Path] = None
    if args.ab_pairs > 0:
        trust_work_dir = run_dir / "ephemeral_trust"
        if resume_mode and trust_work_dir.exists():
            shutil.rmtree(trust_work_dir, ignore_errors=True)
        trust_bundle = EphemeralTrustBundle(
            repo_root=repo_root,
            output_dir=candidate_output_dir,
            work_dir=trust_work_dir,
            java_home=java_home,
        )
        b_fe_jar = trust_bundle.build(enable_drill_clock_offset=False)

    def _try_load_completed_arm(arm_id: str, expected_variant: str) -> Optional[Dict[str, Any]]:
        if not resume_mode:
            return None
        rec_path = run_dir / "results" / arm_id / "arm-record.json"
        if not rec_path.is_file():
            return None
        rec = json.loads(rec_path.read_text(encoding="utf-8"))
        if (
            rec.get("arm_id") == arm_id
            and rec.get("variant") == expected_variant
            and rec.get("path_proof", {}).get("all_passed") is True
            and rec.get("teardown", {}).get("clean_teardown") is True
            and all(w in rec.get("benchmark", {}).get("workloads", {}) for w in workloads)
        ):
            return rec
        return None

    aa_records: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    ab_records: List[Tuple[Dict[str, Any], Dict[str, Any], str]] = []
    progress_path = run_dir / "ab-progress.json"

    def _save_progress(phase: str, detail: str) -> None:
        progress_path.write_text(
            json.dumps(
                {
                    "updated_at": dt.datetime.now().isoformat(timespec="seconds"),
                    "phase": phase,
                    "detail": detail,
                    "aa_pairs_completed": len(aa_records),
                    "aa_pairs_target": args.aa_pairs,
                    "ab_pairs_completed": len(ab_records),
                    "ab_pairs_target": args.ab_pairs,
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )

    started_iso = dt.datetime.now().isoformat(timespec="seconds")
    suite_t0 = time.monotonic()

    try:
        # Phase 1: A/A noise calibration on clean unmodified Upstream Baseline A
        for p in range(1, args.aa_pairs + 1):
            a1_id = f"aa_p{p}_a1"
            a1 = _try_load_completed_arm(a1_id, "A")
            if a1 is None:
                _save_progress("AA", f"Running A/A pair {p}/{args.aa_pairs} arm 1")
                a1 = run_single_arm(
                    arm_id=a1_id,
                    variant="A",
                    release_output_dir=upstream_output_dir,
                    run_dir=run_dir,
                    classes_dir=classes_dir,
                    java_home=java_home,
                    gc_mode=args.gc,
                    fe_heap_mb=args.fe_heap_mb,
                    be_mem_limit=args.be_mem_limit,
                    base_port=args.base_port,
                    fe_cpus=args.fe_cpus,
                    be_cpus=args.be_cpus,
                    driver_cpus=args.driver_cpus,
                    threads=args.ab_threads,
                    warmup_per_workload_sec=args.warmup_per_workload_sec,
                    measure_per_workload_sec=args.measure_per_workload_sec,
                    settle_sec=args.settle_sec,
                    workloads=workloads,
                )
                time.sleep(3.0)

            a2_id = f"aa_p{p}_a2"
            a2 = _try_load_completed_arm(a2_id, "A")
            if a2 is None:
                _save_progress("AA", f"Running A/A pair {p}/{args.aa_pairs} arm 2")
                a2 = run_single_arm(
                    arm_id=a2_id,
                    variant="A",
                    release_output_dir=upstream_output_dir,
                    run_dir=run_dir,
                    classes_dir=classes_dir,
                    java_home=java_home,
                    gc_mode=args.gc,
                    fe_heap_mb=args.fe_heap_mb,
                    be_mem_limit=args.be_mem_limit,
                    base_port=args.base_port,
                    fe_cpus=args.fe_cpus,
                    be_cpus=args.be_cpus,
                    driver_cpus=args.driver_cpus,
                    threads=args.ab_threads,
                    warmup_per_workload_sec=args.warmup_per_workload_sec,
                    measure_per_workload_sec=args.measure_per_workload_sec,
                    settle_sec=args.settle_sec,
                    workloads=workloads,
                )
                time.sleep(3.0)
            aa_records.append((a1, a2))

        aa_eval: Optional[Dict[str, Any]] = None
        if aa_records:
            aa_eval = evaluate_aa_noise_calibration(
                [(pair[0]["benchmark"], pair[1]["benchmark"]) for pair in aa_records],
                workloads=workloads,
            )

        # Phase 2: Alternating A/B pairs (AB, BA, AB, BA, AB...)
        ab_skipped_due_to_aa = False
        b_license_seq = 0
        if args.ab_pairs > 0:
            if aa_eval is not None and not aa_eval["passed"] and not args.continue_on_aa_noise:
                ab_skipped_due_to_aa = True
            else:
                for p in range(1, args.ab_pairs + 1):
                    order = "AB" if (p % 2 == 1) else "BA"
                    first_var, second_var = ("A", "B") if order == "AB" else ("B", "A")
                    pair_map: Dict[str, Dict[str, Any]] = {}
                    for slot, var in ((1, first_var), (2, second_var)):
                        arm_id = f"ab_p{p}_{order.lower()}_{slot}_{var.lower()}"
                        if var == "B":
                            b_license_seq += 1
                        rec = _try_load_completed_arm(arm_id, var)
                        if rec is None:
                            _save_progress("AB", f"Running A/B pair {p}/{args.ab_pairs} ({order}) slot {slot}={var}")
                            rec = run_single_arm(
                                arm_id=arm_id,
                                variant=var,
                                release_output_dir=(
                                    candidate_output_dir if var == "B" else upstream_output_dir
                                ),
                                run_dir=run_dir,
                                classes_dir=classes_dir,
                                java_home=java_home,
                                gc_mode=args.gc,
                                fe_heap_mb=args.fe_heap_mb,
                                be_mem_limit=args.be_mem_limit,
                                base_port=args.base_port,
                                fe_cpus=args.fe_cpus,
                                be_cpus=args.be_cpus,
                                driver_cpus=args.driver_cpus,
                                threads=args.ab_threads,
                                warmup_per_workload_sec=args.warmup_per_workload_sec,
                                measure_per_workload_sec=args.measure_per_workload_sec,
                                settle_sec=args.settle_sec,
                                workloads=workloads,
                                fe_jar_override=(b_fe_jar if var == "B" else None),
                                trust_bundle=(trust_bundle if var == "B" else None),
                                license_sequence=(b_license_seq if var == "B" else 1),
                            )
                            time.sleep(3.0)
                        pair_map[var] = rec
                    ab_records.append((pair_map["A"], pair_map["B"], order))

        ab_eval: Optional[Dict[str, Any]] = None
        if ab_records:
            ab_eval = evaluate_ab_comparison(
                [(p[0]["benchmark"], p[1]["benchmark"]) for p in ab_records],
                workloads=workloads,
                min_samples_per_window=args.min_samples_per_window,
            )
    finally:
        if trust_bundle is not None:
            trust_bundle.cleanup_private_keys()

    cand_fe_jar_sha_after = sha256_file(cand_fe_jar_path)
    final_proc_check = _check_no_stray_doris_processes()

    all_arms: List[Dict[str, Any]] = []
    for a1, a2 in aa_records:
        all_arms.extend([a1, a2])
    for a_rec, b_rec, _order in ab_records:
        all_arms.extend([a_rec, b_rec])

    all_path_proofs_ok = all(bool(arm["path_proof"].get("all_passed")) for arm in all_arms)
    all_cpu_pinning_ok = all(
        bool(arm["cpu_pinning"]["fe_match"]) and bool(arm["cpu_pinning"]["be_match"])
        for arm in all_arms
    )

    # Aggregate correctness diagnostic comparison (LP_NESTED_JDBC ctrl-char & LP_SEARCH 3VL NOT+NULL)
    a_arms = [arm for arm in all_arms if arm["variant"] == "A"]
    b_arms = [arm for arm in all_arms if arm["variant"] == "B"]
    correctness_diagnostics = {
        "upstream_A_ctrl_char_nested_ok": (
            all(arm["path_proof"]["LP_NESTED_JDBC"]["ctrl_char_oracle_ok"] for arm in a_arms)
            if a_arms
            else None
        ),
        "candidate_B_ctrl_char_nested_ok": (
            all(arm["path_proof"]["LP_NESTED_JDBC"]["ctrl_char_oracle_ok"] for arm in b_arms)
            if b_arms
            else None
        ),
        "upstream_A_search_3vl_not_null_counts": (
            sorted({arm["path_proof"]["LP_SEARCH"]["not_null_search_count"] for arm in a_arms})
            if a_arms
            else []
        ),
        "candidate_B_search_3vl_not_null_counts": (
            sorted({arm["path_proof"]["LP_SEARCH"]["not_null_search_count"] for arm in b_arms})
            if b_arms
            else []
        ),
        "expected_search_3vl_not_null_sql_oracle": 200,
    }

    overall_passed = (
        all_path_proofs_ok
        and all_cpu_pinning_ok
        and (aa_eval is None or bool(aa_eval["passed"]))
        and (ab_eval is not None and bool(ab_eval["passed"]))
        and cand_fe_jar_sha_before == cand_fe_jar_sha_after
        and final_proc_check["clean"]
    )

    report = {
        "step": "ab",
        "protocol": "T3.1-single-machine-serial-alternating",
        "started_at": started_iso,
        "finished_at": dt.datetime.now().isoformat(timespec="seconds"),
        "total_elapsed_sec": round(time.monotonic() - suite_t0, 2),
        "host_limits": collect_host_limits(),
        "config": {
            "gc_mode": args.gc,
            "fe_heap_mb": args.fe_heap_mb,
            "be_mem_limit": args.be_mem_limit,
            "fe_cpus": args.fe_cpus,
            "be_cpus": args.be_cpus,
            "driver_cpus": args.driver_cpus,
            "threads": args.ab_threads,
            "warmup_per_workload_sec": args.warmup_per_workload_sec,
            "measure_per_workload_sec": args.measure_per_workload_sec,
            "settle_sec": args.settle_sec,
            "total_warmup_sec_per_arm": len(workloads) * args.warmup_per_workload_sec,
            "total_measure_sec_per_arm": len(workloads) * args.measure_per_workload_sec,
            "min_samples_per_window": args.min_samples_per_window,
            "aa_pairs": args.aa_pairs,
            "ab_pairs": args.ab_pairs,
            "workloads": list(workloads),
            "cache_last_version_interval_second": CACHE_LAST_VERSION_INTERVAL_SEC,
            "single_machine_scope_note": (
                "1FE+1BE serial alternating benchmark with taskset CPU core isolation "
                "(LP001, LP002, LP003, LP004, LP_NESTED_JDBC, LP_SEARCH). "
                "Multi-BE fanout (LP009, 3FE+4BE) requires a multi-node cluster and is not substituted."
            ),
        },
        "provenance": {
            "baseline_A": _collect_release_provenance(
                "upstream_doris_4.0.5_rc01",
                upstream_output_dir,
                "59de8c4c524008e8ab2e43b79312f716a3a423a8",
            ),
            "candidate_B": _collect_release_provenance(
                "massdb_sql_candidate",
                candidate_output_dir,
                cand_commit,
            ),
            "candidate_doris_fe_jar_untouched": cand_fe_jar_sha_before == cand_fe_jar_sha_after,
            "ephemeral_private_keys_cleaned": (
                True
                if trust_bundle is None
                else len(list((run_dir / "ephemeral_trust" / "keys").glob("*.priv.pem"))) == 0
            ),
        },
        "all_path_proofs_passed": all_path_proofs_ok,
        "all_cpu_pinning_verified": all_cpu_pinning_ok,
        "correctness_diagnostics": correctness_diagnostics,
        "aa_noise_calibration": aa_eval,
        "ab_skipped_due_to_aa_noise": ab_skipped_due_to_aa,
        "ab_comparison": ab_eval,
        "ab_pair_orders": [p[2] for p in ab_records],
        "teardown_global": final_proc_check,
        "passed": overall_passed,
        "aa_arms_summary": [
            {
                "pair": idx + 1,
                "a1_id": p[0]["arm_id"],
                "a2_id": p[1]["arm_id"],
                "a1_elapsed_sec": p[0]["elapsed_sec"],
                "a2_elapsed_sec": p[1]["elapsed_sec"],
            }
            for idx, p in enumerate(aa_records)
        ],
        "ab_arms_summary": [
            {
                "pair": idx + 1,
                "order": p[2],
                "a_id": p[0]["arm_id"],
                "b_id": p[1]["arm_id"],
                "a_elapsed_sec": p[0]["elapsed_sec"],
                "b_elapsed_sec": p[1]["elapsed_sec"],
            }
            for idx, p in enumerate(ab_records)
        ],
    }

    report_path = run_dir / "ab-report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _save_progress("DONE", f"passed={overall_passed}")
    report["report_path"] = str(report_path)
    return report
