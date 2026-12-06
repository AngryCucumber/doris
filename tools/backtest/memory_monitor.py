#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""FE/BE memory, GC, NMT, class histogram, jemalloc, and SLO monitor."""

import math
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from cluster_harness import http_request


PROM_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|[Nn][Aa][Nn]|[+-]?[Ii][Nn][Ff])(?:\s+\d+)?$"
)
PROM_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')

HISTO_LINE_RE = re.compile(
    r"^\s*\d+:\s+(\d+)\s+(\d+)\s+(\S+)(?:\s+\(.*\))?\s*$"
)
NMT_TOTAL_RE = re.compile(
    r"Total:\s+reserved=(\d+)KB(?:\s+\(?([+-]\d+)KB\)?)?,\s+committed=(\d+)KB(?:\s+\(?([+-]\d+)KB\)?)?"
)
NMT_SECTION_RE = re.compile(
    r"^-\s+([A-Za-z0-9 _/-]+?)\s+\(reserved=(\d+)KB(?:\s+\(?([+-]\d+)KB\)?)?,\s+committed=(\d+)KB(?:\s+\(?([+-]\d+)KB\)?)?"
)
ZGC_START_RE = re.compile(
    r"\[([0-9.]+)s\].*?GC\((\d+)\)\s+Garbage Collection \(([^)]+)\)\s*$"
)
ZGC_LIVE_RE = re.compile(
    r"\[([0-9.]+)s\].*?GC\((\d+)\)\s+Live:\s+-\s+(\d+)M\s+\(\d+%\)"
)
ZGC_CYCLE_RE = re.compile(
    r"(?:\[([0-9.]+)s\].*?)?GC\((\d+)\)\s+Garbage Collection \(([^)]+)\)\s+(\d+)M\(\d+%\)->(\d+)M\(\d+%\)"
)
ZGC_PAUSE_RE = re.compile(
    r"GC\((\d+)\)\s+Pause\s+(Mark Start|Mark End|Relocate Start)(?:\s+\([^)]*\))?\s+([0-9.]+)ms"
)
ZGC_STALL_RE = re.compile(
    r"Allocation Stall\s+\([^)]+\)\s+([0-9.]+)ms"
)
G1_PAUSE_RE = re.compile(
    r"GC\((\d+)\)\s+Pause\s+(Young|Remark|Cleanup|Full)(?:\s+\(([^)]*)\))?.*?([0-9.]+)ms\s*$"
)
JEPROF_ROW_RE = re.compile(
    r"^\s*([-+]?[0-9.]+)\s+([-+]?[0-9.]+)%\s+([-+]?[0-9.]+)%\s+([-+]?[0-9.]+)\s+([-+]?[0-9.]+)%\s+(.+?)\s*$"
)
BE_JEPROF_SUSPECT_TOKENS = (
    "DataTypeStringSerDe",
    "VMysqlResultWriter",
    "FunctionSearch",
    "Roaring",
)

AUDIT_SUSPECT_PREFIXES = (
    "org.apache.doris.massdb.license.",
    "org.apache.doris.qe.",
    "org.apache.doris.datasource.",
    "org.apache.doris.transaction.",
    "org.apache.doris.service.arrowflight.",
    "org.apache.doris.statistics.",
    "org.apache.arrow.",
    "io.netty.",
    "java.nio.DirectByteBuffer",
    "java.lang.ref.Finalizer",
)


def parse_prometheus_metrics(text: str) -> List[Tuple[str, Dict[str, str], float]]:
    """Parse Prometheus text exposition lines into (name, labels, value)."""
    samples: List[Tuple[str, Dict[str, str], float]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = PROM_LINE_RE.match(line)
        if not match:
            continue
        name, label_str, value_str = match.groups()
        labels: Dict[str, str] = {}
        if label_str:
            for key, val in PROM_LABEL_RE.findall(label_str):
                labels[key] = val.replace('\\"', '"').replace("\\\\", "\\")
        try:
            value = float(value_str)
        except ValueError:
            continue
        samples.append((name, labels, value))
    return samples


def parse_core_metrics(text: str) -> Dict[str, Tuple[str, float]]:
    """Parse Doris FE /metrics?type=core lines ('metric_name TYPE VALUE')."""
    result: Dict[str, Tuple[str, float]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            try:
                result[parts[0]] = (parts[1], float(parts[2]))
            except ValueError:
                continue
    return result


def parse_bvar_vars(text: str) -> Dict[str, float]:
    """Parse bRPC /vars ('key : value') numeric entries."""
    values: Dict[str, float] = {}
    for raw_line in text.splitlines():
        if ":" not in raw_line:
            continue
        key, raw_val = raw_line.split(":", 1)
        key = key.strip()
        val_str = raw_val.strip().strip('"')
        try:
            values[key] = float(val_str)
        except ValueError:
            continue
    return values


def read_proc_status(pid: int) -> Dict[str, Optional[int]]:
    """Read OS-level VmRSS, VmHWM, VmSize (bytes), Threads, and open FD count."""
    result: Dict[str, Optional[int]] = {
        "vm_rss_bytes": None,
        "vm_hwm_bytes": None,
        "vm_size_bytes": None,
        "threads": None,
        "fd_count": None,
    }
    status_path = Path(f"/proc/{pid}/status")
    if status_path.is_file():
        for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    result["vm_rss_bytes"] = int(parts[1]) * 1024
            elif line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    result["vm_hwm_bytes"] = int(parts[1]) * 1024
            elif line.startswith("VmSize:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    result["vm_size_bytes"] = int(parts[1]) * 1024
            elif line.startswith("Threads:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    result["threads"] = int(parts[1])
    fd_dir = Path(f"/proc/{pid}/fd")
    if fd_dir.is_dir():
        try:
            result["fd_count"] = sum(1 for _ in fd_dir.iterdir())
        except OSError:
            pass
    return result


def parse_nmt_output(text: str) -> Dict[str, Any]:
    """Parse `jcmd <pid> VM.native_memory summary` or `summary.diff` (scale=KB)."""
    parsed: Dict[str, Any] = {
        "total_reserved_kb": None,
        "total_reserved_delta_kb": None,
        "total_committed_kb": None,
        "total_committed_delta_kb": None,
        "sections": {},
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        m_total = NMT_TOTAL_RE.search(line)
        if m_total:
            parsed["total_reserved_kb"] = int(m_total.group(1))
            parsed["total_reserved_delta_kb"] = int(m_total.group(2)) if m_total.group(2) else None
            parsed["total_committed_kb"] = int(m_total.group(3))
            parsed["total_committed_delta_kb"] = int(m_total.group(4)) if m_total.group(4) else None
            continue
        m_sec = NMT_SECTION_RE.match(line)
        if m_sec:
            name = m_sec.group(1).strip()
            parsed["sections"][name] = {
                "reserved_kb": int(m_sec.group(2)),
                "reserved_delta_kb": int(m_sec.group(3)) if m_sec.group(3) else None,
                "committed_kb": int(m_sec.group(4)),
                "committed_delta_kb": int(m_sec.group(5)) if m_sec.group(5) else None,
            }
    heap_sec = parsed["sections"].get("Java Heap")
    if parsed["total_committed_kb"] is not None and heap_sec is not None:
        parsed["off_heap_committed_kb"] = parsed["total_committed_kb"] - heap_sec["committed_kb"]
        if parsed["total_committed_delta_kb"] is not None:
            # With fixed -Xms == -Xmx, `summary.diff` omits the (+0KB) delta on Java Heap.
            heap_delta = heap_sec["committed_delta_kb"] if heap_sec["committed_delta_kb"] is not None else 0
            parsed["off_heap_committed_delta_kb"] = parsed["total_committed_delta_kb"] - heap_delta
        else:
            parsed["off_heap_committed_delta_kb"] = None
    else:
        parsed["off_heap_committed_kb"] = None
        parsed["off_heap_committed_delta_kb"] = None
    return parsed


def parse_class_histogram(text: str) -> Dict[str, Dict[str, int]]:
    """Parse `jcmd <pid> GC.class_histogram` into {class_name: {instances, bytes}}."""
    classes: Dict[str, Dict[str, int]] = {}
    for line in text.splitlines():
        m = HISTO_LINE_RE.match(line)
        if not m:
            continue
        instances = int(m.group(1))
        byte_count = int(m.group(2))
        cls_name = m.group(3)
        classes[cls_name] = {"instances": instances, "bytes": byte_count}
    return classes


def diff_class_histograms(
    before: Dict[str, Dict[str, int]],
    after: Dict[str, Dict[str, int]],
    top_n: int = 20,
) -> Dict[str, Any]:
    """Compute top-N growing classes and flag audit-relevant suspect classes."""
    deltas: List[Dict[str, Any]] = []
    total_before = sum(v["bytes"] for v in before.values())
    total_after = sum(v["bytes"] for v in after.values())
    for cls_name, after_stat in after.items():
        prev = before.get(cls_name, {"instances": 0, "bytes": 0})
        delta_bytes = after_stat["bytes"] - prev["bytes"]
        delta_instances = after_stat["instances"] - prev["instances"]
        if delta_bytes > 0 or delta_instances > 0:
            deltas.append(
                {
                    "class": cls_name,
                    "before_bytes": prev["bytes"],
                    "after_bytes": after_stat["bytes"],
                    "delta_bytes": delta_bytes,
                    "before_instances": prev["instances"],
                    "after_instances": after_stat["instances"],
                    "delta_instances": delta_instances,
                    "audit_suspect": any(cls_name.startswith(p) for p in AUDIT_SUSPECT_PREFIXES),
                }
            )
    deltas.sort(key=lambda item: (item["delta_bytes"], item["delta_instances"]), reverse=True)
    suspects = [d for d in deltas if d["audit_suspect"]][:top_n]
    return {
        "total_before_bytes": total_before,
        "total_after_bytes": total_after,
        "total_delta_bytes": total_after - total_before,
        "top_growing_classes": deltas[:top_n],
        "suspect_growing_classes": suspects,
    }


def _percentile(values: Sequence[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    idx = int(math.ceil((pct / 100.0) * len(ordered))) - 1
    idx = max(0, min(len(ordered) - 1, idx))
    return ordered[idx]


def parse_gc_log(text: str) -> Dict[str, Any]:
    """Parse JDK 17 ZGC and G1GC unified GC logs (-Xlog:gc*)."""
    zgc_cycles: List[Dict[str, Any]] = []
    zgc_start_uptimes: Dict[int, float] = {}
    zgc_cycle_durations_ms: List[float] = []
    zgc_live_series: List[Tuple[float, float]] = []
    zgc_pauses_ms: List[float] = []
    zgc_stall_durations_ms: List[float] = []
    g1_pauses_ms: List[float] = []
    g1_non_explicit_pauses_ms: List[float] = []
    full_gc_total = 0
    full_gc_explicit = 0
    full_gc_non_explicit = 0
    g1_evacuation_failures = 0
    g1_to_space_exhausted = 0

    for line in text.splitlines():
        if "[gc,stats" in line:
            # Periodic ZGC stats summary table prints "Critical: Allocation Stall 0 / 0";
            # actual stall events are logged on [gc] as "Allocation Stall (<thread>) <ms>ms".
            continue
        m_stall = ZGC_STALL_RE.search(line)
        if m_stall:
            zgc_stall_durations_ms.append(float(m_stall.group(1)))
        if "Evacuation Failure" in line:
            g1_evacuation_failures += 1
        if "To-space exhausted" in line or "To-Space Exhausted" in line:
            g1_to_space_exhausted += 1

        m_zstart = ZGC_START_RE.search(line)
        if m_zstart:
            zgc_start_uptimes[int(m_zstart.group(2))] = float(m_zstart.group(1))
            continue

        m_zlive = ZGC_LIVE_RE.search(line)
        if m_zlive:
            zgc_live_series.append((float(m_zlive.group(1)), float(int(m_zlive.group(3)) * 1024 * 1024)))
            continue

        m_zcycle = ZGC_CYCLE_RE.search(line)
        if m_zcycle:
            end_uptime = float(m_zcycle.group(1)) if m_zcycle.group(1) else None
            gc_id = int(m_zcycle.group(2))
            dur_ms: Optional[float] = None
            if end_uptime is not None and gc_id in zgc_start_uptimes:
                dur_ms = round(max(0.0, (end_uptime - zgc_start_uptimes[gc_id]) * 1000.0), 3)
                zgc_cycle_durations_ms.append(dur_ms)
            zgc_cycles.append(
                {
                    "gc_id": gc_id,
                    "cause": m_zcycle.group(3),
                    "before_mb": int(m_zcycle.group(4)),
                    "after_mb": int(m_zcycle.group(5)),
                    "uptime_sec": end_uptime,
                    "duration_ms": dur_ms,
                }
            )
            continue

        m_zpause = ZGC_PAUSE_RE.search(line)
        if m_zpause:
            zgc_pauses_ms.append(float(m_zpause.group(3)))
            continue

        m_g1 = G1_PAUSE_RE.search(line)
        if m_g1:
            phase = m_g1.group(2)
            cause = m_g1.group(3) or ""
            pause_ms = float(m_g1.group(4))
            g1_pauses_ms.append(pause_ms)
            is_explicit = (
                "System.gc" in cause
                or "Heap Inspection" in cause
                or "Heap Dump" in cause
                or "Diagnostic Command" in cause
            )
            if not is_explicit:
                g1_non_explicit_pauses_ms.append(pause_ms)
            if phase == "Full":
                full_gc_total += 1
                if is_explicit:
                    full_gc_explicit += 1
                else:
                    full_gc_non_explicit += 1

    all_pauses = zgc_pauses_ms + g1_pauses_ms
    all_non_explicit_pauses = zgc_pauses_ms + g1_non_explicit_pauses_ms
    zgc_first_half_avg: Optional[float] = None
    zgc_second_half_avg: Optional[float] = None
    if len(zgc_cycle_durations_ms) >= 4:
        mid = len(zgc_cycle_durations_ms) // 2
        zgc_first_half_avg = round(sum(zgc_cycle_durations_ms[:mid]) / mid, 3)
        zgc_second_half_avg = round(
            sum(zgc_cycle_durations_ms[mid:]) / (len(zgc_cycle_durations_ms) - mid), 3
        )
    return {
        "zgc_cycle_count": len(zgc_cycles),
        "zgc_last_cycle": zgc_cycles[-1] if zgc_cycles else None,
        "zgc_cycle_duration_p99_ms": _percentile(zgc_cycle_durations_ms, 99.0),
        "zgc_cycle_duration_max_ms": max(zgc_cycle_durations_ms) if zgc_cycle_durations_ms else None,
        "zgc_cycle_duration_first_half_avg_ms": zgc_first_half_avg,
        "zgc_cycle_duration_second_half_avg_ms": zgc_second_half_avg,
        "zgc_live_sample_count": len(zgc_live_series),
        "zgc_live_latest_mb": round(zgc_live_series[-1][1] / (1024.0 * 1024.0), 2) if zgc_live_series else None,
        "zgc_live_series": zgc_live_series,
        "zgc_allocation_stalls": len(zgc_stall_durations_ms),
        "zgc_allocation_stall_max_ms": max(zgc_stall_durations_ms) if zgc_stall_durations_ms else None,
        "zgc_pause_count": len(zgc_pauses_ms),
        "zgc_pause_max_ms": max(zgc_pauses_ms) if zgc_pauses_ms else None,
        "zgc_pause_p99_ms": _percentile(zgc_pauses_ms, 99.0),
        "g1_pause_count": len(g1_pauses_ms),
        "g1_pause_max_ms": max(g1_pauses_ms) if g1_pauses_ms else None,
        "g1_pause_p99_ms": _percentile(g1_pauses_ms, 99.0),
        "g1_non_explicit_pause_max_ms": (
            max(g1_non_explicit_pauses_ms) if g1_non_explicit_pauses_ms else None
        ),
        "g1_non_explicit_pause_p99_ms": _percentile(g1_non_explicit_pauses_ms, 99.0),
        "g1_evacuation_failures": g1_evacuation_failures,
        "g1_to_space_exhausted": g1_to_space_exhausted,
        "full_gc_total": full_gc_total,
        "full_gc_explicit": full_gc_explicit,
        "full_gc_non_explicit": full_gc_non_explicit,
        "all_pause_count": len(all_pauses),
        "all_pause_max_ms": max(all_pauses) if all_pauses else None,
        "all_pause_p99_ms": _percentile(all_pauses, 99.0),
        "all_non_explicit_pause_p99_ms": _percentile(all_non_explicit_pauses, 99.0),
    }


def parse_jeprof_text(text: str, top_n: int = 20) -> Dict[str, Any]:
    """Parse `jeprof --text --base=...` output for net-growth totals and suspect hotspots."""
    total_mb: Optional[float] = None
    rows: List[Dict[str, Any]] = []
    suspect_rows: List[Dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Total:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    total_mb = float(parts[1])
                except ValueError:
                    pass
            continue
        m = JEPROF_ROW_RE.match(raw_line)
        if not m:
            continue
        flat_mb = float(m.group(1))
        flat_pct = float(m.group(2))
        cum_mb = float(m.group(4))
        cum_pct = float(m.group(5))
        symbol = m.group(6).strip()
        row = {
            "flat_mb": flat_mb,
            "flat_pct": flat_pct,
            "cum_mb": cum_mb,
            "cum_pct": cum_pct,
            "symbol": symbol,
        }
        rows.append(row)
        if any(tok in symbol for tok in BE_JEPROF_SUSPECT_TOKENS):
            suspect_rows.append(row)
    return {
        "total_mb": total_mb,
        "row_count": len(rows),
        "top_rows": rows[:top_n],
        "suspect_hotspots": [r for r in suspect_rows if r["cum_mb"] > 0 or r["flat_mb"] > 0][:top_n],
    }


def linear_regression_mb_per_hour(samples: Sequence[Tuple[float, float]]) -> Dict[str, Any]:
    """Compute OLS linear growth rate in MB/hour from (timestamp_sec, bytes) samples."""
    if len(samples) < 2:
        val_mb = (samples[0][1] / (1024.0 * 1024.0)) if samples else None
        return {
            "sample_count": len(samples),
            "duration_hours": 0.0,
            "slope_mb_per_hour": 0.0,
            "r_squared": 0.0,
            "start_mb": val_mb,
            "end_mb": val_mb,
            "delta_mb": 0.0,
        }

    t0 = samples[0][0]
    xs = [(t - t0) / 3600.0 for t, _ in samples]
    ys = [b / (1024.0 * 1024.0) for _, b in samples]
    n = float(len(xs))
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    sxx = sum((x - mean_x) ** 2 for x in xs)
    sxy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    syy = sum((y - mean_y) ** 2 for y in ys)

    if sxx <= 1e-12:
        slope = 0.0
        r_squared = 0.0
    else:
        slope = sxy / sxx
        r_squared = (sxy * sxy) / (sxx * syy) if syy > 1e-12 else 0.0

    return {
        "sample_count": len(samples),
        "duration_hours": xs[-1] - xs[0],
        "slope_mb_per_hour": round(slope, 4),
        "r_squared": round(r_squared, 4),
        "start_mb": round(ys[0], 3),
        "end_mb": round(ys[-1], 3),
        "delta_mb": round(ys[-1] - ys[0], 3),
    }


def extract_fe_metrics(prom_text: str, core_text: Optional[str], gc_mode: str) -> Dict[str, Any]:
    """Extract structured FE JVM/GC/thread/query metrics from Prometheus & core endpoints."""
    samples = parse_prometheus_metrics(prom_text)
    heap: Dict[str, float] = {}
    non_heap: Dict[str, float] = {}
    young: Dict[str, float] = {}
    old: Dict[str, float] = {}
    threads: Dict[str, float] = {}
    gc_stats: Dict[str, float] = {}
    fe_misc: Dict[str, float] = {}

    for name, labels, val in samples:
        ltype = labels.get("type", "")
        if name == "jvm_heap_size_bytes":
            heap[ltype] = val
        elif name == "jvm_non_heap_size_bytes":
            non_heap[ltype] = val
        elif name == "jvm_young_size_bytes":
            young[ltype] = val
        elif name == "jvm_old_size_bytes":
            old[ltype] = val
        elif name == "jvm_thread":
            threads[ltype] = val
        elif name == "jvm_gc":
            gc_name = labels.get("name", ltype)
            gc_stats[gc_name] = val
        elif name in ("doris_fe_connection_total", "doris_fe_max_journal_id", "doris_fe_qps"):
            fe_misc[name] = val

    core_parsed = parse_core_metrics(core_text) if core_text is not None else {}
    core_has_young = "jvm_young_used_percent" in core_parsed
    core_has_old = "jvm_old_used_percent" in core_parsed
    mem_002_detected = (
        gc_mode.lower() == "zgc" and core_text is not None and not core_has_young and not core_has_old
    )

    return {
        "heap_bytes": heap,
        "non_heap_bytes": non_heap,
        "young_bytes": young,
        "old_bytes": old,
        "threads": threads,
        "gc": gc_stats,
        "fe_misc": fe_misc,
        "core_heap_metrics_present": core_has_young or core_has_old,
        "mem_002_zgc_core_heap_missing": mem_002_detected,
    }


def extract_be_metrics(
    prom_text: str,
    bvar_prom_text: Optional[str] = None,
    bvar_vars_text: Optional[str] = None,
    proc_rss_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Extract structured BE RSS, MemTracker, untracked, and jemalloc metrics."""
    samples = parse_prometheus_metrics(prom_text)
    flat: Dict[str, float] = {}
    for name, labels, val in samples:
        if not labels:
            flat[name] = val

    bvars: Dict[str, float] = {}
    if bvar_prom_text:
        for name, labels, val in parse_prometheus_metrics(bvar_prom_text):
            if not labels:
                bvars[name] = val
    if not bvars and bvar_vars_text:
        bvars = parse_bvar_vars(bvar_vars_text)

    je_allocated = flat.get("doris_be_memory_jemalloc_allocated_bytes")
    je_active = flat.get("doris_be_memory_jemalloc_active_bytes")
    je_resident = flat.get("doris_be_memory_jemalloc_resident_bytes")
    je_metadata = flat.get("doris_be_memory_jemalloc_metadata_bytes")
    je_mapped = flat.get("doris_be_memory_jemalloc_mapped_bytes")
    je_retained = flat.get("doris_be_memory_jemalloc_retained_bytes")
    je_tcache = flat.get("doris_be_memory_jemalloc_tcache_bytes")

    rss_bytes = flat.get("doris_be_memory_allocated_bytes")
    tracked_bytes = bvars.get("memory_all_tracked_sum_bytes")
    untracked_bytes = bvars.get("memory_untracked_memory_bytes")
    arbitrator_usage = bvars.get("memory_arbitrator_process_usage_bytes")

    effective_rss_bytes: Optional[float] = None
    if rss_bytes is not None and rss_bytes > 0:
        effective_rss_bytes = rss_bytes
    elif arbitrator_usage is not None and arbitrator_usage > 0:
        effective_rss_bytes = arbitrator_usage
    elif proc_rss_bytes is not None and proc_rss_bytes > 0:
        effective_rss_bytes = float(proc_rss_bytes)

    frag_resident_ratio = (
        round(je_resident / je_allocated, 4)
        if je_resident is not None and je_allocated and je_allocated > 0
        else None
    )
    frag_active_ratio = (
        round(je_active / je_allocated, 4)
        if je_active is not None and je_allocated and je_allocated > 0
        else None
    )
    untracked_ratio = (
        round(abs(untracked_bytes) / effective_rss_bytes, 4)
        if untracked_bytes is not None and effective_rss_bytes and effective_rss_bytes > 0
        else None
    )

    return {
        "vm_rss_metric_bytes": flat.get("doris_be_memory_allocated_bytes"),
        "jemalloc": {
            "allocated_bytes": je_allocated,
            "active_bytes": je_active,
            "resident_bytes": je_resident,
            "metadata_bytes": je_metadata,
            "mapped_bytes": je_mapped,
            "retained_bytes": je_retained,
            "tcache_bytes": je_tcache,
            "resident_to_allocated_ratio": frag_resident_ratio,
            "active_to_allocated_ratio": frag_active_ratio,
        },
        "mem_tracker": {
            "all_tracked_sum_bytes": tracked_bytes,
            "untracked_memory_bytes": untracked_bytes,
            "untracked_ratio": untracked_ratio,
            "global_trackers_sum_bytes": bvars.get("memory_global_trackers_sum_bytes"),
            "metadata_trackers_sum_bytes": bvars.get("memory_metadata_trackers_sum_bytes"),
            "cache_trackers_sum_bytes": bvars.get("memory_cache_trackers_sum_bytes"),
            "query_trackers_sum_bytes": bvars.get("memory_query_trackers_sum_bytes"),
            "load_trackers_sum_bytes": bvars.get("memory_load_trackers_sum_bytes"),
            "compaction_trackers_sum_bytes": bvars.get("memory_compaction_trackers_sum_bytes"),
            "arbitrator_process_usage_bytes": arbitrator_usage,
            "memtrackerlimiter_cnt": bvars.get("memory_memtrackerlimiter_cnt"),
            "jemalloc_cache_bytes": bvars.get("memory_jemalloc_cache_bytes"),
            "jemalloc_dirty_pages_bytes": bvars.get("memory_jemalloc_dirty_pages_bytes"),
        },
        "process_fd_num_used": flat.get("doris_be_process_fd_num_used"),
        "process_thread_num": flat.get("doris_be_process_thread_num"),
    }


def check_dmesg_oom(baseline_lines: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Scan kernel dmesg for OOM-killer invocations (optionally diffed against a run baseline)."""
    try:
        proc = subprocess.run(
            ["dmesg"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
    except OSError as exc:
        return {
            "status": "unavailable",
            "total_oom_events": 0,
            "new_oom_events": 0,
            "reason": str(exc),
            "lines": [],
            "new_lines": [],
        }
    if proc.returncode != 0:
        return {
            "status": "unavailable",
            "total_oom_events": 0,
            "new_oom_events": 0,
            "reason": proc.stderr.strip() or f"rc={proc.returncode}",
            "lines": [],
            "new_lines": [],
        }
    hits = [
        line
        for line in proc.stdout.splitlines()
        if "Out of memory: Killed process" in line or "oom-kill:" in line
    ]
    if baseline_lines is None:
        new_hits = list(hits)
    else:
        base_set = set(baseline_lines)
        new_hits = [line for line in hits if line not in base_set]
    return {
        "status": "ok",
        "total_oom_events": len(hits),
        "new_oom_events": len(new_hits),
        "lines": hits,
        "new_lines": new_hits[-10:],
    }


def evaluate_memory_slos(
    gc_summary: Dict[str, Any],
    fe_heap_slope_mb_per_hr: Optional[float] = None,
    fe_offheap_slope_mb_per_hr: Optional[float] = None,
    be_rss_slope_mb_per_hr: Optional[float] = None,
    be_jemalloc_frag_ratio: Optional[float] = None,
    be_untracked_ratio: Optional[float] = None,
    oom_events: int = 0,
    max_fe_heap_slope_mb_per_hr: float = 2.0,
    max_fe_offheap_slope_mb_per_hr: float = 1.0,
    max_be_rss_slope_mb_per_hr: float = 5.0,
    max_be_jemalloc_frag_ratio: float = 1.35,
    max_be_untracked_ratio: float = 0.15,
) -> Dict[str, Any]:
    """Evaluate Section 6 memory/GC SLOs and return structured pass/fail checks."""
    checks: List[Dict[str, Any]] = []

    def _add(name: str, passed: bool, observed: Any, threshold: Any) -> None:
        checks.append(
            {"name": name, "passed": passed, "observed": observed, "threshold": threshold}
        )

    _add(
        "zgc_allocation_stalls",
        gc_summary.get("zgc_allocation_stalls", 0) == 0,
        gc_summary.get("zgc_allocation_stalls", 0),
        "== 0",
    )
    _add(
        "full_gc_non_explicit",
        gc_summary.get("full_gc_non_explicit", 0) == 0,
        gc_summary.get("full_gc_non_explicit", 0),
        "== 0",
    )
    _add(
        "g1_evacuation_failures",
        gc_summary.get("g1_evacuation_failures", 0) == 0
        and gc_summary.get("g1_to_space_exhausted", 0) == 0,
        {
            "evacuation_failures": gc_summary.get("g1_evacuation_failures", 0),
            "to_space_exhausted": gc_summary.get("g1_to_space_exhausted", 0),
        },
        "== 0",
    )
    _add("oom_killer_events", oom_events == 0, oom_events, "== 0")

    if fe_heap_slope_mb_per_hr is not None:
        _add(
            "fe_heap_slope_mb_per_hr",
            fe_heap_slope_mb_per_hr <= max_fe_heap_slope_mb_per_hr,
            fe_heap_slope_mb_per_hr,
            f"<= {max_fe_heap_slope_mb_per_hr}",
        )
    if fe_offheap_slope_mb_per_hr is not None:
        _add(
            "fe_offheap_slope_mb_per_hr",
            fe_offheap_slope_mb_per_hr <= max_fe_offheap_slope_mb_per_hr,
            fe_offheap_slope_mb_per_hr,
            f"<= {max_fe_offheap_slope_mb_per_hr}",
        )
    if be_rss_slope_mb_per_hr is not None:
        _add(
            "be_rss_slope_mb_per_hr",
            be_rss_slope_mb_per_hr <= max_be_rss_slope_mb_per_hr,
            be_rss_slope_mb_per_hr,
            f"<= {max_be_rss_slope_mb_per_hr}",
        )
    if be_jemalloc_frag_ratio is not None:
        _add(
            "be_jemalloc_resident_to_allocated",
            be_jemalloc_frag_ratio <= max_be_jemalloc_frag_ratio,
            be_jemalloc_frag_ratio,
            f"<= {max_be_jemalloc_frag_ratio}",
        )
    if be_untracked_ratio is not None:
        _add(
            "be_untracked_memory_ratio",
            be_untracked_ratio <= max_be_untracked_ratio,
            be_untracked_ratio,
            f"<= {max_be_untracked_ratio}",
        )

    return {
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
    }


class MemoryMonitor:
    """Live FE/BE memory & GC sampler wrapping jcmd, jmap, /metrics, and /proc."""

    def __init__(self, java_home: str) -> None:
        self.java_home = java_home
        self.jcmd_bin = str(Path(java_home) / "bin" / "jcmd")
        self.jmap_bin = str(Path(java_home) / "bin" / "jmap")

    def run_jcmd(self, pid: int, args: Sequence[str], timeout: float = 30.0) -> str:
        cmd = [self.jcmd_bin, str(pid), *args]
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"jcmd failed (rc={proc.returncode}, cmd={cmd}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        return proc.stdout

    def capture_nmt_baseline(self, pid: int) -> str:
        return self.run_jcmd(pid, ["VM.native_memory", "baseline"])

    def capture_nmt_summary(self, pid: int, diff: bool = False) -> Dict[str, Any]:
        subcmd = "summary.diff" if diff else "summary"
        raw = self.run_jcmd(pid, ["VM.native_memory", subcmd, "scale=KB"])
        parsed = parse_nmt_output(raw)
        parsed["mode"] = subcmd
        return parsed

    def capture_class_histogram(self, pid: int, live: bool = False) -> Dict[str, Dict[str, int]]:
        args = ["GC.class_histogram"]
        if not live:
            args.append("-all")
        raw = self.run_jcmd(pid, args, timeout=60.0)
        return parse_class_histogram(raw)

    def capture_heap_info(self, pid: int) -> str:
        return self.run_jcmd(pid, ["GC.heap_info"], timeout=20.0).strip()

    def capture_heap_dump(self, pid: int, dest: Path, live: bool = True) -> Path:
        dest.parent.mkdir(parents=True, exist_ok=True)
        mode = "live,format=b" if live else "format=b"
        cmd = [self.jmap_bin, f"-dump:{mode},file={dest}", str(pid)]
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180.0,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"jmap failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
            )
        return dest

    def collect_fe_snapshot(
        self,
        host: str,
        http_port: int,
        pid: int,
        gc_mode: str,
        gc_log_path: Optional[Path] = None,
        https_port: Optional[int] = None,
        cafile: Optional[Path] = None,
    ) -> Dict[str, Any]:
        ts = time.time()
        if https_port is not None and cafile is not None:
            base_url = f"https://{host}:{https_port}"
        else:
            base_url = f"http://{host}:{http_port}"
        prom_resp = http_request(f"{base_url}/metrics", timeout=10.0, cafile=cafile)
        core_resp = http_request(f"{base_url}/metrics?type=core", timeout=10.0, cafile=cafile)
        if prom_resp.status != 200:
            raise RuntimeError(f"FE /metrics returned HTTP {prom_resp.status}")
        metrics = extract_fe_metrics(
            prom_resp.body,
            core_resp.body if core_resp.status == 200 else None,
            gc_mode=gc_mode,
        )
        proc_stats = read_proc_status(pid)
        gc_log_summary = None
        if gc_log_path and gc_log_path.is_file():
            gc_log_summary = parse_gc_log(gc_log_path.read_text(encoding="utf-8", errors="replace"))
            gc_log_summary.pop("zgc_live_series", None)
        heap_info = self.capture_heap_info(pid)
        return {
            "timestamp": ts,
            "pid": pid,
            "gc_mode": gc_mode,
            "metrics": metrics,
            "proc": proc_stats,
            "gc_log": gc_log_summary,
            "jcmd_heap_info": heap_info,
        }

    def collect_be_snapshot(
        self,
        host: str,
        webserver_port: int,
        brpc_port: int,
        pid: int,
    ) -> Dict[str, Any]:
        ts = time.time()
        # Trigger Doris BE ProcessProfile::refresh_profile() so MemTracker & untracked bvars are fresh.
        try:
            http_request(f"http://{host}:{webserver_port}/profile", timeout=10.0)
        except Exception:  # noqa: BLE001
            pass
        prom_resp = http_request(f"http://{host}:{webserver_port}/metrics", timeout=10.0)
        if prom_resp.status != 200:
            raise RuntimeError(f"BE /metrics returned HTTP {prom_resp.status}")

        bvar_prom_text: Optional[str] = None
        bvar_vars_text: Optional[str] = None
        try:
            brpc_resp = http_request(f"http://{host}:{brpc_port}/brpc_metrics", timeout=10.0)
            if brpc_resp.status == 200:
                bvar_prom_text = brpc_resp.body
        except Exception:  # noqa: BLE001
            pass
        if not bvar_prom_text:
            try:
                vars_resp = http_request(f"http://{host}:{brpc_port}/vars", timeout=10.0)
                if vars_resp.status == 200:
                    bvar_vars_text = vars_resp.body
            except Exception:  # noqa: BLE001
                pass

        proc_stats = read_proc_status(pid)
        metrics = extract_be_metrics(
            prom_resp.body,
            bvar_prom_text=bvar_prom_text,
            bvar_vars_text=bvar_vars_text,
            proc_rss_bytes=proc_stats.get("vm_rss_bytes"),
        )
        return {
            "timestamp": ts,
            "pid": pid,
            "metrics": metrics,
            "proc": proc_stats,
        }
