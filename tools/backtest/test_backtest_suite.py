#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Offline unit tests for tools/backtest harness and memory monitoring suite."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cluster_harness import (  # noqa: E402
    BeNodeConfig,
    FeNodeConfig,
    allocate_free_ports,
    build_clean_subprocess_env,
    build_fe_java_opts,
    render_be_conf,
    render_fe_conf,
)
from memory_monitor import (  # noqa: E402
    diff_class_histograms,
    evaluate_memory_slos,
    extract_be_metrics,
    extract_fe_metrics,
    linear_regression_mb_per_hour,
    parse_bvar_vars,
    parse_class_histogram,
    parse_core_metrics,
    parse_gc_log,
    parse_nmt_output,
    parse_prometheus_metrics,
)


class PrometheusAndMetricsParserTest(unittest.TestCase):
    def test_fe_zgc_metrics_detects_mem_002_missing_core_heap(self) -> None:
        prom = """
# HELP jvm_heap_size_bytes jvm heap stat
# TYPE jvm_heap_size_bytes gauge
jvm_heap_size_bytes{type="max"} 1073741824
jvm_heap_size_bytes{type="committed"} 536870912
jvm_heap_size_bytes{type="used"} 268435456
jvm_non_heap_size_bytes{type="committed"} 134217728
jvm_non_heap_size_bytes{type="used"} 100663296
jvm_gc{name="ZGC Cycles Count", type="count"} 14
jvm_gc{name="ZGC Cycles Time", type="time"} 420
jvm_gc{name="ZGC Pauses Count", type="count"} 42
jvm_gc{name="ZGC Pauses Time", type="time"} 3
jvm_thread{type="count"} 180
doris_fe_connection_total 5
"""
        core_zgc = """
jvm_thread LONG 180
doris_fe_connection_total LONG 5
"""
        parsed = extract_fe_metrics(prom, core_zgc, gc_mode="zgc")
        self.assertEqual(parsed["heap_bytes"]["used"], 268435456.0)
        self.assertEqual(parsed["gc"]["ZGC Cycles Count"], 14.0)
        self.assertEqual(parsed["gc"]["ZGC Pauses Time"], 3.0)
        self.assertFalse(parsed["core_heap_metrics_present"])
        self.assertTrue(parsed["mem_002_zgc_core_heap_missing"])

    def test_fe_g1_metrics_core_heap_present(self) -> None:
        prom = 'jvm_heap_size_bytes{type="used"} 104857600\n'
        core_g1 = "jvm_young_used_percent DOUBLE 21.5\njvm_old_used_percent DOUBLE 14.2\n"
        parsed = extract_fe_metrics(prom, core_g1, gc_mode="g1")
        self.assertTrue(parsed["core_heap_metrics_present"])
        self.assertFalse(parsed["mem_002_zgc_core_heap_missing"])
        core_map = parse_core_metrics(core_g1)
        self.assertAlmostEqual(core_map["jvm_old_used_percent"][1], 14.2)

    def test_be_jemalloc_and_memtracker_extraction_and_ratios(self) -> None:
        be_prom = """
doris_be_memory_allocated_bytes 1000000000
doris_be_memory_jemalloc_allocated_bytes 800000000
doris_be_memory_jemalloc_active_bytes 880000000
doris_be_memory_jemalloc_resident_bytes 960000000
doris_be_memory_jemalloc_metadata_bytes 20000000
doris_be_process_fd_num_used 210
"""
        bvar_vars = """
memory_all_tracked_sum_bytes : 920000000
memory_untracked_memory_bytes : 80000000
memory_global_trackers_sum_bytes : 200000000
memory_cache_trackers_sum_bytes : 400000000
memory_memtrackerlimiter_cnt : 42
"""
        parsed = extract_be_metrics(be_prom, bvar_vars_text=bvar_vars)
        self.assertAlmostEqual(parsed["jemalloc"]["resident_to_allocated_ratio"], 1.2)
        self.assertAlmostEqual(parsed["jemalloc"]["active_to_allocated_ratio"], 1.1)
        self.assertAlmostEqual(parsed["mem_tracker"]["untracked_ratio"], 0.08)
        self.assertEqual(parsed["mem_tracker"]["memtrackerlimiter_cnt"], 42.0)
        self.assertEqual(parsed["process_fd_num_used"], 210.0)

        # Fallback when doris_be_memory_allocated_bytes reports 0.0
        zero_rss_prom = be_prom.replace("doris_be_memory_allocated_bytes 1000000000", "doris_be_memory_allocated_bytes 0")
        parsed_fallback = extract_be_metrics(zero_rss_prom, bvar_vars_text=bvar_vars, proc_rss_bytes=1000000000)
        self.assertAlmostEqual(parsed_fallback["mem_tracker"]["untracked_ratio"], 0.08)

    def test_prometheus_handles_scientific_notation_and_escaped_labels(self) -> None:
        raw = 'custom_metric{k="a\\"b", env="prod"} 1.5e+06 1700000000\n'
        samples = parse_prometheus_metrics(raw)
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0][0], "custom_metric")
        self.assertEqual(samples[0][1]["k"], 'a"b')
        self.assertAlmostEqual(samples[0][2], 1500000.0)
        self.assertEqual(parse_bvar_vars("foo : 123\nbar : not_a_num\n"), {"foo": 123.0})


class NmtAndHistogramParserTest(unittest.TestCase):
    def test_parse_nmt_summary_diff(self) -> None:
        sample = """
12345:

Native Memory Tracking:

(Omitting categories weighting less than 1KB)

Total: reserved=2500000KB (+1000KB), committed=1300000KB (+250KB)
       malloc: 90000KB (+200KB) #120000 (+500)
       mmap:   reserved=2410000KB (+800KB), committed=1210000KB (+50KB)

-                 Java Heap (reserved=1048576KB, committed=1048576KB)
                            (mmap: reserved=1048576KB, committed=1048576KB)

-                     Class (reserved=120000KB (+100KB), committed=80000KB (+100KB))
-                    Thread (reserved=200000KB (+512KB), committed=40000KB (+128KB))
-                  Internal (reserved=15000KB (-20KB), committed=15000KB (-20KB))
"""
        parsed = parse_nmt_output(sample)
        self.assertEqual(parsed["total_committed_kb"], 1300000)
        self.assertEqual(parsed["total_committed_delta_kb"], 250)
        self.assertEqual(parsed["sections"]["Java Heap"]["committed_kb"], 1048576)
        self.assertEqual(parsed["sections"]["Thread"]["committed_delta_kb"], 128)
        self.assertEqual(parsed["sections"]["Internal"]["committed_delta_kb"], -20)
        self.assertEqual(parsed["off_heap_committed_kb"], 1300000 - 1048576)

        # OpenJDK 17 bare delta format (no parentheses around +144KB)
        jdk17_sample = """
Total: reserved=16055565KB +144KB, committed=220757KB +144KB
-                 Java Heap (reserved=6291456KB, committed=131072KB)
-                     Class (reserved=1048653KB +12KB, committed=205KB +12KB)
"""
        jdk17_parsed = parse_nmt_output(jdk17_sample)
        self.assertEqual(jdk17_parsed["total_committed_kb"], 220757)
        self.assertEqual(jdk17_parsed["total_committed_delta_kb"], 144)
        self.assertEqual(jdk17_parsed["off_heap_committed_kb"], 220757 - 131072)
        self.assertEqual(jdk17_parsed["sections"]["Class"]["committed_delta_kb"], 12)

    def test_parse_and_diff_class_histogram(self) -> None:
        before_txt = """
 num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:         10000         800000  [B (java.base@17.0.2)
   2:           500          40000  org.apache.doris.qe.ConnectContext
"""
        after_txt = """
 num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:         12000        1000000  [B (java.base@17.0.2)
   2:          1500         120000  org.apache.doris.qe.ConnectContext
   3:            50          60000  io.netty.buffer.PoolChunk
"""
        before = parse_class_histogram(before_txt)
        after = parse_class_histogram(after_txt)
        diff = diff_class_histograms(before, after, top_n=5)
        self.assertEqual(diff["total_delta_bytes"], 340000)
        self.assertEqual(diff["top_growing_classes"][0]["class"], "[B")
        suspect_names = [s["class"] for s in diff["suspect_growing_classes"]]
        self.assertIn("org.apache.doris.qe.ConnectContext", suspect_names)
        self.assertIn("io.netty.buffer.PoolChunk", suspect_names)


class GcLogAndRegressionSloTest(unittest.TestCase):
    def test_parse_zgc_log_with_cycles_pauses_and_stall(self) -> None:
        zgc_log = """
[2026-12-05T10:00:01.000+0800][1.200s][info][gc] GC(0) Garbage Collection (Warmup) 256M(25%)->98M(10%)
[2026-12-05T10:00:01.001+0800][1.201s][info][gc,phases] GC(0) Pause Mark Start 0.045ms
[2026-12-05T10:00:01.020+0800][1.220s][info][gc,phases] GC(0) Pause Mark End 0.032ms
[2026-12-05T10:00:01.040+0800][1.240s][info][gc,phases] GC(0) Pause Relocate Start 0.028ms
[2026-12-05T10:00:02.000+0800][2.200s][info][gc,stats    ]    Critical: Allocation Stall   0 / 0   0 / 0   ops/s
[2026-12-05T10:00:02.000+0800][2.200s][info][gc,stats    ]    Critical: Allocation Stall   0.000 / 0.000   ms
[2026-12-05T10:00:05.000+0800][5.200s][info][gc] Allocation Stall (mysql-nio-pool-1) 12.450ms
"""
        parsed = parse_gc_log(zgc_log)
        self.assertEqual(parsed["zgc_cycle_count"], 1)
        self.assertEqual(parsed["zgc_last_cycle"]["after_mb"], 98)
        self.assertEqual(parsed["zgc_pause_count"], 3)
        self.assertAlmostEqual(parsed["zgc_pause_max_ms"], 0.045)
        self.assertEqual(parsed["zgc_allocation_stalls"], 1)
        self.assertAlmostEqual(parsed["zgc_allocation_stall_max_ms"], 12.45)
        self.assertEqual(parsed["full_gc_non_explicit"], 0)

    def test_parse_g1_log_distinguishes_explicit_vs_non_explicit_full_gc(self) -> None:
        g1_log = """
[1.000s][info][gc] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 128M->32M(1024M) 4.500ms
[2.000s][info][gc] GC(1) Pause Full (System.gc()) 100M->40M(1024M) 55.000ms
[3.000s][info][gc] GC(2) To-space exhausted
[3.001s][info][gc] GC(2) Pause Young (Concurrent Start) (G1 Evacuation Pause) 900M->890M(1024M) 120.000ms
[4.000s][info][gc] GC(3) Pause Full (G1 Compaction Pause) 950M->800M(1024M) 650.000ms
"""
        parsed = parse_gc_log(g1_log)
        self.assertEqual(parsed["full_gc_total"], 2)
        self.assertEqual(parsed["full_gc_explicit"], 1)
        self.assertEqual(parsed["full_gc_non_explicit"], 1)
        self.assertEqual(parsed["g1_to_space_exhausted"], 1)
        self.assertAlmostEqual(parsed["g1_pause_max_ms"], 650.0)

    def test_linear_regression_detects_steady_leak_vs_flat(self) -> None:
        mb = 1024 * 1024
        # 10 MB/hour leak over 2 hours
        leak_samples = [(i * 600.0, (100.0 + (10.0 * i / 6.0)) * mb) for i in range(13)]
        leak = linear_regression_mb_per_hour(leak_samples)
        self.assertAlmostEqual(leak["slope_mb_per_hour"], 10.0, places=3)
        self.assertAlmostEqual(leak["r_squared"], 1.0, places=3)

        # Flat oscillating around 100 MB
        flat_samples = [(i * 600.0, (100.0 + (1.0 if i % 2 == 0 else -1.0)) * mb) for i in range(12)]
        flat = linear_regression_mb_per_hour(flat_samples)
        self.assertLess(abs(flat["slope_mb_per_hour"]), 0.5)

    def test_slo_evaluator_pass_and_fail_conditions(self) -> None:
        clean_gc = {
            "zgc_allocation_stalls": 0,
            "full_gc_non_explicit": 0,
            "g1_evacuation_failures": 0,
            "g1_to_space_exhausted": 0,
        }
        ok = evaluate_memory_slos(
            gc_summary=clean_gc,
            fe_heap_slope_mb_per_hr=0.4,
            fe_offheap_slope_mb_per_hr=0.1,
            be_rss_slope_mb_per_hr=1.2,
            be_jemalloc_frag_ratio=1.18,
            be_untracked_ratio=0.07,
            oom_events=0,
        )
        self.assertTrue(ok["passed"])

        bad = evaluate_memory_slos(
            gc_summary={**clean_gc, "zgc_allocation_stalls": 2},
            fe_heap_slope_mb_per_hr=3.5,
            be_jemalloc_frag_ratio=1.50,
            be_untracked_ratio=0.22,
            oom_events=1,
        )
        self.assertFalse(bad["passed"])
        failed_names = {c["name"] for c in bad["checks"] if not c["passed"]}
        self.assertEqual(
            failed_names,
            {
                "zgc_allocation_stalls",
                "oom_killer_events",
                "fe_heap_slope_mb_per_hr",
                "be_jemalloc_resident_to_allocated",
                "be_untracked_memory_ratio",
            },
        )


class ClusterHarnessConfigTest(unittest.TestCase):
    def test_fe_conf_contains_gc_nmt_heapdump_and_gclog(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "fe1"
            fe = FeNodeConfig(
                node_id="fe1",
                host="127.0.0.1",
                http_port=28100,
                rpc_port=28101,
                query_port=28102,
                edit_log_port=28103,
                arrow_flight_sql_port=28104,
                home_dir=home,
                meta_dir=home / "doris-meta",
                log_dir=home / "log",
                gc_mode="zgc",
                heap_mb=2048,
                extra_java_opts="-Dmassdb.drill.clockOffsetFile=/tmp/off.txt",
                extra_conf={"massdb_license_image_gate_mode": "capability"},
            )
            conf = render_fe_conf(fe, "/usr/lib/jvm/jdk-17.0.2")
            self.assertIn("-XX:+UseZGC", conf)
            self.assertIn("-XX:NativeMemoryTracking=detail", conf)
            self.assertIn("-XX:+HeapDumpOnOutOfMemoryError", conf)
            self.assertIn("-Xlog:gc*,safepoint:file=", conf)
            self.assertIn("-Dmassdb.drill.clockOffsetFile=/tmp/off.txt", conf)
            self.assertIn("massdb_license_image_gate_mode = capability", conf)

            g1_opts = build_fe_java_opts("g1", 1024, home / "log")
            self.assertIn("-XX:+UseG1GC", g1_opts)
            self.assertNotIn("-XX:+UseZGC", g1_opts)

    def test_be_conf_and_proxy_stripping_and_port_allocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "be1"
            be = BeNodeConfig(
                node_id="be1",
                host="127.0.0.1",
                be_port=28200,
                webserver_port=28201,
                heartbeat_service_port=28202,
                brpc_port=28203,
                arrow_flight_sql_port=28204,
                home_dir=home,
                storage_dir=home / "storage",
                log_dir=home / "log",
                mem_limit="4G",
                enable_jemalloc_prof=True,
            )
            conf = render_be_conf(be, "/usr/lib/jvm/jdk-17.0.2")
            self.assertIn("mem_limit = 4G", conf)
            self.assertIn("prof:true,prof_active:true", conf)
            self.assertIn("webserver_port = 28201", conf)

        os.environ["HTTP_PROXY"] = "http://127.0.0.1:9999"
        try:
            env = build_clean_subprocess_env("/usr/lib/jvm/jdk-17.0.2", {"SKIP_CHECK_ULIMIT": "true"})
            self.assertNotIn("HTTP_PROXY", env)
            self.assertEqual(env["SKIP_CHECK_ULIMIT"], "true")
        finally:
            os.environ.pop("HTTP_PROXY", None)

        ports = allocate_free_ports(10, start_port=29500)
        self.assertEqual(len(ports), 10)
        self.assertEqual(len(set(ports)), 10)

    def test_fe_jar_override_stages_symlink_lib_dir(self) -> None:
        from cluster_harness import ClusterHarness

        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            (dist / "fe" / "bin").mkdir(parents=True)
            (dist / "fe" / "conf").mkdir(parents=True)
            (dist / "fe" / "lib").mkdir(parents=True)
            (dist / "fe" / "lib" / "doris-fe.jar").write_bytes(b"prod-jar")
            (dist / "fe" / "lib" / "dep.jar").write_bytes(b"dep-jar")
            override = Path(td) / "ephem.jar"
            override.write_bytes(b"ephem-jar")

            run_dir = Path(td) / "run"
            harness = ClusterHarness(
                output_dir=dist,
                run_dir=run_dir,
                fe_count=1,
                be_count=0,
                base_port=29600,
                fe_jar_override=override,
            )
            harness.stage_nodes()
            staged_lib = run_dir / "fe1" / "lib"
            self.assertTrue(staged_lib.is_dir())
            self.assertFalse(staged_lib.is_symlink())
            self.assertEqual((staged_lib / "doris-fe.jar").resolve(), override.resolve())
            self.assertEqual((staged_lib / "dep.jar").resolve(), (dist / "fe" / "lib" / "dep.jar").resolve())
            self.assertEqual((dist / "fe" / "lib" / "doris-fe.jar").read_bytes(), b"prod-jar")


class SoakHelpersAndParsersTest(unittest.TestCase):
    def test_zgc_cycle_duration_live_series_and_g1_non_explicit(self) -> None:
        zgc_log = """
[2026-12-06T08:58:21.251+0800][10.000s][info][gc,start    ] GC(0) Garbage Collection (Proactive)
[2026-12-06T08:58:21.258+0800][10.007s][info][gc,heap     ] GC(0)      Live:         -                52M (5%)           52M (5%)           52M (5%)
[2026-12-06T08:58:21.261+0800][10.010s][info][gc          ] GC(0) Garbage Collection (Proactive) 110M(11%)->80M(8%)
[2026-12-06T08:59:21.251+0800][70.000s][info][gc,start    ] GC(1) Garbage Collection (Proactive)
[2026-12-06T08:59:21.260+0800][70.009s][info][gc,heap     ] GC(1)      Live:         -                53M (5%)           53M (5%)           53M (5%)
[2026-12-06T08:59:21.263+0800][70.012s][info][gc          ] GC(1) Garbage Collection (Proactive) 115M(11%)->81M(8%)
[2026-12-06T09:00:21.251+0800][130.000s][info][gc,start   ] GC(2) Garbage Collection (Proactive)
[2026-12-06T09:00:21.260+0800][130.009s][info][gc,heap    ] GC(2)      Live:         -                52M (5%)           52M (5%)           52M (5%)
[2026-12-06T09:00:21.261+0800][130.010s][info][gc         ] GC(2) Garbage Collection (Proactive) 112M(11%)->80M(8%)
[2026-12-06T09:01:21.251+0800][190.000s][info][gc,start   ] GC(3) Garbage Collection (Proactive)
[2026-12-06T09:01:21.260+0800][190.011s][info][gc,heap    ] GC(3)      Live:         -                52M (5%)           52M (5%)           52M (5%)
[2026-12-06T09:01:21.264+0800][190.014s][info][gc         ] GC(3) Garbage Collection (Proactive) 114M(11%)->80M(8%)
"""
        parsed = parse_gc_log(zgc_log)
        self.assertEqual(parsed["zgc_live_sample_count"], 4)
        self.assertEqual(parsed["zgc_live_latest_mb"], 52.0)
        self.assertAlmostEqual(parsed["zgc_cycle_duration_first_half_avg_ms"], 11.0, places=2)
        self.assertAlmostEqual(parsed["zgc_cycle_duration_second_half_avg_ms"], 12.0, places=2)

        g1_log = """
[10.0s][info][gc] GC(1) Pause Young (Normal) (G1 Evacuation Pause) 400M->100M(1024M) 18.500ms
[20.0s][info][gc] GC(2) Pause Full (Heap Inspection Initiated GC) 300M->120M(1024M) 412.000ms
[30.0s][info][gc] GC(3) Pause Full (Heap Dump Initiated GC) 260M->130M(1024M) 66.500ms
"""
        pg1 = parse_gc_log(g1_log)
        self.assertEqual(pg1["full_gc_explicit"], 2)
        self.assertEqual(pg1["full_gc_non_explicit"], 0)
        self.assertAlmostEqual(pg1["g1_non_explicit_pause_max_ms"], 18.5)
        self.assertAlmostEqual(pg1["g1_pause_max_ms"], 412.0)

    def test_jeprof_parser_and_soak_drift_evaluators(self) -> None:
        from memory_monitor import parse_jeprof_text
        from soak_suite import _evaluate_handle_stability, _evaluate_latency_drift

        sample_jeprof = """
Total: 12.5 MB
     8.0  64.0%  64.0%      8.0  64.0% doris::vectorized::DataTypeStringSerDe::write_column
     4.5  36.0% 100.0%      4.5  36.0% rocksdb::BlockBasedTable::Open
"""
        parsed = parse_jeprof_text(sample_jeprof)
        self.assertAlmostEqual(parsed["total_mb"], 12.5)
        self.assertEqual(len(parsed["suspect_hotspots"]), 1)
        self.assertIn("DataTypeStringSerDe", parsed["suspect_hotspots"][0]["symbol"])

        windows = [
            {"ts": 100.0 + i * 60.0, "chaos_active": False, "point_ok": 18000, "point_p99_ms": 10.0 + (i * 0.05)}
            for i in range(9)
        ]
        drift_ok = _evaluate_latency_drift(windows, warmup_end_ts=100.0)
        self.assertTrue(drift_ok["passed"])

        bad_windows = [
            {"ts": 100.0 + i * 60.0, "chaos_active": False, "point_ok": 18000, "point_p99_ms": 10.0 if i < 6 else 18.0}
            for i in range(9)
        ]
        drift_bad = _evaluate_latency_drift(bad_windows, warmup_end_ts=100.0)
        self.assertFalse(drift_bad["passed"])

        stable = _evaluate_handle_stability([(float(i), 200 + (i % 3)) for i in range(10)])
        self.assertTrue(stable["passed"])
        leaking = _evaluate_handle_stability([(float(i), 200 + i * 5) for i in range(10)])
        self.assertFalse(leaking["passed"])

    def test_nmt_diff_handles_fixed_heap_omitted_zero_delta(self) -> None:
        from memory_monitor import parse_nmt_output

        fixed_heap_diff = """
Native Memory Tracking:
Total: reserved=85885376KB -6755KB, committed=2174444KB +2805KB
-                 Java Heap (reserved=75497472KB, committed=1572864KB)
-                     Class (reserved=1051259KB +144KB, committed=25787KB +400KB)
"""
        parsed = parse_nmt_output(fixed_heap_diff)
        self.assertEqual(parsed["off_heap_committed_kb"], 2174444 - 1572864)
        self.assertEqual(parsed["off_heap_committed_delta_kb"], 2805)


class AbBenchmarkStatisticalTest(unittest.TestCase):
    def test_taskset_wrapper_and_proc_cpu_helpers(self) -> None:
        from cluster_harness import (
            read_proc_cpu_ticks,
            read_proc_cpus_allowed,
            wrap_with_taskset,
        )

        raw_cmd = ["bash", "start_fe.sh", "--daemon"]
        self.assertEqual(wrap_with_taskset(raw_cmd, None), raw_cmd)
        pinned = wrap_with_taskset(raw_cmd, "0-7")
        self.assertTrue(pinned[0].endswith("taskset"))
        self.assertEqual(pinned[1:3], ["-c", "0-7"])
        self.assertEqual(pinned[3:], raw_cmd)

        utime, stime = read_proc_cpu_ticks(os.getpid())
        self.assertGreaterEqual(utime, 0)
        self.assertGreaterEqual(stime, 0)
        cpus = read_proc_cpus_allowed(os.getpid())
        self.assertIsNotNone(cpus)
        self.assertNotEqual(cpus, "")

        with tempfile.TemporaryDirectory() as tmp:
            opts_no_nmt = build_fe_java_opts("zgc", 2048, Path(tmp), enable_nmt=False)
            self.assertNotIn("NativeMemoryTracking", opts_no_nmt)
            self.assertIn("-XX:+UseZGC", opts_no_nmt)
            opts_nmt = build_fe_java_opts("zgc", 2048, Path(tmp), enable_nmt=True)
            self.assertIn("-XX:NativeMemoryTracking=detail", opts_nmt)

    def test_paired_bootstrap_aa_and_ab_gates(self) -> None:
        from ab_benchmark_suite import (
            evaluate_aa_noise_calibration,
            evaluate_ab_comparison,
            paired_bootstrap_delta_pct,
        )

        # Deterministic paired bootstrap CI on clean small noise
        stat = paired_bootstrap_delta_pct(
            [1000.0, 1002.0, 998.0, 1001.0, 999.0],
            [1001.0, 1001.0, 999.0, 1000.0, 1000.0],
            resamples=2000,
            seed=42,
        )
        self.assertEqual(stat["pair_count"], 5)
        self.assertLess(stat["ci95_max_abs_pct"], 0.25)

        def _make_arm(qps: float, p95: float, p99: float, fe_ms_kq: float, be_ms_kq: float, ok: int = 20000) -> dict:
            return {
                "workloads": {
                    "LP001": {
                        "ok_count": ok,
                        "error_count": 0,
                        "oracle_mismatches": 0,
                        "qps": qps,
                        "mean_ms": p95 * 0.5,
                        "p50_ms": p95 * 0.4,
                        "p95_ms": p95,
                        "p99_ms": p99,
                        "p999_ms": p99 * 1.2,
                        "fe_cpu_cores": 2.0,
                        "be_cpu_cores": 3.0,
                        "fe_cpu_ms_per_kq": fe_ms_kq,
                        "be_cpu_ms_per_kq": be_ms_kq,
                    }
                }
            }

        # Clean A/A passes strict 1% QPS/CPU and 2% P95/P99 noise gate
        aa_clean = [
            (_make_arm(5000.0, 3.0, 5.0, 400.0, 600.0), _make_arm(5015.0, 3.02, 5.03, 401.0, 599.0))
            for _ in range(5)
        ]
        aa_res = evaluate_aa_noise_calibration(aa_clean, workloads=("LP001",), resamples=2000)
        self.assertTrue(aa_res["passed"])

        # Noisy A/A (>1% QPS drift) fails calibration gate
        aa_noisy = [
            (_make_arm(5000.0, 3.0, 5.0, 400.0, 600.0), _make_arm(5120.0, 3.0, 5.0, 400.0, 600.0))
            for _ in range(5)
        ]
        aa_noisy_res = evaluate_aa_noise_calibration(aa_noisy, workloads=("LP001",), resamples=2000)
        self.assertFalse(aa_noisy_res["passed"])

        # A/B speedup passes all gates and flags significant QPS/P99 improvement
        ab_gain = [
            (_make_arm(5000.0, 3.0, 5.0, 400.0, 600.0), _make_arm(5250.0, 2.8, 4.7, 385.0, 590.0))
            for _ in range(5)
        ]
        ab_ok = evaluate_ab_comparison(ab_gain, workloads=("LP001",), resamples=2000)
        self.assertTrue(ab_ok["passed"])
        self.assertTrue(ab_ok["workloads"]["LP001"]["significant_qps_improvement"])
        self.assertTrue(ab_ok["workloads"]["LP001"]["significant_p99_improvement"])

        # A/B regression (>1% QPS drop and >2% P99 increase) fails strictly
        ab_reg = [
            (_make_arm(5000.0, 3.0, 5.0, 400.0, 600.0), _make_arm(4850.0, 3.05, 5.25, 415.0, 600.0))
            for _ in range(5)
        ]
        ab_fail = evaluate_ab_comparison(ab_reg, workloads=("LP001",), resamples=2000)
        self.assertFalse(ab_fail["passed"])
        self.assertIn("LP001.qps_regression_le_1pct", ab_fail["failed_gates"])
        self.assertIn("LP001.p99_regression_le_2pct", ab_fail["failed_gates"])
        self.assertIn("LP001.fe_cpu_per_kq_increase_le_2pct", ab_fail["failed_gates"])


if __name__ == "__main__":
    unittest.main()
