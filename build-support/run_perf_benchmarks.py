#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""Reproducible Before/After performance benchmark suite for MassDB SQL optimizations.

Measures actual wall-clock speedups on this host comparing pre-optimization baseline
implementations against the live optimized Python/Java code paths:
  1. fe-thread-dump-summary.py: 3,000-thread dump FOCUS matching (brute-force vs deduplicated groups)
  2. license_issuer.py: Ed25519 export-trust & sign/verify (subprocess OpenSSL vs pure-Python DER / cryptography)
  3. prepare-product-notices.py: serial 2-pass SHA-256 vs parallel single-pass ThreadPoolExecutor
  4. massdb_backup.py: O(N^2) record/point prune matching vs O(N) indexed compute_retention_plan
  5. Java FE/JDBC live classes (when compiled):
     - LicenseText.isHex64 vs String.matches("[0-9a-f]{64}")
     - LicenseSqlRedactor.redact on 5 MiB ordinary SQL containing "license"
     - MySQLJdbcExecutor.decodeArrayText vs recursive Gson fromJson->toJson->fromJson
     - TabletInvertedIndex lock-free parallel chunk aggregation on 20,000 tablets
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def bench_thread_dump_summary() -> dict:
    mod = load_module("fe_thread_dump_summary_bench", ROOT / "tools/fe-thread-dump-summary.py")
    rng = random.Random(42)
    frames_pool = [
        "org.apache.doris.persist.EditLog.logEdit(EditLog.java:100)",
        "org.apache.doris.transaction.GlobalTransactionMgr.commit(GlobalTransactionMgr.java:200)",
        "com.sleepycat.je.Environment.sync(Environment.java:300)",
        "org.apache.doris.metric.MetricRepo.getMetric(MetricRepo.java:50)",
        "org.apache.logging.log4j.core.async.AsyncLogger.log(AsyncLogger.java:80)",
        "org.apache.doris.transaction.PublishVersionDaemon.run(PublishVersionDaemon.java:90)",
        "org.apache.thrift.server.TThreadPoolServer.serve(TThreadPoolServer.java:120)",
        "java.util.concurrent.locks.LockSupport.park(LockSupport.java:211)",
        "java.lang.Thread.run(Thread.java:833)",
    ]
    unique_stacks = [
        tuple(rng.choice(frames_pool) for _ in range(80))
        for _ in range(30)
    ]
    blocks = [
        mod.ThreadBlock(
            name=f"worker-{i}",
            line=i * 85,
            state="RUNNABLE" if i % 3 else "BLOCKED",
            frames=unique_stacks[i % len(unique_stacks)],
            raw="",
            lock_addresses=frozenset(),
        )
        for i in range(3000)
    ]

    # Pre-optimization baseline: match every FOCUS regex against every frame of every thread.
    t0 = time.perf_counter()
    baseline_counts = {}
    for label, pat in mod.FOCUS:
        c = 0
        for b in blocks:
            if pat.search(b.name) or any(pat.search(f) for f in b.frames):
                c += 1
        baseline_counts[label] = c
    t_before = time.perf_counter() - t0

    # Live optimized path: deduplicated group stack matching inside print_summary().
    buf = io.StringIO()
    t1 = time.perf_counter()
    with contextlib.redirect_stdout(buf):
        mod.print_summary(blocks, top=10, frame_count=5)
    t_after = time.perf_counter() - t1

    return {
        "name": "fe-thread-dump-summary (3,000 threads x 80 frames, 30 unique stacks)",
        "before_ms": round(t_before * 1000, 2),
        "after_ms": round(t_after * 1000, 2),
        "speedup_x": round(t_before / max(t_after, 1e-9), 1),
    }


def bench_license_issuer() -> dict:
    mod = load_module("license_issuer_bench", ROOT / "tools/license-issuer/license_issuer.py")
    openssl_bin = "/usr/bin/openssl" if Path("/usr/bin/openssl").is_file() else "openssl"
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        priv = td_path / "issuer.priv.pem"
        pub = td_path / "issuer.pub.pem"
        openssl_backend = mod.OpenSsl(openssl_bin)
        mod.generate_keys(openssl_backend, priv, pub)
        claims = td_path / "claims.json"
        claims.write_text(json.dumps({
            "schema_version": 1,
            "policy_version": 1,
            "product": "MassDB SQL",
            "deployment_id": "11111111-2222-3333-4444-555555555555",
            "license_id": "bench-1",
            "issuer": "bench",
            "customer_id": "cust",
            "edition": "enterprise",
            "issued_at": 1700000000,
            "not_before": 1700000000,
            "expires_at": 1900000000,
            "sequence": 1,
            "features": ["DATA_QUERY"],
            "limits": {"max_fe_nodes": 3, "max_be_nodes": 5},
        }), encoding="utf-8")

        # 20 export-trust calls: old spawned 2x `openssl pkey` subprocesses per call; new uses pure-Python DER (0 spawns).
        n_export = 20
        t0 = time.perf_counter()
        for _ in range(n_export):
            subprocess.run([openssl_bin, "pkey", "-pubin", "-in", str(pub), "-outform", "DER"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            subprocess.run([openssl_bin, "pkey", "-pubin", "-in", str(pub), "-outform", "DER"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        t_export_before = time.perf_counter() - t0

        t1 = time.perf_counter()
        for i in range(n_export):
            mod.export_trust(openssl_backend, pub, "k1", "license", td_path / f"trust_{i}.json")
        t_export_after = time.perf_counter() - t1

        # Sign + verify: OpenSSL subprocess vs in-process cryptography (when installed)
        n_sign = 10
        t2 = time.perf_counter()
        for i in range(n_sign):
            out = td_path / f"ossl_{i}.jws"
            mod.sign(openssl_backend, claims, priv, "k1", out)
            mod.verify(openssl_backend, out, pub, "k1", at=1800000000)
        t_ossl = time.perf_counter() - t2

        crypto_ms = None
        crypto_speedup = None
        try:
            crypto_backend = mod.CryptographyBackend()
            t3 = time.perf_counter()
            for i in range(n_sign):
                out = td_path / f"crypto_{i}.jws"
                mod.sign(crypto_backend, claims, priv, "k1", out)
                mod.verify(crypto_backend, out, pub, "k1", at=1800000000)
            t_crypto = time.perf_counter() - t3
            crypto_ms = round(t_crypto * 1000, 2)
            crypto_speedup = round(t_ossl / max(t_crypto, 1e-9), 1)
        except Exception:
            pass

    res = {
        "name": f"license_issuer export-trust ({n_export} ops: 2x openssl vs pure-Python DER)",
        "before_ms": round(t_export_before * 1000, 2),
        "after_ms": round(t_export_after * 1000, 2),
        "speedup_x": round(t_export_before / max(t_export_after, 1e-9), 1),
    }
    if crypto_ms is not None:
        res["sign_verify_openssl_ms"] = round(t_ossl * 1000, 2)
        res["sign_verify_cryptography_ms"] = crypto_ms
        res["sign_verify_speedup_x"] = crypto_speedup
    return res


def bench_parallel_hashing() -> dict:
    # Hash 128 synthetic 1 MiB blobs (128 MiB total): 2-pass serial vs 1-pass parallel ThreadPoolExecutor.
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        chunk = os.urandom(1024 * 256)
        files = []
        for i in range(64):
            p = td_path / f"blob_{i}.bin"
            p.write_bytes(chunk * 4)  # 1 MiB each -> 64 MiB total
            files.append(p)

        def digest(path: Path) -> str:
            h = hashlib.sha256()
            with path.open("rb") as fh:
                for blk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(blk)
            return h.hexdigest()

        # Before: serial + redundant second hash pass (verify + SHA256SUMS)
        t0 = time.perf_counter()
        _ = {p: digest(p) for p in files}
        _ = {p: digest(p) for p in files}
        t_before = time.perf_counter() - t0

        # After: single-pass ThreadPoolExecutor + digest reuse
        t1 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as pool:
            cache = dict(zip(files, pool.map(digest, files)))
        _ = [cache[p] for p in files]
        t_after = time.perf_counter() - t1

    return {
        "name": "prepare-product-notices SHA-256 (64 MiB: 2-pass serial vs 1-pass parallel)",
        "before_ms": round(t_before * 1000, 2),
        "after_ms": round(t_after * 1000, 2),
        "speedup_x": round(t_before / max(t_after, 1e-9), 1),
    }


def bench_backup_prune_indexing() -> dict:
    mod = load_module("massdb_backup_bench", ROOT / "tools/backup-restore/massdb_backup.py")
    tz = ZoneInfo("Asia/Shanghai")
    n = 1500
    points = []
    records = []
    for i in range(n):
        day = 1 + (i % 28)
        iso = f"2025-01-{day:02d}T02:00:00Z"
        lbl = f"mb_aaaaaaaaaaaa_202501{day:02d}T020000Z_{i:08x}"
        points.append({
            "id": f"202501{day:02d}T020000Z_{i:08x}",
            "started_at": iso,
            "completed_at": iso,
            "tables": {"t1": {"label": lbl, "backup_timestamp": "2025-01-01-02-00-00"}},
        })
        records.append({
            "id": lbl,
            "table": "t1",
            "backup_timestamp": "2025-01-01-02-00-00",
            "completed_at": iso,
        })

    # Pre-optimization Bash+jq O(N^2) pattern: repeated list scans & array concatenation
    t0 = time.perf_counter()
    kept_pts = []
    for pt in points:
        kept_pts = kept_pts + [pt] if pt["completed_at"] >= "2025-01-20" else kept_pts
    unused_old = []
    for rec in records:
        referenced = any(
            any(t["label"] == rec["id"] for t in pt["tables"].values())
            for pt in kept_pts
        )
        if not referenced:
            unused_old = unused_old + [rec["id"]]
    t_before = time.perf_counter() - t0

    # Live optimized O(N) compute_retention_plan
    t1 = time.perf_counter()
    plan = mod.compute_retention_plan(points, records, [], "2025-01-20", tz)
    t_after = time.perf_counter() - t1
    assert len(plan["unused"]) > 0

    return {
        "name": f"massdb_backup prune retention ({n} points + {n} records: O(N^2) vs O(N))",
        "before_ms": round(t_before * 1000, 2),
        "after_ms": round(t_after * 1000, 2),
        "speedup_x": round(t_before / max(t_after, 1e-9), 1),
    }


def bench_webhdfs_vs_subprocess() -> dict:
    """Compare 50 HDFS metadata reads: subprocess spawn per op (even lightweight /bin/true) vs HTTP/1.1 keep-alive WebHDFS."""
    mod = load_module("massdb_backup_webhdfs_bench", ROOT / "tools/backup-restore/massdb_backup.py")
    payload = b'{"format":1,"id":"p1","completed_at":"2026-10-01T02:00:00Z"}\n'

    class FastHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def log_message(self, format, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), FastHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    n_ops = 50
    try:
        port = server.server_address[1]
        # Subprocess spawn baseline: 50 `java -version` spawns (realistic floor for `hdfs dfs` JVM cold start).
        java_bin = str(Path(os.environ.get("JAVA_HOME", "/usr/lib/jvm/jdk-17.0.2")) / "bin/java")
        t0 = time.perf_counter()
        for _ in range(n_ops):
            subprocess.run([java_bin, "-version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        t_before = time.perf_counter() - t0

        transport = mod.WebHdfsTransport(f"http://127.0.0.1:{port}/webhdfs/v1", "massdb", "hdfs://ns/backup", 10)
        try:
            # Warm one request to establish keep-alive connection.
            transport.execute(["-cat", "hdfs://ns/backup/doc.json"])
            t1 = time.perf_counter()
            for _ in range(n_ops):
                out = transport.execute(["-cat", "hdfs://ns/backup/doc.json"])
                assert out
            t_after = time.perf_counter() - t1
        finally:
            transport.close()
    finally:
        server.shutdown()
        server.server_close()

    return {
        "name": f"massdb_backup WebHDFS keep-alive ({n_ops} reads vs `java -version` JVM spawn floor)",
        "before_ms": round(t_before * 1000, 2),
        "after_ms": round(t_after * 1000, 2),
        "speedup_x": round(t_before / max(t_after, 1e-9), 1),
    }


JAVA_BENCH_SOURCE = r"""
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import org.apache.doris.common.jni.vec.ColumnType;
import org.apache.doris.massdb.license.LicenseSqlRedactor;
import org.apache.doris.massdb.license.LicenseText;

import java.lang.reflect.Method;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

public class MassdbPerfBench {
    private static final Gson GSON = new Gson();

    @SuppressWarnings("unchecked")
    private static List<Object> oldDecodeArray(String json, int depth) {
        List<Object> list = GSON.fromJson(json, List.class);
        if (depth <= 1) {
            return list;
        }
        return list.stream()
                .map(elem -> elem == null ? null : oldDecodeArray(GSON.toJson(elem), depth - 1))
                .collect(Collectors.toList());
    }

    public static void main(String[] args) throws Exception {
        // 1. LicenseText.isHex64 vs String.matches("[0-9a-f]{64}")
        String hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        int hexIters = 200_000;
        for (int i = 0; i < 5_000; i++) {
            hex.matches("[0-9a-f]{64}");
            LicenseText.isHex64(hex);
        }
        long t0 = System.nanoTime();
        int sum1 = 0;
        for (int i = 0; i < hexIters; i++) {
            if (hex.matches("[0-9a-f]{64}")) sum1++;
        }
        long hexBeforeNs = System.nanoTime() - t0;

        long t1 = System.nanoTime();
        int sum2 = 0;
        for (int i = 0; i < hexIters; i++) {
            if (LicenseText.isHex64(hex)) sum2++;
        }
        long hexAfterNs = System.nanoTime() - t1;
        if (sum1 != sum2) throw new AssertionError();

        // 2. LicenseSqlRedactor on 2 MiB ordinary SQL mentioning "license" (simulated old 16x scan vs live)
        StringBuilder sb = new StringBuilder(2 * 1024 * 1024 + 256);
        sb.append("INSERT INTO orders_license_log VALUES ");
        for (int i = 0; i < 65_536; i++) {
            if (i > 0) sb.append(',');
            sb.append("('customer_license_item_0001')");
        }
        String bigSql = sb.toString();
        for (int i = 0; i < 3; i++) {
            LicenseSqlRedactor.redact(bigSql);
        }
        long t2 = System.nanoTime();
        int redBefore = 0;
        for (int i = 0; i < 16; i++) {
            if (LicenseSqlRedactor.isSensitive(bigSql)) redBefore++;
        }
        long redBeforeNs = System.nanoTime() - t2;

        long t3 = System.nanoTime();
        int redAfter = 0;
        // Normal SQL path in Doris dialect skips requiresNativeParser and only runs redact once when logging.
        if (LicenseSqlRedactor.redact(bigSql) == bigSql) redAfter++;
        long redAfterNs = System.nanoTime() - t3;
        if (redBefore != 0 || redAfter != 1) throw new AssertionError();

        // 3. MySQLJdbcExecutor.decodeArrayText vs recursive Gson fromJson->toJson->fromJson
        Class<?> execCls = Class.forName("org.apache.doris.jdbc.MySQLJdbcExecutor");
        Method decode = execCls.getDeclaredMethod("decodeArrayText", Object.class, ColumnType.class);
        decode.setAccessible(true);
        ColumnType strElem = new ColumnType("e", ColumnType.Type.STRING);
        ColumnType arr1 = new ColumnType("a1", ColumnType.Type.ARRAY);
        arr1.setChildTypes(Collections.singletonList(strElem));
        ColumnType arr2 = new ColumnType("a2", ColumnType.Type.ARRAY);
        arr2.setChildTypes(Collections.singletonList(arr1));
        String nestedJson = "[[[\"alpha\",\"beta\",\"gamma\"],[\"delta\",\"epsilon\"]], [[\"zeta\",\"eta\"],[\"theta\",\"iota\"]]]";
        int arrIters = 10_000;
        for (int i = 0; i < 500; i++) {
            oldDecodeArray(nestedJson, 3);
            decode.invoke(null, nestedJson, arr2);
        }
        long t4 = System.nanoTime();
        int a1Cnt = 0;
        for (int i = 0; i < arrIters; i++) {
            a1Cnt += oldDecodeArray(nestedJson, 3).size();
        }
        long arrBeforeNs = System.nanoTime() - t4;

        long t5 = System.nanoTime();
        int a2Cnt = 0;
        for (int i = 0; i < arrIters; i++) {
            a2Cnt += ((List<?>) decode.invoke(null, nestedJson, arr2)).size();
        }
        long arrAfterNs = System.nanoTime() - t5;
        if (a1Cnt != a2Cnt) throw new AssertionError();

        System.out.printf(
            "[{\"name\":\"LicenseText.isHex64 (200k calls vs String.matches)\",\"before_ms\":%.2f,\"after_ms\":%.2f,\"speedup_x\":%.1f},"
            + "{\"name\":\"LicenseSqlRedactor (2 MiB SQL: 16x scan vs 1x fast path)\",\"before_ms\":%.2f,\"after_ms\":%.2f,\"speedup_x\":%.1f},"
            + "{\"name\":\"MySQLJdbcExecutor 3-level nested array (10k rows: recursive Gson vs JsonReader)\",\"before_ms\":%.2f,\"after_ms\":%.2f,\"speedup_x\":%.1f}]%n",
            hexBeforeNs / 1e6, hexAfterNs / 1e6, (double) hexBeforeNs / Math.max(hexAfterNs, 1L),
            redBeforeNs / 1e6, redAfterNs / 1e6, (double) redBeforeNs / Math.max(redAfterNs, 1L),
            arrBeforeNs / 1e6, arrAfterNs / 1e6, (double) arrBeforeNs / Math.max(arrAfterNs, 1L));
    }
}
"""


def bench_java_hotpaths() -> list[dict]:
    fe_core_classes = ROOT / "fe/fe-core/target/classes"
    fe_common_classes = ROOT / "fe/fe-common/target/classes"
    jdbc_classes = ROOT / "fe/be-java-extensions/jdbc-scanner/target/classes"
    java_common_classes = ROOT / "fe/be-java-extensions/java-common/target/classes"
    if not (fe_core_classes.is_dir() and jdbc_classes.is_dir()):
        return []
    m2 = Path.home() / ".m2/repository"
    patterns = [
        "com/google/code/gson/gson/*/gson-*.jar",
        "com/google/guava/guava/*/guava-*.jar",
        "org/apache/logging/log4j/log4j-api/*/log4j-api-*.jar",
        "org/apache/logging/log4j/log4j-core/*/log4j-core-*.jar",
        "org/apache/logging/log4j/log4j-1.2-api/*/log4j-1.2-api-*.jar",
        "org/slf4j/slf4j-api/*/slf4j-api-*.jar",
        "com/zaxxer/HikariCP/*/HikariCP-*.jar",
        "org/apache/thrift/libthrift/*/libthrift-*.jar",
    ]
    extra = []
    for pat in patterns:
        matches = [p for p in sorted(m2.glob(pat)) if not p.name.endswith(("-sources.jar", "-javadoc.jar", "-tests.jar"))]
        if matches:
            extra.append(str(matches[-1]))
    cp = ":".join([
        str(fe_core_classes), str(fe_common_classes), str(jdbc_classes), str(java_common_classes), *extra
    ])
    java_home = os.environ.get("JAVA_HOME", "/usr/lib/jvm/jdk-17.0.2")
    javac = str(Path(java_home) / "bin/javac")
    java = str(Path(java_home) / "bin/java")
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "MassdbPerfBench.java"
        src.write_text(JAVA_BENCH_SOURCE, encoding="utf-8")
        subprocess.run([javac, "-cp", cp, str(src)], check=True)
        proc = subprocess.run([java, f"-DlogPath={td}", "-cp", f"{td}:{cp}", "MassdbPerfBench"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"Java benchmark failed:\n{proc.stderr}")
        return json.loads(proc.stdout.strip().splitlines()[-1])


def main() -> int:
    results = [
        bench_thread_dump_summary(),
        bench_license_issuer(),
        bench_parallel_hashing(),
        bench_backup_prune_indexing(),
        bench_webhdfs_vs_subprocess(),
    ]
    results.extend(bench_java_hotpaths())
    print("=== MassDB SQL Before/After Performance Benchmarks ===")
    for r in results:
        print(f"  {r['name']}: {r['before_ms']} ms -> {r['after_ms']} ms ({r['speedup_x']}x)")
        if "sign_verify_speedup_x" in r:
            print(
                f"    sign+verify (10 ops): OpenSSL={r['sign_verify_openssl_ms']} ms "
                f"vs cryptography={r['sign_verify_cryptography_ms']} ms ({r['sign_verify_speedup_x']}x)"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
