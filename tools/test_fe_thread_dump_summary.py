#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

import contextlib
import importlib.util
import io
from pathlib import Path
import random
import re
import sys
import unittest


def load_summary_module():
    path = Path(__file__).resolve().parent / "fe-thread-dump-summary.py"
    spec = importlib.util.spec_from_file_location("fe_thread_dump_summary", path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FeThreadDumpSummaryPropertyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_summary_module()

    def test_property_grouped_focus_equals_bruteforce_oracle_and_preserves_deadlocks_50_seeds(self):
        frame_pool = [
            "org.apache.doris.persist.EditLog.logEdit(EditLog.java:100)",
            "org.apache.doris.transaction.GlobalTransactionMgr.commit(GlobalTransactionMgr.java:200)",
            "com.sleepycat.je.Environment.sync(Environment.java:300)",
            "org.apache.doris.metric.MetricRepo.getMetric(MetricRepo.java:50)",
            "org.apache.logging.log4j.core.async.AsyncLogger.log(AsyncLogger.java:80)",
            "org.apache.doris.transaction.PublishVersionDaemon.run(PublishVersionDaemon.java:90)",
            "org.apache.thrift.server.TThreadPoolServer.serve(TThreadPoolServer.java:120)",
            "java.lang.Object.wait(Native Method)",
        ]
        name_pool = ["EditLog-Flusher", "timePrinter", "thrift-server-pool-1", "worker", "PUBLISH_VERSION"]
        states = ["RUNNABLE", "BLOCKED", "WAITING", "TIMED_WAITING"]

        for seed in range(1, 51):
            rng = random.Random(seed * 0x9E3779B9)
            unique_stacks = [
                tuple(rng.sample(frame_pool, k=rng.randint(1, 4)))
                for _ in range(rng.randint(2, 6))
            ]
            lines = ["2026-12-05 12:00:00\n", "Full thread dump OpenJDK 64-Bit Server VM:\n\n"]
            n_threads = rng.randint(5, 30)
            for idx in range(n_threads):
                tname = f"{rng.choice(name_pool)}-{idx}"
                tid = f"0x{0x1000 + idx:x}"
                # Exercise both JDK 17 hex nid and JDK 21 decimal nid.
                nid = f"0x{0x2000 + idx:x}" if rng.random() < 0.5 else str(20000 + idx)
                st = rng.choice(states)
                stack = rng.choice(unique_stacks)
                lines.append(f'"{tname}" #{idx + 1} daemon prio=5 tid={tid} nid={nid} runnable\n')
                lines.append(f"   java.lang.Thread.State: {st}\n")
                for frame in stack:
                    lines.append(f"\tat {frame}\n")
                lines.append(f"\t- waiting to lock <0x00000007{idx % 3:08x}> (a java.lang.Object)\n\n")

            has_deadlock = rng.random() < 0.7
            deadlock_marker = f"deadlock_marker_seed_{seed}"
            if has_deadlock:
                lines.append("Found one Java-level deadlock:\n")
                lines.append("=============================\n")
                lines.append(f'"{deadlock_marker}": waiting to lock monitor 0x00007f000001\n')
                lines.append("Found 1 deadlock.\n")

            blocks, _warnings, deadlock_lines = self.mod.parse_dump(io.StringIO("".join(lines)), keep_raw=True)
            self.assertEqual(n_threads, len(blocks), f"seed={seed}")
            if has_deadlock:
                joined_dl = "\n".join(text for _, text in deadlock_lines)
                self.assertIn(deadlock_marker, joined_dl, f"Deadlock dropped at seed={seed}")
            else:
                self.assertEqual([], deadlock_lines)

            # Verify deduplicated FOCUS summary output matches an independent brute-force per-thread oracle.
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.mod.print_summary(blocks, top=10, frame_count=5, deadlock_lines=deadlock_lines)
            rendered = buf.getvalue()
            if has_deadlock:
                self.assertIn(deadlock_marker, rendered)
            for label, pattern in self.mod.FOCUS:
                expected_count = sum(
                    1 for b in blocks
                    if pattern.search(b.name) or any(pattern.search(f) for f in b.frames)
                )
                m = re.search(rf"^\s*{re.escape(label)}:\s+(\d+)\b", rendered, re.M)
                if expected_count == 0:
                    if m is not None:
                        self.assertEqual(0, int(m.group(1)), f"FOCUS mismatch for {label} at seed={seed}")
                else:
                    self.assertIsNotNone(m, f"Missing FOCUS line for {label} at seed={seed}:\n{rendered}")
                    self.assertEqual(expected_count, int(m.group(1)), f"FOCUS mismatch for {label} at seed={seed}")

            # Verify --lock address extraction ignores header tid/nid and matches actual monitor addresses.
            for idx in range(min(3, n_threads)):
                target_addr = int(f"0x00000007{idx:08x}", 16)
                expected_holders = [b.name for b in blocks if target_addr in b.lock_addresses]
                self.assertTrue(len(expected_holders) >= 1)
                header_tid = int(f"0x{0x1000 + idx:x}", 16)
                for b in blocks:
                    self.assertNotIn(header_tid, b.lock_addresses)


if __name__ == "__main__":
    unittest.main()
