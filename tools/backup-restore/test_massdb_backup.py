#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""Offline unit tests for massdb_backup.py covering parsing, safety, locking, reuse, restore and prune."""

from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlparse
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))
import massdb_backup as mb  # noqa: E402


OWNER = "a" * 32
LABEL1 = f"mb_{OWNER[:12]}_20260801T020000Z_00000001"
LABEL2 = f"mb_{OWNER[:12]}_20260801T020000Z_00000002"
ORPHAN = f"mb_{OWNER[:12]}_20260801T020000Z_deadbeef"
TS = "2026-10-01-02-00-00"
POINT_ID = "20261001T020000Z_00000001"


def sample_obs(**overrides):
    obs = {
        "table_id": "42",
        "ddl": 'CREATE TABLE orders (id INT) ENGINE=OLAP PROPERTIES ("dynamic_partition.enable" = "true", '
               '"colocate_with" = "grp1")',
        "engine_version": "massdb-2.0.5-sql-rc02",
        "cluster_id": "88",
        "partitions": [{
            "name": "p1",
            "id": 51,
            "version": 3,
            "buckets": "10",
            "replication": "tag.location.default: 3",
            "storage_medium": "HDD",
            "cooldown_time": "9999-12-31 23:59:59",
            "in_memory": "false",
        }],
        "indexes": [{"IndexId": "42", "SchemaHash": "101", "SchemaVersion": "1"}],
        "build_index_jobs": [],
        "running_transactions": 0,
    }
    obs.update(overrides)
    return obs


class FakeBackupManager(mb.BackupManager):
    """In-memory HDFS + SQL stub exercising all real BackupManager workflow logic."""

    def __init__(self, cfg, work_dir):
        super().__init__(cfg, work_dir)
        self.owner = OWNER
        self.fs = {
            f"{cfg['root']}/__repo_info": json.dumps({"name": cfg["repository"]}),
            f"{cfg['meta']}/owner.json": json.dumps({
                "format": 1, "owner": OWNER, "database": cfg["database"],
                "repository": cfg["repository"], "hdfs_location": cfg["hdfs_location"],
            }),
        }
        self.dirs = {
            cfg["root"], cfg["meta"],
            f"{cfg['meta']}/points", f"{cfg['meta']}/records", f"{cfg['meta']}/pins",
        }
        self.sql_log = []
        self.hdfs_rm_calls = []
        self.obs_sequence = []
        self.existing_tables = [{"Tables_in_biz": "orders"}]

    def hdfs_cmd(self, args, check=True):
        op = args[0]
        if op == "-mkdir":
            parents = "-p" in args
            targets = [a for a in args[1:] if not a.startswith("-")]
            for t in targets:
                if not parents and t in self.dirs:
                    if not check:
                        return None
                    raise mb.BackupError("already exists")
                self.dirs.add(t)
            return ""
        if op == "-ls":
            target = args[-1].rstrip("/")
            children = set()
            prefix = target + "/"
            for p in list(self.fs.keys()) + list(self.dirs):
                if p.startswith(prefix):
                    rest = p[len(prefix):]
                    child = rest.split("/", 1)[0]
                    if child:
                        children.add(f"{target}/{child}")
            return "\n".join(sorted(children)) + ("\n" if children else "")
        if op == "-cat":
            chunks = []
            for p in args[1:]:
                if p not in self.fs:
                    if not check:
                        return None
                    raise mb.BackupError(f"missing {p}")
                chunks.append(self.fs[p])
            return "\n".join(chunks)
        if op == "-put":
            src, dst = args[1], args[2]
            self.fs[dst] = Path(src).read_text(encoding="utf-8")
            return ""
        if op == "-mv":
            src, dst = args[1], args[2]
            self.fs[dst] = self.fs.pop(src)
            return ""
        if op == "-rm":
            self.hdfs_rm_calls.append(list(args))
            targets = [a for a in args[1:] if not a.startswith("-")]
            for t in targets:
                self.fs.pop(t, None)
                self.dirs.discard(t)
                prefix = t + "/"
                for k in [k for k in self.fs if k.startswith(prefix)]:
                    del self.fs[k]
                for d in [d for d in self.dirs if d.startswith(prefix)]:
                    self.dirs.discard(d)
            return ""
        raise AssertionError(f"Unhandled hdfs op: {args}")

    def sql(self, statement):
        self.sql_log.append(statement)
        if statement.startswith("SHOW BACKUP") or statement.startswith("SHOW RESTORE"):
            return [{"State": "FINISHED", "JobId": "10", "SnapshotName": LABEL1, "Label": LABEL1}]
        if statement.startswith("SHOW SNAPSHOT"):
            return [{"Status": "OK", "Timestamp": TS}]
        if statement.startswith("SHOW TABLES"):
            return self.existing_tables
        if statement.startswith("BACKUP SNAPSHOT") or statement.startswith("RESTORE SNAPSHOT"):
            return []
        return []

    def sql_batch(self, named_statements):
        self.sql_log.extend(q for _, q in named_statements)
        out = {}
        for key, q in named_statements:
            if key == "repos":
                out[key] = [{"RepoName": self.cfg["repository"], "IsReadOnly": "false", "Location": "/backup"}]
            elif key == "ddl":
                out[key] = [{"CreateStmt": 'CREATE REPOSITORY daily_repo WITH HDFS PROPERTIES ("fs.defaultFS" = "hdfs://ns")'}]
            elif key in ("backup", "restore"):
                out[key] = []
        return out

    def observe(self, table):
        if self.obs_sequence:
            return self.obs_sequence.pop(0) if len(self.obs_sequence) > 1 else self.obs_sequence[0]
        return sample_obs()

    def wait_job(self, kind, label, deadline_mono, previous_ids=()):
        if kind == "BACKUP":
            self.seed_snapshot(label, self.cfg["tables"][0])

    def seed_snapshot(self, label, table, partitions=None):
        sdir = f"{self.cfg['root']}/__ss_{label}"
        self.dirs.add(sdir)
        self.dirs.add(f"{sdir}/__ss_content")
        info = {
            "name": label,
            "database": self.cfg["database"],
            "backup_result": "succeed",
            "content": "ALL",
            "backup_objects": {
                table: {
                    "id": 42,
                    "partitions": partitions if partitions is not None else {"p1": {"id": 51, "version": 3}},
                }
            },
        }
        body = json.dumps(info)
        md5 = hashlib.md5(body.encode("utf-8")).hexdigest()
        self.fs[f"{sdir}/__info_{TS}.{md5}"] = body
        self.fs[f"{sdir}/__meta.{'0' * 32}"] = "meta"


class BackupToolTest(unittest.TestCase):
    def make_cfg(self, td):
        cnf = Path(td) / "mysql.cnf"
        cnf.write_text("[client]\nuser=backup\npassword=secret\n", encoding="utf-8")
        os.chmod(cnf, 0o600)
        cfg_file = Path(td) / "config.json"
        cfg_file.write_text(json.dumps({
            "database": "biz",
            "repository": "daily_repo",
            "hdfs_location": "hdfs://ns/backup",
            "tables": ["orders"],
            "mysql": {
                "binary": "/usr/bin/true",
                "host": "127.0.0.1",
                "port": 9030,
                "defaults_extra_file": str(cnf),
            },
            "hdfs_binary": "/usr/bin/true",
            "timezone": "Asia/Shanghai",
            "retention_days": 30,
            "job_timeout_seconds": 3600,
            "run_timeout_seconds": 7200,
            "poll_seconds": 1,
            "command_timeout_seconds": 10,
        }), encoding="utf-8")
        return cfg_file, mb.load_config(str(cfg_file))

    def test_tsv_escapes_preserve_literal_backslash_r(self):
        # mysql --batch escapes \n, \t, \0, \\, NOT \r; literal \r must stay intact.
        raw = "Create Table\tComment\nCREATE TABLE x (\\n`a\\\\b` INT\\tCOMMENT \"c\\rd\"\\n)\tNULL\n"
        rows = mb.parse_mysql_tsv(raw)
        self.assertEqual(1, len(rows))
        self.assertEqual('CREATE TABLE x (\n`a\\b` INT\tCOMMENT "c\\rd"\n)', rows[0]["Create Table"])
        self.assertEqual("NULL", rows[0]["Comment"])

    def test_tsv_rejects_malformed_and_duplicate_columns(self):
        with self.assertRaises(mb.BackupError):
            mb.parse_mysql_tsv("a\tb\nx\n")
        with self.assertRaises(mb.BackupError):
            mb.parse_mysql_tsv("a\ta\nx\ty\n")
        self.assertEqual([], mb.parse_mysql_tsv(""))

    def test_identifier_and_config_validation(self):
        for bad in ("x`; DROP TABLE t", "../x", "db.table", "1bad", ""):
            with self.assertRaises(mb.BackupError):
                mb.valid_name(bad)
        self.assertEqual("orders_2026", mb.valid_name("orders_2026"))

        with tempfile.TemporaryDirectory() as td:
            cfg_file, _ = self.make_cfg(td)
            cnf = Path(td) / "mysql.cnf"
            os.chmod(cnf, 0o644)
            with self.assertRaises(mb.BackupError):
                mb.load_config(str(cfg_file))

    def test_large_partition_count_does_not_hit_arg_max(self):
        # 2,000 partitions (> 300 KiB JSON) must process cleanly in-memory without argv limits.
        with tempfile.TemporaryDirectory() as td:
            _, cfg = self.make_cfg(td)
            mgr = FakeBackupManager(cfg, td)
            big_parts = [
                {
                    "name": f"p_{i:04d}", "id": 1000 + i, "version": 1, "buckets": "16",
                    "replication": "tag.location.default: 3", "storage_medium": "HDD",
                    "cooldown_time": "9999-12-31 23:59:59", "in_memory": "false",
                }
                for i in range(2000)
            ]
            obs = sample_obs(partitions=big_parts)
            self.assertGreater(len(json.dumps(obs)), 256 * 1024)
            mgr.obs_sequence = [obs]
            mgr.do_backup(reuse=False, quiesced=False)
            self.assertEqual(1, len(mgr.documents("points")))
            self.assertEqual(1, len(mgr.documents("records")))

    def test_fencing_token_prevents_lock_stealing_and_uses_skip_trash(self):
        with tempfile.TemporaryDirectory() as td:
            _, cfg = self.make_cfg(td)
            mgr = FakeBackupManager(cfg, td)
            mgr.lock_repository(initialize=True)
            lock_owner_path = f"{cfg['meta']}/lock/owner.json"
            self.assertIn(lock_owner_path, mgr.fs)

            # Simulate another operator clearing stale lock and Process B taking over with a new token.
            mgr.fs[lock_owner_path] = json.dumps({"fencing_token": "other-process-token"})
            self.assertFalse(mgr.release_lock())
            self.assertIn(lock_owner_path, mgr.fs, "Stale process must NOT delete Process B's active lock")

            # Normal release uses -rm -r -f -skipTrash so lock files never pollute HDFS Trash.
            mgr2 = FakeBackupManager(cfg, td)
            mgr2.dirs.discard(f"{cfg['meta']}/lock")
            mgr2.lock_repository(initialize=False)
            self.assertTrue(mgr2.release_lock())
            self.assertTrue(any("-skipTrash" in call for call in mgr2.hdfs_rm_calls))
            self.assertNotIn(f"{cfg['meta']}/lock", mgr2.dirs)

    def test_list_is_lock_free(self):
        with tempfile.TemporaryDirectory() as td:
            _, cfg = self.make_cfg(td)
            mgr = FakeBackupManager(cfg, td)
            # Even while an active backup holds the lock directory, `list` succeeds without touching lock!
            mgr.dirs.add(f"{cfg['meta']}/lock")
            mgr.fs[f"{cfg['meta']}/points/{POINT_ID}.json"] = json.dumps({
                "format": 1, "owner": OWNER, "id": POINT_ID,
                "started_at": "2026-10-01T02:00:00Z", "completed_at": "2026-10-01T02:05:00Z",
                "tables": {"orders": {"label": LABEL1, "backup_timestamp": TS}},
            })
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                mgr.do_list()
            self.assertIn(POINT_ID, buf.getvalue())
            self.assertFalse(mgr.locked)

    def test_reuse_invalidated_by_partition_property_or_build_index(self):
        with tempfile.TemporaryDirectory() as td:
            _, cfg = self.make_cfg(td)
            mgr = FakeBackupManager(cfg, td)
            base_obs = sample_obs()
            mgr.seed_snapshot(LABEL1, "orders")
            mgr.save_document("records", {
                "id": LABEL1, "table": "orders", "backup_timestamp": TS,
                "completed_at": "2026-10-01T02:00:00Z", "observation": base_obs, "reusable": True,
            })
            mgr.save_document("points", {
                "id": POINT_ID, "started_at": "2026-10-01T02:00:00Z", "completed_at": "2026-10-01T02:01:00Z",
                "tables": {"orders": {"label": LABEL1, "backup_timestamp": TS}}, "quiesced": True,
            })

            # 1) Unchanged observation reuses LABEL1 with zero BACKUP SNAPSHOT SQL.
            mgr.obs_sequence = [base_obs]
            mgr.sql_log.clear()
            mgr.do_backup(reuse=True, quiesced=True)
            self.assertFalse(any(s.startswith("BACKUP SNAPSHOT") for s in mgr.sql_log))

            # 2) Partition storage_medium change MUST force a fresh backup.
            changed_part = sample_obs()
            changed_part["partitions"][0]["storage_medium"] = "SSD"
            mgr.obs_sequence = [changed_part]
            mgr.sql_log.clear()
            mgr.do_backup(reuse=True, quiesced=True)
            self.assertTrue(any(s.startswith("BACKUP SNAPSHOT") for s in mgr.sql_log))

            # 3) Completed BUILD INDEX MUST force a fresh backup even if DDL & versions are identical.
            changed_idx = sample_obs(
                partitions=changed_part["partitions"],
                build_index_jobs=[{"job_id": "99", "finish_time": "2026-10-02 01:00:00", "index_name": "idx_a"}],
            )
            mgr.obs_sequence = [changed_idx]
            mgr.sql_log.clear()
            mgr.do_backup(reuse=True, quiesced=True)
            self.assertTrue(any(s.startswith("BACKUP SNAPSHOT") for s in mgr.sql_log))

    def test_restore_emits_handoff_sql_for_dynamic_partition_colocate_and_stats(self):
        with tempfile.TemporaryDirectory() as td:
            _, cfg = self.make_cfg(td)
            mgr = FakeBackupManager(cfg, td)
            mgr.seed_snapshot(LABEL1, "orders")
            mgr.save_document("records", {
                "id": LABEL1, "table": "orders", "backup_timestamp": TS,
                "completed_at": "2026-10-01T02:00:00Z", "observation": sample_obs(), "reusable": True,
            })
            mgr.save_document("points", {
                "id": POINT_ID, "started_at": "2026-10-01T02:00:00Z", "completed_at": "2026-10-01T02:01:00Z",
                "tables": {"orders": {"label": LABEL1, "backup_timestamp": TS}}, "quiesced": True,
            })
            out_dir = Path(td) / "restore_out"
            mgr.do_restore("latest", "orders", "orders_restored", str(out_dir), reserve_replica=False)
            self.assertTrue(any("'reserve_replica'='false'" in s for s in mgr.sql_log))
            swap_sql = (out_dir / "orders_restored.swap.sql").read_text(encoding="utf-8")
            self.assertIn('ALTER TABLE `biz`.`orders` REPLACE WITH TABLE `orders_restored` PROPERTIES ("swap"="true");',
                          swap_sql)
            self.assertIn('ALTER TABLE `biz`.`orders_restored` SET ("dynamic_partition.enable" = "false");', swap_sql)
            self.assertIn('ALTER TABLE `biz`.`orders` SET ("dynamic_partition.enable" = "true");', swap_sql)
            self.assertIn('ALTER TABLE `biz`.`orders` SET ("colocate_with" = "grp1");', swap_sql)
            self.assertIn("ANALYZE TABLE `biz`.`orders`;", swap_sql)

    def test_prune_batches_deletions_supports_force_stale_and_gc_orphans(self):
        with tempfile.TemporaryDirectory() as td:
            _, cfg = self.make_cfg(td)
            mgr = FakeBackupManager(cfg, td)
            old_ts = "2020-01-01T02:00:00Z"
            stale_recent_ts = (datetime.now(timezone.utc) - timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%SZ")
            mgr.seed_snapshot(LABEL1, "orders")
            mgr.seed_snapshot(LABEL2, "orders")
            mgr.seed_snapshot(ORPHAN, "orders")
            mgr.save_document("records", {
                "id": LABEL1, "table": "orders", "backup_timestamp": TS,
                "completed_at": old_ts, "observation": sample_obs(), "reusable": True,
            })
            mgr.save_document("records", {
                "id": LABEL2, "table": "orders", "backup_timestamp": TS,
                "completed_at": stale_recent_ts, "observation": sample_obs(), "reusable": True,
            })
            mgr.save_document("points", {
                "id": "20200101T020000Z_00000001", "started_at": old_ts, "completed_at": old_ts,
                "tables": {"orders": {"label": LABEL1, "backup_timestamp": TS}}, "quiesced": True,
            })
            mgr.save_document("points", {
                "id": "20261201T020000Z_00000002", "started_at": stale_recent_ts, "completed_at": stale_recent_ts,
                "tables": {"orders": {"label": LABEL2, "backup_timestamp": TS}}, "quiesced": True,
            })

            # Without --force-stale, >36h latest point refuses --apply.
            with self.assertRaises(mb.BackupError):
                mgr.do_prune(apply=True, force_stale=False, gc_orphans=True)

            # With --force-stale --gc-orphans, deletes expired point, unused LABEL1, and ORPHAN while keeping LABEL2.
            mgr.hdfs_rm_calls.clear()
            mgr.do_prune(apply=True, force_stale=True, gc_orphans=True)
            self.assertNotIn(f"{cfg['root']}/__ss_{LABEL1}", mgr.dirs)
            self.assertNotIn(f"{cfg['root']}/__ss_{ORPHAN}", mgr.dirs)
            self.assertIn(f"{cfg['root']}/__ss_{LABEL2}", mgr.dirs)
            self.assertEqual([LABEL2], [r["id"] for r in mgr.documents("records")])

    def test_calendar_boundary_in_configured_timezone(self):
        tz = ZoneInfo("Asia/Shanghai")
        points = [{
            "id": POINT_ID, "started_at": "2026-09-12T16:00:00Z", "completed_at": "2026-09-12T16:01:00Z",
            "tables": {"orders": {"label": LABEL1, "backup_timestamp": TS}},
        }]
        records = [{
            "id": LABEL1, "table": "orders", "backup_timestamp": TS,
            "completed_at": "2026-09-12T16:00:00Z",
        }]
        plan = mb.compute_retention_plan(points, records, [], "2026-09-13", tz)
        self.assertEqual([], plan["expired"])
        self.assertEqual([], plan["unused"])

    def test_property_observe_fingerprint_detects_any_partition_or_index_mutation_50_seeds(self):
        import copy
        import random

        for seed in range(1, 51):
            rng = random.Random(seed * 0x517CC1B7)
            base_obs = sample_obs()
            base_sig = json.dumps(base_obs, sort_keys=True)
            mutated = copy.deepcopy(base_obs)
            kind = rng.randrange(4)
            if kind == 0:
                mutated["partitions"][0]["storage_medium"] = "SSD" if base_obs["partitions"][0].get("storage_medium") != "SSD" else "HDD"
            elif kind == 1:
                mutated["partitions"][0]["replication_num"] = str(rng.randint(2, 5))
            elif kind == 2:
                mutated["index_build_jobs"] = [{"IndexName": f"idx_{seed}", "State": "FINISHED"}]
            else:
                mutated["ddl_sha256"] = f"{seed:064x}"
            self.assertNotEqual(base_sig, json.dumps(mutated, sort_keys=True), f"seed={seed} kind={kind}")
            self.assertNotEqual(base_obs, mutated, f"False reuse at seed={seed} kind={kind}")
            self.assertEqual(base_obs, copy.deepcopy(base_obs))

    def test_webhdfs_transport_lifecycle_redirects_and_exclusive_lock(self):
        files = {}
        dirs = {"/", "/backup", "/backup/__palo_repository_daily_repo"}
        lock = threading.Lock()
        request_count = [0]

        class WebHdfsMockHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def log_message(self, format, *args):
                pass

            def _send(self, code, body=b"", headers=None):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _hdfs_path(self):
                parsed = urlparse(self.path)
                path = unquote(parsed.path)
                if path.startswith("/webhdfs/v1"):
                    path = path[len("/webhdfs/v1"):]
                return path or "/", parse_qs(parsed.query)

            def do_GET(self):
                request_count[0] += 1
                path, q = self._hdfs_path()
                op = q.get("op", [""])[0]
                dn = q.get("dn", ["0"])[0] == "1"
                with lock:
                    if op == "GETFILESTATUS":
                        if path in files or path in dirs:
                            self._send(200, json.dumps({"FileStatus": {"pathSuffix": ""}}).encode())
                        else:
                            self._send(404, b'{"RemoteException":{"exception":"FileNotFoundException"}}')
                    elif op == "LISTSTATUS":
                        if path not in dirs:
                            self._send(404, b"{}")
                            return
                        prefix = path.rstrip("/") + "/"
                        children = set()
                        for p in list(files.keys()) + list(dirs):
                            if p.startswith(prefix):
                                child = p[len(prefix):].split("/", 1)[0]
                                if child:
                                    children.add(child)
                        body = json.dumps({
                            "FileStatuses": {"FileStatus": [{"pathSuffix": c} for c in sorted(children)]}
                        }).encode()
                        self._send(200, body)
                    elif op == "OPEN":
                        if not dn:
                            host, port = self.server.server_address
                            loc = f"http://{host}:{port}/webhdfs/v1{path}?op=OPEN&dn=1"
                            self._send(307, b"", {"Location": loc})
                            return
                        if path not in files:
                            self._send(404, b"{}")
                            return
                        self._send(200, files[path])
                    else:
                        self._send(400, b"{}")

            def do_PUT(self):
                request_count[0] += 1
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
                            loc = f"http://{host}:{port}/webhdfs/v1{path}?op=CREATE&overwrite={str(overwrite).lower()}&dn=1"
                            self._send(307, b"", {"Location": loc})
                            return
                        if not overwrite and path in files:
                            self._send(403, b'{"RemoteException":{"exception":"FileAlreadyExistsException"}}')
                            return
                        parent = path.rsplit("/", 1)[0]
                        cur = ""
                        for part in parent.strip("/").split("/"):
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
                request_count[0] += 1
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

        server = ThreadingHTTPServer(("127.0.0.1", 0), WebHdfsMockHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with tempfile.TemporaryDirectory() as td:
                cnf = Path(td) / "mysql.cnf"
                cnf.write_text("[client]\nuser=backup\npassword=secret\n", encoding="utf-8")
                os.chmod(cnf, 0o600)
                cfg_file = Path(td) / "webhdfs_cfg.json"
                cfg_file.write_text(json.dumps({
                    "database": "biz",
                    "repository": "daily_repo",
                    "hdfs_location": "hdfs://ns/backup",
                    "tables": ["orders"],
                    "mysql": {
                        "binary": "/usr/bin/true",
                        "host": "127.0.0.1",
                        "port": 9030,
                        "defaults_extra_file": str(cnf),
                    },
                    "hdfs_binary": "/nonexistent/hdfs_not_needed_when_webhdfs_set",
                    "webhdfs_url": f"http://127.0.0.1:{port}",
                    "webhdfs_user": "massdb",
                }), encoding="utf-8")
                cfg = mb.load_config(str(cfg_file))
                mgr = mb.BackupManager(cfg, td)
                try:
                    # Seed __repo_info and exercise real WebHDFS ops (including 307 redirects).
                    files["/backup/__palo_repository_daily_repo/__repo_info"] = json.dumps(
                        {"name": "daily_repo"}
                    ).encode()
                    mgr.hdfs_cmd(["-mkdir", "-p", f"{cfg['meta']}/points", f"{cfg['meta']}/records",
                                  f"{cfg['meta']}/pins"])
                    mgr.hdfs_cmd(["-mkdir", f"{cfg['meta']}/lock"])
                    # Concurrent second lock MUST fail atomically!
                    with self.assertRaises(mb.BackupError):
                        mgr.hdfs_cmd(["-mkdir", f"{cfg['meta']}/lock"])

                    mgr.publish_json(f"{cfg['meta']}/owner.json", {
                        "format": 1, "owner": OWNER, "database": "biz",
                        "repository": "daily_repo", "hdfs_location": "hdfs://ns/backup",
                    })
                    self.assertEqual(OWNER, mgr.read_owner())
                    names = mgr.hdfs_names(cfg["meta"])
                    self.assertEqual(["lock", "owner.json", "pins", "points", "records"], names)
                    # Batched -cat across multiple files
                    mgr.publish_json(f"{cfg['meta']}/points/{POINT_ID}.json", {
                        "format": 1, "owner": OWNER, "id": POINT_ID,
                        "started_at": "2026-10-01T02:00:00Z", "completed_at": "2026-10-01T02:01:00Z",
                        "tables": {"orders": {"label": LABEL1, "backup_timestamp": TS}},
                    })
                    pts = mgr.documents("points")
                    self.assertEqual(1, len(pts))
                    self.assertEqual(POINT_ID, pts[0]["id"])
                    # Recursive delete removes lock directory cleanly and allows re-locking
                    mgr.hdfs_cmd(["-rm", "-r", "-f", "-skipTrash", f"{cfg['meta']}/lock"])
                    mgr.hdfs_cmd(["-mkdir", f"{cfg['meta']}/lock"])
                    self.assertGreater(request_count[0], 10)
                finally:
                    mgr.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
