#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""MassDB SQL daily per-table HDFS backup and restore scheduler (Python 3 stdlib only).

Preserves the existing config schema, CLI interface, and HDFS metadata layout
(_massdb_backup/{owner.json,points,records,pins,lock}) while eliminating Bash ARG_MAX
crashes, O(N^2) jq loops, unbatched HDFS JVM storms, lock-stealing races,
false-reuse gaps (partition properties / BUILD INDEX), and restore-swap blind spots.
"""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
HDFS_URI_RE = re.compile(r"^hdfs://[A-Za-z0-9._:-]+/[A-Za-z0-9_./-]+$")
UPLOAD_ENTRY_RE = re.compile(r"^\.upload_[0-9a-f]{32}(\._COPYING_)?$")
DOC_FILE_RE = re.compile(r"^[A-Za-z0-9_-]+\.json$")
POINT_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}$")
OWNER_HEX_RE = re.compile(r"^[0-9a-f]{32}$")
ISO_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
BACKUP_TS_RE = re.compile(r"^[0-9]{4}(-[0-9]{2}){5}$")
META_FILE_RE = re.compile(r"^__meta\.[0-9a-f]{32}$")
DEFAULT_FS_RE = re.compile(r'"fs\.defaultFS"\s*=\s*"([^"\\]+)"')
ZONE_RE = re.compile(r"^[A-Za-z0-9_+/-]+$")

# mysql --batch only escapes \n, \t, \0, and \\ (NOT \r).
_TSV_ESCAPE_RE = re.compile(r"\\(.)")
_TSV_UNESCAPE_MAP = {"n": "\n", "t": "\t", "0": "\x00", "\\": "\\"}

HDFS_CAT_BATCH_SIZE = 100
HDFS_RM_BATCH_SIZE = 50
STALE_PRUNE_MAX_AGE_SECONDS = 36 * 3600


class BackupError(RuntimeError):
    """Expected operational or validation error."""


def log(message):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"{ts} {message}", file=sys.stderr, flush=True)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_token():
    return secrets.token_hex(16)


def new_id():
    return f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(4)}"


def valid_name(name):
    if not isinstance(name, str) or not IDENT_RE.match(name):
        raise BackupError(f"Invalid SQL identifier: {name}")
    return name


def decode_tsv_cell(cell):
    return _TSV_ESCAPE_RE.sub(lambda m: _TSV_UNESCAPE_MAP.get(m.group(1), m.group(0)), cell)


def parse_mysql_tsv(text):
    """Parse mysql --batch --column-names TSV output into list of dicts."""
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return []
    headers = [decode_tsv_cell(col) for col in lines[0].split("\t")]
    if len(set(headers)) != len(headers):
        raise BackupError("Malformed mysql output: duplicate columns")
    rows = []
    width = len(headers)
    for line in lines[1:]:
        cells = [decode_tsv_cell(col) for col in line.split("\t")]
        if len(cells) != width:
            raise BackupError("Malformed mysql output: invalid TSV row width")
        rows.append(dict(zip(headers, cells)))
    return rows


def parse_mysql_multi_tsv(text, sentinel_prefix):
    """Split a multi-statement mysql --batch output delimited by sentinel SELECT rows."""
    sections = {}
    current_key = None
    buf = []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line == sentinel_prefix and i + 1 < len(lines):
            if current_key is not None:
                sections[current_key] = parse_mysql_tsv("\n".join(buf))
            current_key = decode_tsv_cell(lines[i + 1])
            buf = []
            i += 2
            continue
        if current_key is not None:
            buf.append(line)
        i += 1
    if current_key is not None:
        sections[current_key] = parse_mysql_tsv("\n".join(buf))
    return sections


def parse_concatenated_json(raw_text):
    """Parse one or more JSON values concatenated by batched `hdfs dfs -cat`."""
    decoder = json.JSONDecoder()
    items = []
    idx = 0
    length = len(raw_text)
    while idx < length:
        while idx < length and raw_text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, end = decoder.raw_decode(raw_text, idx)
        items.append(obj)
        idx = end
    return items


def check_positive_int(value, low, high, label):
    if isinstance(value, bool) or not isinstance(value, int) or value < low or value > high:
        raise BackupError(f"Invalid configuration field {label}: must be integer in [{low}, {high}]")
    return value


def load_config(config_path):
    try:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BackupError(f"Cannot read config file {config_path}: {exc}") from None
    if not isinstance(raw, dict):
        raise BackupError("Invalid configuration: root must be a JSON object")

    db = valid_name(raw.get("database"))
    repo = valid_name(raw.get("repository"))

    location = raw.get("hdfs_location")
    if not isinstance(location, str):
        raise BackupError("Use an absolute dedicated hdfs:// URI")
    location = location.rstrip("/")
    if not HDFS_URI_RE.match(location):
        raise BackupError("Use an absolute dedicated hdfs:// URI")
    rest = location[len("hdfs://"):]
    authority, _, path = rest.partition("/")
    path = "/" + path
    if (path == "/" or "//" in path or "/../" in path or "/./" in path
            or path.endswith("/..") or path.endswith("/.")):
        raise BackupError("Unsafe HDFS path")

    tables = raw.get("tables")
    if (not isinstance(tables, list) or not tables
            or not all(isinstance(t, str) for t in tables)
            or len(set(tables)) != len(tables)):
        raise BackupError("Invalid configuration: tables must be a non-empty list of unique strings")
    for table in tables:
        valid_name(table)

    mysql_cfg = raw.get("mysql")
    if not isinstance(mysql_cfg, dict):
        raise BackupError("Invalid configuration: missing mysql section")
    mysql_bin = mysql_cfg.get("binary", "mysql")
    mysql_host = mysql_cfg.get("host")
    mysql_port = mysql_cfg.get("port", 9030)
    mysql_cnf = mysql_cfg.get("defaults_extra_file")
    if not isinstance(mysql_bin, str) or not mysql_bin:
        raise BackupError("Invalid mysql.binary")
    if not isinstance(mysql_host, str) or not mysql_host:
        raise BackupError("Invalid mysql.host")
    check_positive_int(mysql_port, 1, 65535, "mysql.port")
    if not isinstance(mysql_cnf, str) or not mysql_cnf.startswith("/") or not Path(mysql_cnf).is_file():
        raise BackupError("Use an existing absolute mysql defaults_extra_file")
    mode = stat.S_IMODE(os.stat(mysql_cnf).st_mode)
    if mode & 0o077:
        raise BackupError("mysql defaults_extra_file must have mode 0600")

    hdfs_bin = raw.get("hdfs_binary", "hdfs")
    if not isinstance(hdfs_bin, str) or not hdfs_bin:
        raise BackupError("Invalid hdfs_binary")

    tz_name = raw.get("timezone", "Asia/Shanghai")
    if not isinstance(tz_name, str) or not ZONE_RE.match(tz_name) or ".." in tz_name:
        raise BackupError("Invalid timezone")
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        raise BackupError(f"Invalid timezone: {tz_name}") from None

    retention = check_positive_int(raw.get("retention_days", 30), 1, 36500, "retention_days")
    job_timeout = check_positive_int(raw.get("job_timeout_seconds", 43200), 600, 604800, "job_timeout_seconds")
    run_timeout = check_positive_int(raw.get("run_timeout_seconds", 72000), 600, 604800, "run_timeout_seconds")
    poll_seconds = check_positive_int(raw.get("poll_seconds", 30), 1, 300, "poll_seconds")
    cmd_timeout = check_positive_int(raw.get("command_timeout_seconds", 120), 1, 3600, "command_timeout_seconds")

    if shutil.which(mysql_bin) is None:
        raise BackupError(f"mysql client not found: {mysql_bin}")
    if shutil.which(hdfs_bin) is None:
        raise BackupError(f"hdfs client not found: {hdfs_bin}")

    root = f"{location}/__palo_repository_{repo}"
    meta = f"{root}/_massdb_backup"
    return {
        "database": db,
        "repository": repo,
        "hdfs_location": location,
        "tables": tables,
        "mysql_bin": mysql_bin,
        "mysql_host": mysql_host,
        "mysql_port": mysql_port,
        "mysql_cnf": mysql_cnf,
        "hdfs_bin": hdfs_bin,
        "timezone_name": tz_name,
        "timezone": tz,
        "retention_days": retention,
        "job_timeout": job_timeout,
        "run_timeout": run_timeout,
        "poll_seconds": poll_seconds,
        "command_timeout": cmd_timeout,
        "root": root,
        "meta": meta,
    }


def annotate_local_date(iso_utc, tz):
    if not isinstance(iso_utc, str) or not ISO_UTC_RE.match(iso_utc):
        raise BackupError(f"Invalid metadata timestamp: {iso_utc}")
    dt = datetime.strptime(iso_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).strftime("%Y-%m-%d")


def compute_retention_plan(points, records, pins, cutoff_date, tz):
    """Pure reference-aware retention planner in O(N) time."""
    if not points:
        raise BackupError("No complete recovery point exists; cleanup refused")
    annotated_points = []
    for p in points:
        item = dict(p)
        item["_local_date"] = annotate_local_date(p.get("started_at"), tz)
        annotated_points.append(item)

    annotated_records = []
    record_index = {}
    for r in records:
        item = dict(r)
        item["_local_date"] = annotate_local_date(r.get("completed_at"), tz)
        annotated_records.append(item)
        record_index[item["id"]] = item

    latest = max(annotated_points, key=lambda p: p["completed_at"])
    keep = [p for p in annotated_points if p["_local_date"] >= cutoff_date or p["id"] == latest["id"]]
    expired = [p for p in annotated_points if p["_local_date"] < cutoff_date and p["id"] != latest["id"]]

    referenced = set()
    for p in keep + list(pins):
        for table_name, entry in p.get("tables", {}).items():
            label = entry.get("label")
            rec = record_index.get(label)
            if (rec is None or rec.get("table") != table_name
                    or rec.get("backup_timestamp") != entry.get("backup_timestamp")):
                raise BackupError("Retained recovery point references missing or inconsistent backup record")
            referenced.add(label)

    unused = [r for r in annotated_records if r["_local_date"] < cutoff_date and r["id"] not in referenced]
    return {"latest": latest, "expired": expired, "unused": unused, "referenced": referenced, "all_records": record_index}


class BackupManager:
    def __init__(self, cfg, work_dir):
        self.cfg = cfg
        self.work_dir = Path(work_dir)
        self.owner = None
        self.locked = False
        self.fencing_token = None
        self._cached_db_id = None

    # ---- Subprocess boundaries (overridable in unit tests) ----

    def run_sql_raw(self, statements):
        """Run one or more SQL statements on a single mysql connection without leaking stderr credentials."""
        script = "SET forward_to_master = true;\n" + "\n".join(f"{s};" for s in statements) + "\n"
        cmd = [
            self.cfg["mysql_bin"],
            f"--defaults-extra-file={self.cfg['mysql_cnf']}",
            "--batch",
            "--column-names",
            "--default-character-set=utf8mb4",
            "--connect-timeout=10",
            f"--host={self.cfg['mysql_host']}",
            f"--port={self.cfg['mysql_port']}",
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=script,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.cfg["command_timeout"],
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise BackupError(
                "mysql timed out; inspect client/server access. A submitted job may still run."
            ) from None
        if proc.returncode != 0:
            raise BackupError(
                "mysql failed; inspect client/server access. A submitted job may still run."
            )
        return proc.stdout

    def sql(self, statement):
        return parse_mysql_tsv(self.run_sql_raw([statement]))

    def sql_batch(self, named_statements):
        """Execute multiple queries over one mysql client spawn using sentinel delimiters."""
        sentinel = f"__MASSDB_SEC_{secrets.token_hex(6)}__"
        stmts = []
        for key, query in named_statements:
            stmts.append(f"SELECT '{key}' AS `{sentinel}`")
            stmts.append(query)
        raw = self.run_sql_raw(stmts)
        return parse_mysql_multi_tsv(raw, sentinel)

    def hdfs_cmd(self, args, check=True):
        cmd = [self.cfg["hdfs_bin"], "dfs", *args]
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.cfg["command_timeout"],
                check=False,
            )
        except subprocess.TimeoutExpired:
            if not check:
                return None
            raise BackupError(
                f"hdfs dfs {args[0]} timed out; check HDFS access, permissions and any existing lock"
            ) from None
        if proc.returncode != 0:
            if not check:
                return None
            raise BackupError(
                f"hdfs dfs {args[0]} failed; check HDFS access, permissions and any existing lock"
            )
        return proc.stdout

    def hdfs_names(self, directory):
        out = self.hdfs_cmd(["-ls", "-C", directory])
        names = []
        for line in out.splitlines():
            line = line.strip()
            if line:
                names.append(line.rsplit("/", 1)[-1])
        names.sort()
        return names

    def publish_json(self, destination, payload):
        tmp_local = self.work_dir / f"pub_{new_token()}.json"
        tmp_local.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
        parent = destination.rsplit("/", 1)[0]
        tmp_remote = f"{parent}/.upload_{new_token()}"
        try:
            self.hdfs_cmd(["-put", str(tmp_local), tmp_remote])
            self.hdfs_cmd(["-mv", tmp_remote, destination])
        finally:
            tmp_local.unlink(missing_ok=True)

    # ---- Repository validation & fenced locking ----

    def snapshot_path(self, label):
        if not self.owner:
            raise BackupError("Repository owner not initialized")
        prefix = self.owner[:12]
        if not re.fullmatch(rf"mb_{prefix}_[0-9]{{8}}T[0-9]{{6}}Z_[0-9a-f]{{8}}", label):
            raise BackupError(f"Foreign snapshot label: {label}")
        return f"{self.cfg['root']}/__ss_{label}"

    def check_repository(self):
        repo = self.cfg["repository"]
        sections = self.sql_batch([
            ("repos", "SHOW REPOSITORIES"),
            ("ddl", f"SHOW CREATE REPOSITORY `{repo}`"),
        ])
        repos = sections.get("repos", [])
        matched = [r for r in repos if r.get("RepoName") == repo]
        if len(matched) != 1 or matched[0].get("IsReadOnly", "").lower() != "false":
            raise BackupError("Create a writable repository first")
        ddl_rows = sections.get("ddl", [])
        if not ddl_rows or "CreateStmt" not in ddl_rows[0]:
            raise BackupError("Cannot read repository DDL")
        ddl = ddl_rows[0]["CreateStmt"]
        if not re.search(r"WITH\s+HDFS", ddl):
            raise BackupError("Only native WITH HDFS repositories are supported")
        location = matched[0].get("Location", "").rstrip("/")
        if location.startswith("/"):
            m = DEFAULT_FS_RE.search(ddl)
            if not m:
                raise BackupError("Repository does not expose fs.defaultFS")
            location = m.group(1).rstrip("/") + location
        if location != self.cfg["hdfs_location"]:
            raise BackupError("Configured HDFS location differs from repository")
        repo_info = json.loads(self.hdfs_cmd(["-cat", f"{self.cfg['root']}/__repo_info"]))
        if repo_info.get("name") != repo:
            raise BackupError("HDFS repository identity mismatch")

    def read_owner(self):
        meta = self.cfg["meta"]
        raw = self.hdfs_cmd(["-cat", f"{meta}/owner.json"])
        owner_doc = json.loads(raw)
        if (owner_doc.get("format") != 1
                or owner_doc.get("database") != self.cfg["database"]
                or owner_doc.get("repository") != self.cfg["repository"]
                or owner_doc.get("hdfs_location") != self.cfg["hdfs_location"]
                or not OWNER_HEX_RE.match(str(owner_doc.get("owner", "")))):
            raise BackupError("Repository policy identity mismatch")
        self.owner = owner_doc["owner"]
        return self.owner

    def lock_repository(self, initialize):
        self.check_repository()
        meta = self.cfg["meta"]
        if initialize:
            self.hdfs_cmd(["-mkdir", "-p", meta])
        self.hdfs_cmd(["-mkdir", f"{meta}/lock"])
        self.locked = True
        self.fencing_token = new_token()
        lock_doc = {
            "host": socket.gethostname(),
            "pid": str(os.getpid()),
            "started_at": utc_now(),
            "fencing_token": self.fencing_token,
        }
        self.publish_json(f"{meta}/lock/owner.json", lock_doc)

        entries = [e for e in self.hdfs_names(meta) if not UPLOAD_ENTRY_RE.match(e)]
        if "owner.json" not in entries:
            if not (initialize and entries == ["lock"]):
                raise BackupError("Metadata directory is not initialized or contains unexpected files")
            owner = new_token()
            self.publish_json(f"{meta}/owner.json", {
                "format": 1,
                "owner": owner,
                "database": self.cfg["database"],
                "repository": self.cfg["repository"],
                "hdfs_location": self.cfg["hdfs_location"],
            })
        self.read_owner()
        self.hdfs_cmd(["-mkdir", "-p", f"{meta}/points", f"{meta}/records", f"{meta}/pins"])

    def release_lock(self):
        if not self.locked:
            return True
        meta = self.cfg["meta"]
        # Verify fencing token before removing lock so a stalled process can never steal a newer lock.
        raw = self.hdfs_cmd(["-cat", f"{meta}/lock/owner.json"], check=False)
        if raw is not None:
            try:
                holder = json.loads(raw)
            except json.JSONDecodeError:
                holder = {}
            holder_token = holder.get("fencing_token")
            if holder_token is not None and holder_token != self.fencing_token:
                log("Lock ownership changed (fencing token mismatch); refusing to delete active lock")
                self.locked = False
                return False
        # Remove entire lock dir (including any interrupted .upload_* file) with -skipTrash to avoid Trash churn.
        out = self.hdfs_cmd(["-rm", "-r", "-f", "-skipTrash", f"{meta}/lock"], check=False)
        self.locked = False
        if out is None:
            log("Lock release failed; inspect the owner process and database jobs before removing the stale lock")
            return False
        return True

    # ---- Metadata documents ----

    def documents(self, folder):
        meta = self.cfg["meta"]
        names = self.hdfs_names(f"{meta}/{folder}")
        paths = []
        expected = []
        for name in names:
            if not name or UPLOAD_ENTRY_RE.match(name):
                continue
            if not DOC_FILE_RE.match(name):
                raise BackupError(f"Unexpected entry in metadata folder {folder}: {name}")
            paths.append(f"{meta}/{folder}/{name}")
            expected.append(name[:-5])

        docs = []
        for offset in range(0, len(paths), HDFS_CAT_BATCH_SIZE):
            chunk = paths[offset:offset + HDFS_CAT_BATCH_SIZE]
            raw = self.hdfs_cmd(["-cat", *chunk])
            try:
                docs.extend(parse_concatenated_json(raw))
            except json.JSONDecodeError as exc:
                raise BackupError(f"Invalid {folder} metadata JSON: {exc}") from None

        actual_ids = sorted(str(d.get("id", "")) for d in docs if isinstance(d, dict))
        if actual_ids != sorted(expected):
            raise BackupError(f"Invalid {folder} metadata: document ID/filename mismatch")

        prefix = self.owner[:12]
        record_id_re = re.compile(rf"^mb_{prefix}_[0-9]{{8}}T[0-9]{{6}}Z_[0-9a-f]{{8}}$")
        for doc in docs:
            if (not isinstance(doc, dict) or doc.get("format") != 1
                    or doc.get("owner") != self.owner
                    or not isinstance(doc.get("completed_at"), str)):
                raise BackupError(f"Invalid {folder} metadata: foreign or invalid document")
            if folder == "records":
                if not record_id_re.match(doc["id"]):
                    raise BackupError("Invalid records metadata: invalid snapshot ownership")
            else:
                tables = doc.get("tables")
                if not POINT_ID_RE.match(doc["id"]) or not isinstance(tables, dict) or not tables:
                    raise BackupError(f"Invalid {folder} metadata: invalid recovery point")
        return docs

    def save_document(self, folder, doc):
        payload = dict(doc)
        payload["format"] = 1
        payload["owner"] = self.owner
        doc_id = payload.get("id")
        if not doc_id:
            raise BackupError("Document missing id")
        self.publish_json(f"{self.cfg['meta']}/{folder}/{doc_id}.json", payload)

    # ---- Cluster & table observation ----

    def require_idle(self):
        db = self.cfg["database"]
        sections = self.sql_batch([
            ("backup", f"SHOW BACKUP FROM `{db}`"),
            ("restore", f"SHOW RESTORE FROM `{db}`"),
        ])
        for kind, key in (("BACKUP", "backup"), ("RESTORE", "restore")):
            for row in sections.get(key, []):
                if row.get("State") not in ("FINISHED", "CANCELLED"):
                    raise BackupError(f"Database has an active {kind} job; inspect it before retrying")

    @staticmethod
    def _extract_master(frontends):
        connected = [f for f in frontends if f.get("CurrentConnected") == "Yes"]
        if len(connected) != 1 or connected[0].get("IsMaster", "").lower() != "true":
            raise BackupError("Connect directly to the current master FE")
        return connected[0]

    def _resolve_db_id(self):
        if self._cached_db_id is not None:
            return self._cached_db_id
        db = self.cfg["database"]
        rows = self.sql("SHOW PROC '/dbs'")
        matched = [r for r in rows if r.get("DbName") == db]
        if len(matched) != 1 or not matched[0].get("DbId", "").isdigit():
            raise BackupError(f"Database {db} missing or invalid DbId")
        self._cached_db_id = matched[0]["DbId"]
        return self._cached_db_id

    @staticmethod
    def _match_table_row(rows, table):
        exact = [r for r in rows if r.get("TableName") == table]
        if len(exact) == 1:
            return exact[0]
        ci = [r for r in rows if r.get("TableName", "").lower() == table.lower()]
        if len(ci) == 1:
            return ci[0]
        raise BackupError(f"Table {table} is missing or ambiguous")

    def observe(self, table):
        """Collect complete table metadata in 2 batched SQL calls instead of 8 separate spawns."""
        db = self.cfg["database"]
        db_id = self._resolve_db_id()
        # Batch 1: verify master + resolve table row + DDL + partitions + temp partitions + build-index jobs.
        batch1 = self.sql_batch([
            ("front_before", "SHOW FRONTENDS"),
            ("tables", f"SHOW PROC '/dbs/{db_id}'"),
            ("ddl", f"SHOW CREATE TABLE `{db}`.`{table}`"),
            ("partitions", f"SHOW PARTITIONS FROM `{db}`.`{table}`"),
            ("temp_partitions", f"SHOW TEMPORARY PARTITIONS FROM `{db}`.`{table}`"),
            ("build_index", f"SHOW BUILD INDEX FROM `{db}` WHERE TableName = '{table}'"),
        ])
        front_before = self._extract_master(batch1.get("front_before", []))
        table_row = self._match_table_row(batch1.get("tables", []), table)
        if table_row.get("Type") != "OLAP" or table_row.get("State") != "NORMAL":
            raise BackupError(f"Table {table} is not a NORMAL OLAP table")
        table_id = table_row.get("TableId", "")
        if not table_id.isdigit():
            raise BackupError(f"Invalid table ID for {table}")

        ddl_rows = batch1.get("ddl", [])
        if not ddl_rows or "Create Table" not in ddl_rows[0]:
            raise BackupError(f"Cannot read CREATE TABLE for {table}")
        ddl = ddl_rows[0]["Create Table"]

        partitions_raw = batch1.get("partitions", [])
        for p in partitions_raw:
            if p.get("State") != "NORMAL":
                raise BackupError(f"Partition of {table} is not NORMAL")
        if batch1.get("temp_partitions", []):
            raise BackupError("Temporary partitions are not covered by this backup policy")

        build_index_jobs = []
        for job in batch1.get("build_index", []):
            state = job.get("State", "")
            if state not in ("FINISHED", "CANCELLED"):
                raise BackupError(f"Table {table} has an active BUILD INDEX job ({state})")
            if state == "FINISHED":
                build_index_jobs.append({
                    "job_id": job.get("JobId", ""),
                    "finish_time": job.get("FinishTime", ""),
                    "index_name": job.get("IndexName", ""),
                })
        build_index_jobs.sort(key=lambda j: (j["job_id"], j["index_name"]))

        # Batch 2: index schema + post-check master identity/version consistency.
        batch2 = self.sql_batch([
            ("indexes", f"SHOW PROC '/dbs/{db_id}/{table_id}/index_schema'"),
            ("front_after", "SHOW FRONTENDS"),
        ])
        front_after = self._extract_master(batch2.get("front_after", []))
        if (front_before.get("Name") != front_after.get("Name")
                or front_before.get("Version") != front_after.get("Version")
                or front_before.get("ClusterId") != front_after.get("ClusterId")):
            raise BackupError("FE identity/version changed while reading metadata")

        # Include partition-level mutable properties so ALTER TABLE MODIFY PARTITION SET (...) invalidates reuse.
        partitions = sorted(
            [
                {
                    "name": p["PartitionName"],
                    "id": int(p["PartitionId"]),
                    "version": int(p["VisibleVersion"]),
                    "buckets": p.get("Buckets", ""),
                    "replication": p.get("ReplicationAllocation") or p.get("ReplicationNum", ""),
                    "storage_medium": p.get("StorageMedium", ""),
                    "cooldown_time": p.get("CooldownTime", ""),
                    "in_memory": p.get("IsInMemory", ""),
                }
                for p in partitions_raw
            ],
            key=lambda p: p["id"],
        )
        indexes = sorted(batch2.get("indexes", []), key=lambda idx: int(idx["IndexId"]))
        return {
            "table_id": table_id,
            "ddl": ddl,
            "engine_version": front_before.get("Version", ""),
            "cluster_id": front_before.get("ClusterId", ""),
            "partitions": partitions,
            "indexes": indexes,
            "build_index_jobs": build_index_jobs,
            "running_transactions": int(table_row.get("RunningTransactionNum", "0")),
        }

    def wait_job(self, kind, label, deadline_mono, previous_ids=()):
        db = self.cfg["database"]
        key = "SnapshotName" if kind == "BACKUP" else "Label"
        prev_set = set(previous_ids)
        last_state = None
        while time.monotonic() < deadline_mono:
            rows = self.sql(f"SHOW {kind} FROM `{db}`")
            matched = [r for r in rows if r.get(key) == label and r.get("JobId") not in prev_set]
            if len(matched) > 1:
                raise BackupError(f"Ambiguous {kind} job identity")
            if len(matched) == 1:
                state = matched[0].get("State", "")
                job_id = matched[0].get("JobId", "")
                if state != last_state:
                    log(f"{kind} {label}: {state} (job {job_id})")
                    last_state = state
                if state == "CANCELLED":
                    raise BackupError(f"{kind} {label} CANCELLED; inspect Status and TaskErrMsg")
                if state == "FINISHED":
                    return
            time.sleep(self.cfg["poll_seconds"])
        raise BackupError(f"{kind} {label} timed out; the server job may still run. No completion recorded.")

    def verify_snapshot(self, label, table, expected_timestamp=None):
        directory = self.snapshot_path(label)
        repo = self.cfg["repository"]
        rows = self.sql(f"SHOW SNAPSHOT ON `{repo}` WHERE SNAPSHOT = '{label}'")
        if len(rows) != 1 or rows[0].get("Status") != "OK":
            raise BackupError(f"Snapshot {label} is not available")
        actual_ts = rows[0].get("Timestamp", "")
        if not BACKUP_TS_RE.match(actual_ts) or (expected_timestamp and actual_ts != expected_timestamp):
            raise BackupError(f"Snapshot timestamp mismatch for {label}")

        names = self.hdfs_names(directory)
        info_re = re.compile(rf"^__info_{re.escape(actual_ts)}\.[0-9a-f]{{32}}$")
        info_files = [n for n in names if info_re.match(n)]
        if len(info_files) != 1:
            raise BackupError("Native backup info is missing or ambiguous")
        if not any(META_FILE_RE.match(n) for n in names):
            raise BackupError("Native table metadata is missing")

        info_name = info_files[0]
        raw_info = self.hdfs_cmd(["-cat", f"{directory}/{info_name}"])
        raw_bytes = raw_info.encode("utf-8")
        md5_hex = hashlib.md5(raw_bytes).hexdigest()
        expected_md5 = info_name.rsplit(".", 1)[-1]
        if md5_hex != expected_md5:
            raise BackupError("Native backup info checksum mismatch")

        info = json.loads(raw_info)
        backup_objects = info.get("backup_objects")
        if (info.get("name") != label
                or info.get("database") != self.cfg["database"]
                or info.get("backup_result") != "succeed"
                or info.get("content") != "ALL"
                or not isinstance(backup_objects, dict)
                or list(backup_objects.keys()) != [table]):
            raise BackupError("Snapshot is not the expected complete table")
        table_info = backup_objects[table]
        if table_info.get("partitions") and "__ss_content" not in names:
            raise BackupError("Snapshot data directory is missing")
        return {"backup_timestamp": actual_ts, "table": table_info}

    # ---- Commands ----

    def do_backup(self, reuse=False, quiesced=False):
        if reuse and not quiesced:
            raise BackupError("--reuse-unchanged requires --quiesced")
        self.require_idle()
        started = utc_now()
        point_id = new_id()
        deadline = time.monotonic() + self.cfg["run_timeout"]

        points = self.documents("points")
        records = self.documents("records")
        # Single-pass O(N) index instead of O(tables * records) jq re-parsing.
        record_by_id = {r["id"]: r for r in records}
        previous_tables = {}
        if points:
            latest_point = max(points, key=lambda p: p["completed_at"])
            previous_tables = latest_point.get("tables", {})

        entries = {}
        observations = {}
        db = self.cfg["database"]
        repo = self.cfg["repository"]

        for table in self.cfg["tables"]:
            remaining = int(deadline - time.monotonic())
            if remaining < 600:
                raise BackupError("Insufficient time for next backup; no complete recovery point")
            before = self.observe(table)
            if quiesced and before["running_transactions"] != 0:
                raise BackupError(f"{table} has in-flight transactions")

            old_entry = previous_tables.get(table)
            old_record = record_by_id.get(old_entry["label"]) if old_entry else None
            if old_record is not None:
                if (old_record.get("table") != table
                        or old_record.get("backup_timestamp") != old_entry.get("backup_timestamp")):
                    raise BackupError("Previous recovery point/record mismatch")

            if (reuse and old_record is not None
                    and old_record.get("reusable") is True
                    and old_record.get("observation") == before):
                label = old_record["id"]
                timestamp = old_record["backup_timestamp"]
                self.verify_snapshot(label, table, timestamp)
                after = self.observe(table)
                if before != after:
                    raise BackupError(f"{table} changed during reuse verification")
                log(f"REUSE {table}: {label}")
            else:
                label = f"mb_{self.owner[:12]}_{new_id()}"
                timeout = min(self.cfg["job_timeout"], remaining)
                self.sql(
                    f"BACKUP SNAPSHOT `{db}`.`{label}` TO `{repo}` ON (`{table}`) "
                    f"PROPERTIES ('type'='full','timeout'='{timeout}')"
                )
                self.wait_job("BACKUP", label, time.monotonic() + timeout)
                native = self.verify_snapshot(label, table)
                timestamp = native["backup_timestamp"]
                after = self.observe(table)

                struct_keys = ("table_id", "ddl", "indexes", "build_index_jobs", "engine_version", "cluster_id")
                before_struct = {k: before[k] for k in struct_keys}
                after_struct = {k: after[k] for k in struct_keys}
                if before_struct != after_struct or int(before["table_id"]) != native["table"]["id"]:
                    raise BackupError(f"Structure of {table} changed during backup; no complete recovery point")

                reusable = False
                if quiesced:
                    if before != after:
                        raise BackupError(f"{table} changed in the declared quiescent window")
                    observed_pv = [{"name": p["name"], "id": p["id"], "version": p["version"]}
                                   for p in before["partitions"]]
                    native_pv = sorted(
                        [{"name": k, "id": v["id"], "version": v["version"]}
                         for k, v in native["table"].get("partitions", {}).items()],
                        key=lambda p: p["id"],
                    )
                    if observed_pv != native_pv:
                        raise BackupError(f"{table} native snapshot does not match observed versions")
                    reusable = True

                self.save_document("records", {
                    "id": label,
                    "table": table,
                    "backup_timestamp": timestamp,
                    "completed_at": utc_now(),
                    "observation": before,
                    "reusable": reusable,
                })

            entries[table] = {"label": label, "backup_timestamp": timestamp}
            observations[table] = after

        if quiesced:
            for table in self.cfg["tables"]:
                after = self.observe(table)
                if observations[table] != after:
                    raise BackupError(f"{table} changed before publishing the recovery point")

        self.save_document("points", {
            "id": point_id,
            "started_at": started,
            "completed_at": utc_now(),
            "tables": entries,
            "quiesced": quiesced,
        })
        log(f"COMPLETE recovery point {point_id}: {len(self.cfg['tables'])} tables")

    def find_point(self, point_ref):
        points = self.documents("points")
        pins = self.documents("pins")
        merged = {}
        for p in points + pins:
            merged[p["id"]] = p
        if not merged:
            raise BackupError("Recovery point not found; use list")
        if point_ref == "latest":
            return max(merged.values(), key=lambda p: p["completed_at"])
        if point_ref not in merged:
            raise BackupError(f"Recovery point {point_ref} not found; use list")
        return merged[point_ref]

    def _build_swap_sql(self, table, target, record):
        db = self.cfg["database"]
        ddl = record.get("observation", {}).get("ddl", "")
        has_dynamic_part = '"dynamic_partition.enable" = "true"' in ddl or '"dynamic_partition.enable"="true"' in ddl
        colocate_match = re.search(r'"colocate_with"\s*=\s*"([^"]+)"', ddl)

        lines = [
            "-- Restore FINISHED. Validate schema, partitions, rollups and business data before executing.",
            "-- Pause writes/DDL, pause any Routine Load jobs bound to this table, and drain in-flight imports first.",
            "-- Note: Routine Load binds by tableId; after swap=true you MUST recreate or update Routine Load",
            "--       so new ingestion targets the live table rather than the swapped-out old table.",
            "-- Note: Async MVs (MTMVs) depending on this table will be marked unavailable and need refresh.",
            f'ALTER TABLE `{db}`.`{table}` REPLACE WITH TABLE `{target}` PROPERTIES ("swap"="true");',
        ]
        if has_dynamic_part:
            lines.extend([
                "-- Dynamic partition handoff: disable on swapped-out old table, re-enable on live restored table:",
                f'ALTER TABLE `{db}`.`{target}` SET ("dynamic_partition.enable" = "false");',
                f'ALTER TABLE `{db}`.`{table}` SET ("dynamic_partition.enable" = "true");',
            ])
        if colocate_match:
            group = colocate_match.group(1)
            lines.extend([
                "-- Colocate handoff: detach swapped-out old table and re-attach live restored table:",
                f'ALTER TABLE `{db}`.`{target}` SET ("colocate_with" = "");',
                f'ALTER TABLE `{db}`.`{table}` SET ("colocate_with" = "{group}");',
            ])
        lines.extend([
            "-- Rebuild optimizer statistics after swap:",
            f"ANALYZE TABLE `{db}`.`{table}`;",
        ])
        return "\n".join(lines) + "\n"

    def do_restore(self, point_ref, table, target, output_dir, reserve_replica=True):
        valid_name(table)
        valid_name(target)
        if table.lower() == target.lower():
            raise BackupError("Restore to a different, nonexistent table")
        self.require_idle()

        point = self.find_point(point_ref)
        entry = point.get("tables", {}).get(table)
        if not entry:
            raise BackupError(f"Table {table} is absent from recovery point {point['id']}")

        records = self.documents("records")
        matched_records = [
            r for r in records
            if r["id"] == entry["label"]
            and r.get("table") == table
            and r.get("backup_timestamp") == entry["backup_timestamp"]
        ]
        if len(matched_records) != 1:
            raise BackupError("Backup record mismatch")
        record = matched_records[0]

        db = self.cfg["database"]
        existing = self.sql(f"SHOW TABLES FROM `{db}`")
        for row in existing:
            for val in row.values():
                if val.lower() == target.lower():
                    raise BackupError(f"Restore target {target} already exists")

        label = entry["label"]
        timestamp = entry["backup_timestamp"]
        self.verify_snapshot(label, table, timestamp)

        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        out_path = out_path.resolve()
        swap_file = out_path / f"{target}.swap.sql"
        ddl_file = out_path / f"{target}.backup-ddl.sql"
        if swap_file.exists() or ddl_file.exists():
            raise BackupError("SQL output already exists")

        previous_jobs = [r.get("JobId") for r in self.sql(f"SHOW RESTORE FROM `{db}`")]
        reserve_str = "true" if reserve_replica else "false"
        repo = self.cfg["repository"]
        self.sql(
            f"RESTORE SNAPSHOT `{db}`.`{label}` FROM `{repo}` ON (`{table}` AS `{target}`) "
            f"PROPERTIES ('backup_timestamp'='{timestamp}','reserve_replica'='{reserve_str}',"
            f"'timeout'='{self.cfg['job_timeout']}')"
        )
        self.wait_job("RESTORE", label, time.monotonic() + self.cfg["job_timeout"], previous_jobs)
        self.observe(target)

        # Exclusive creation (O_CREAT | O_EXCL) matching shell noclobber.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(str(ddl_file), flags, 0o600), "w", encoding="utf-8") as fh:
            fh.write(record["observation"]["ddl"] + ";\n")
        with os.fdopen(os.open(str(swap_file), flags, 0o600), "w", encoding="utf-8") as fh:
            fh.write(self._build_swap_sql(table, target, record))
        log(f"RESTORED {db}.{target}; validate it, then use {swap_file}")

    def _hdfs_rm_batched(self, paths, recursive=False):
        for offset in range(0, len(paths), HDFS_RM_BATCH_SIZE):
            chunk = paths[offset:offset + HDFS_RM_BATCH_SIZE]
            args = ["-rm", "-r", "-f", *chunk] if recursive else ["-rm", "-f", *chunk]
            self.hdfs_cmd(args)

    def do_prune(self, apply=False, force_stale=False, gc_orphans=False):
        self.require_idle()
        points = self.documents("points")
        records = self.documents("records")
        pins = self.documents("pins")

        tz = self.cfg["timezone"]
        local_today = datetime.now(tz).date()
        cutoff = (local_today - timedelta(days=self.cfg["retention_days"] - 1)).strftime("%Y-%m-%d")
        plan = compute_retention_plan(points, records, pins, cutoff, tz)

        latest_dt = datetime.strptime(plan["latest"]["completed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age_seconds = int((datetime.now(timezone.utc) - latest_dt).total_seconds())
        if age_seconds < 0:
            raise BackupError("Recovery point is in the future; check clocks")
        if apply and not force_stale and age_seconds >= STALE_PRUNE_MAX_AGE_SECONDS:
            raise BackupError(
                "Latest complete recovery point is older than 36 hours; cleanup refused "
                "(pass --force-stale only after verifying backup health / freeing full HDFS)"
            )

        prefix = "DELETE" if apply else "WOULD DELETE"
        meta = self.cfg["meta"]
        expired_point_paths = []
        for p in plan["expired"]:
            log(f"{prefix} recovery point {p['id']}")
            expired_point_paths.append(f"{meta}/points/{p['id']}.json")

        unused_snap_paths = []
        unused_record_paths = []
        for r in plan["unused"]:
            log(f"{prefix} unreferenced snapshot {r['id']}")
            unused_snap_paths.append(self.snapshot_path(r["id"]))
            unused_record_paths.append(f"{meta}/records/{r['id']}.json")

        orphan_paths = []
        if gc_orphans:
            own_prefix = f"__ss_mb_{self.owner[:12]}_"
            known_labels = set(plan["all_records"].keys()) | plan["referenced"]
            for entry in self.hdfs_names(self.cfg["root"]):
                if entry.startswith(own_prefix):
                    label = entry[len("__ss_"):]
                    if label not in known_labels:
                        # Validate owned label format before scheduling deletion.
                        path = self.snapshot_path(label)
                        log(f"{prefix} orphan snapshot directory {label}")
                        orphan_paths.append(path)

        if apply:
            # Delete expired point manifests first, then unreferenced snapshots, then record manifests.
            if expired_point_paths:
                self._hdfs_rm_batched(expired_point_paths, recursive=False)
            if unused_snap_paths:
                self._hdfs_rm_batched(unused_snap_paths, recursive=True)
            if unused_record_paths:
                self._hdfs_rm_batched(unused_record_paths, recursive=False)
            if orphan_paths:
                self._hdfs_rm_batched(orphan_paths, recursive=True)

        log(
            f"Cleanup apply={str(apply).lower()}: {len(plan['expired'])} points, "
            f"{len(plan['unused'])} snapshots, {len(orphan_paths)} orphans"
        )

    def do_pin(self, command, point_ref):
        point = self.find_point(point_ref)
        point_id = point["id"]
        pins = self.documents("pins")
        pinned_ids = {p["id"] for p in pins}
        if command == "unpin":
            if point_id not in pinned_ids:
                raise BackupError(f"Point {point_id} is not pinned")
            self.hdfs_cmd(["-rm", f"{self.cfg['meta']}/pins/{point_id}.json"])
        elif point_id not in pinned_ids:
            self.save_document("pins", point)
        log(f"{command} {point_id}")

    def do_list(self):
        """Read-only listing: does NOT require acquiring the exclusive write lock."""
        self.check_repository()
        self.read_owner()
        points = self.documents("points")
        pins = self.documents("pins")
        pinned_ids = {p["id"] for p in pins}
        merged = {}
        for p in points + pins:
            merged[p["id"]] = p
        for p in sorted(merged.values(), key=lambda x: x["completed_at"]):
            marker = "PINNED" if p["id"] in pinned_ids else ""
            print(f"{p['id']}\t{p['completed_at']}\t{len(p['tables'])}\t{marker}")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="massdb_backup.py",
        description="MassDB SQL daily per-table HDFS backup and restore scheduler.",
    )
    parser.add_argument("--config", required=True, help="Path to JSON backup configuration")
    sub = parser.add_subparsers(dest="command", required=True)

    p_backup = sub.add_parser("backup", help="Run per-table backups and publish a recovery point")
    p_backup.add_argument("--reuse-unchanged", action="store_true", help="Reuse unchanged tables (requires --quiesced)")
    p_backup.add_argument("--quiesced", action="store_true", help="Assert writes/DDL/loads are paused for the whole run")

    sub.add_parser("list", help="List complete recovery points (lock-free read-only)")

    p_restore = sub.add_parser("restore", help="Restore a table into a new table and emit swap SQL")
    p_restore.add_argument("--point", required=True, help="Recovery point ID or 'latest'")
    p_restore.add_argument("--table", required=True, help="Source table name")
    p_restore.add_argument("--as", dest="target", required=True, help="New destination table name")
    p_restore.add_argument("--output-dir", required=True, help="Directory for backup-ddl.sql and swap.sql")
    p_restore.add_argument("--no-reserve-replica", action="store_true",
                           help="Allow restore with reserve_replica=false when cluster topology changed")

    p_prune = sub.add_parser("prune", help="Preview or apply reference-aware retention cleanup")
    p_prune.add_argument("--apply", action="store_true", help="Execute deletions (dry-run without --apply)")
    p_prune.add_argument("--force-stale", action="store_true",
                         help="Allow --apply even if the latest recovery point is older than 36 hours")
    p_prune.add_argument("--gc-orphans", action="store_true",
                         help="Also reclaim owned __ss_mb_* directories unreferenced by any record/point/pin")

    p_pin = sub.add_parser("pin", help="Protect a recovery point from retention cleanup")
    p_pin.add_argument("--point", required=True, help="Recovery point ID or 'latest'")

    p_unpin = sub.add_parser("unpin", help="Remove pin protection from a recovery point")
    p_unpin.add_argument("--point", required=True, help="Pinned recovery point ID")
    return parser


def main(argv=None):
    os.umask(0o077)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "backup" and args.reuse_unchanged and not args.quiesced:
        log("ERROR: --reuse-unchanged requires --quiesced")
        return 1

    def _on_signal(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    exit_code = 0
    with tempfile.TemporaryDirectory(prefix="massdb-backup.") as work_dir:
        mgr = None
        try:
            cfg = load_config(args.config)
            mgr = BackupManager(cfg, work_dir)
            if args.command == "list":
                mgr.do_list()
            else:
                mgr.lock_repository(initialize=(args.command == "backup"))
                if args.command == "backup":
                    mgr.do_backup(reuse=args.reuse_unchanged, quiesced=args.quiesced)
                elif args.command == "restore":
                    mgr.do_restore(args.point, args.table, args.target, args.output_dir,
                                   reserve_replica=not args.no_reserve_replica)
                elif args.command == "prune":
                    mgr.do_prune(apply=args.apply, force_stale=args.force_stale, gc_orphans=args.gc_orphans)
                elif args.command in ("pin", "unpin"):
                    mgr.do_pin(args.command, args.point)
        except BackupError as exc:
            log(f"ERROR: {exc}")
            exit_code = 1
        except SystemExit as exc:
            exit_code = exc.code if isinstance(exc.code, int) else 1
        finally:
            if mgr is not None and not mgr.release_lock():
                exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
