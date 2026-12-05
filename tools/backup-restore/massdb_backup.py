#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""MassDB SQL daily per-table HDFS backup and restore scheduler (Python 3 stdlib only).

Preserves the config schema, CLI interface, and HDFS metadata layout
(_massdb_backup/{owner.json,points,records,pins,lock}), with optional WebHDFS HTTP/1.1
keep-alive transport, fenced locking, O(N) retention planning, and restore handoff SQL.
"""

import argparse
from datetime import datetime, timedelta, timezone
import getpass
import hashlib
import http.client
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
from urllib.parse import quote, urlencode, urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
HDFS_URI_RE = re.compile(r"^hdfs://[A-Za-z0-9._:-]+/[A-Za-z0-9_./-]+$")
WEBHDFS_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:\[\]-]+(?:/[A-Za-z0-9_./-]*)?$")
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
_INT_FIELDS = (
    ("retention_days", "retention_days", 30, 1, 36500),
    ("job_timeout_seconds", "job_timeout", 43200, 600, 604800),
    ("run_timeout_seconds", "run_timeout", 72000, 600, 604800),
    ("poll_seconds", "poll_seconds", 30, 1, 300),
    ("command_timeout_seconds", "command_timeout", 120, 1, 3600),
)


class BackupError(RuntimeError):
    """Expected operational or validation error."""


def log(message):
    print(f"{utc_now()} {message}", file=sys.stderr, flush=True)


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
    lines = text.split("\n") if text else []
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return []
    headers = [decode_tsv_cell(col) for col in lines[0].split("\t")]
    if len(set(headers)) != len(headers):
        raise BackupError("Malformed mysql output: duplicate columns")
    width = len(headers)
    rows = []
    for line in lines[1:]:
        cells = [decode_tsv_cell(col) for col in line.split("\t")]
        if len(cells) != width:
            raise BackupError("Malformed mysql output: invalid TSV row width")
        rows.append(dict(zip(headers, cells)))
    return rows


def parse_mysql_multi_tsv(text, sentinel_prefix):
    """Split a multi-statement mysql --batch output delimited by sentinel SELECT rows."""
    sections, current_key, buf = {}, None, []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    i = 0
    while i < len(lines):
        if lines[i] == sentinel_prefix and i + 1 < len(lines):
            if current_key is not None:
                sections[current_key] = parse_mysql_tsv("\n".join(buf))
            current_key, buf = decode_tsv_cell(lines[i + 1]), []
            i += 2
            continue
        if current_key is not None:
            buf.append(lines[i])
        i += 1
    if current_key is not None:
        sections[current_key] = parse_mysql_tsv("\n".join(buf))
    return sections


def parse_concatenated_json(raw_text):
    """Parse one or more JSON values concatenated by batched `hdfs dfs -cat`."""
    decoder, items, idx, length = json.JSONDecoder(), [], 0, len(raw_text)
    while idx < length:
        while idx < length and raw_text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, idx = decoder.raw_decode(raw_text, idx)
        items.append(obj)
    return items


def check_positive_int(value, low, high, label):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise BackupError(f"Invalid configuration field {label}: must be integer in [{low}, {high}]")
    return value


def _require_nonempty_str(value, message):
    if not isinstance(value, str) or not value:
        raise BackupError(message)
    return value


def load_config(config_path):
    try:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BackupError(f"Cannot read config file {config_path}: {exc}") from None
    if not isinstance(raw, dict):
        raise BackupError("Invalid configuration: root must be a JSON object")

    db, repo = valid_name(raw.get("database")), valid_name(raw.get("repository"))
    location = _require_nonempty_str(raw.get("hdfs_location"), "Use an absolute dedicated hdfs:// URI").rstrip("/")
    if not HDFS_URI_RE.match(location):
        raise BackupError("Use an absolute dedicated hdfs:// URI")
    path = "/" + location[len("hdfs://"):].partition("/")[2]
    if path == "/" or any(tok in path for tok in ("//", "/../", "/./")) or path.endswith(("/..", "/.")):
        raise BackupError("Unsafe HDFS path")

    tables = raw.get("tables")
    if not isinstance(tables, list) or not tables or len(set(tables)) != len(tables):
        raise BackupError("Invalid configuration: tables must be a non-empty list of unique strings")
    for table in tables:
        valid_name(table)

    mysql_cfg = raw.get("mysql")
    if not isinstance(mysql_cfg, dict):
        raise BackupError("Invalid configuration: missing mysql section")
    mysql_bin = _require_nonempty_str(mysql_cfg.get("binary", "mysql"), "Invalid mysql.binary")
    mysql_host = _require_nonempty_str(mysql_cfg.get("host"), "Invalid mysql.host")
    mysql_port = check_positive_int(mysql_cfg.get("port", 9030), 1, 65535, "mysql.port")
    mysql_cnf = mysql_cfg.get("defaults_extra_file")
    if not isinstance(mysql_cnf, str) or not mysql_cnf.startswith("/") or not Path(mysql_cnf).is_file():
        raise BackupError("Use an existing absolute mysql defaults_extra_file")
    if stat.S_IMODE(os.stat(mysql_cnf).st_mode) & 0o077:
        raise BackupError("mysql defaults_extra_file must have mode 0600")

    hdfs_bin = _require_nonempty_str(raw.get("hdfs_binary", "hdfs"), "Invalid hdfs_binary")
    webhdfs_url = raw.get("webhdfs_url")
    if webhdfs_url is not None:
        if not isinstance(webhdfs_url, str) or not WEBHDFS_URL_RE.match(webhdfs_url.rstrip("/")):
            raise BackupError("Invalid webhdfs_url: must be http(s)://host[:port][/webhdfs/v1]")
        webhdfs_url = webhdfs_url.rstrip("/")
        if not webhdfs_url.endswith("/webhdfs/v1"):
            webhdfs_url += "/webhdfs/v1"
    webhdfs_user = raw.get("webhdfs_user")
    if webhdfs_user is not None and (not isinstance(webhdfs_user, str) or not webhdfs_user or "\n" in webhdfs_user):
        raise BackupError("Invalid webhdfs_user")

    tz_name = raw.get("timezone", "Asia/Shanghai")
    if not isinstance(tz_name, str) or not ZONE_RE.match(tz_name) or ".." in tz_name:
        raise BackupError("Invalid timezone")
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        raise BackupError(f"Invalid timezone: {tz_name}") from None

    if shutil.which(mysql_bin) is None:
        raise BackupError(f"mysql client not found: {mysql_bin}")
    if webhdfs_url is None and shutil.which(hdfs_bin) is None:
        raise BackupError(f"hdfs client not found: {hdfs_bin}")

    root = f"{location}/__palo_repository_{repo}"
    cfg = {
        "database": db, "repository": repo, "hdfs_location": location, "tables": tables,
        "mysql_bin": mysql_bin, "mysql_host": mysql_host, "mysql_port": mysql_port, "mysql_cnf": mysql_cnf,
        "hdfs_bin": hdfs_bin, "webhdfs_url": webhdfs_url, "webhdfs_user": webhdfs_user or getpass.getuser(),
        "timezone_name": tz_name, "timezone": tz, "root": root, "meta": f"{root}/_massdb_backup",
    }
    for src_key, dst_key, default, low, high in _INT_FIELDS:
        cfg[dst_key] = check_positive_int(raw.get(src_key, default), low, high, src_key)
    return cfg


def annotate_local_date(iso_utc, tz):
    if not isinstance(iso_utc, str) or not ISO_UTC_RE.match(iso_utc):
        raise BackupError(f"Invalid metadata timestamp: {iso_utc}")
    dt = datetime.strptime(iso_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).strftime("%Y-%m-%d")


def compute_retention_plan(points, records, pins, cutoff_date, tz):
    """Pure reference-aware retention planner in O(N) time."""
    if not points:
        raise BackupError("No complete recovery point exists; cleanup refused")
    annotated_points = [{**p, "_local_date": annotate_local_date(p.get("started_at"), tz)} for p in points]
    annotated_records = [{**r, "_local_date": annotate_local_date(r.get("completed_at"), tz)} for r in records]
    record_index = {r["id"]: r for r in annotated_records}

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


class WebHdfsTransport:
    """Zero-dependency HTTP/1.1 keep-alive WebHDFS transport avoiding `hdfs dfs` JVM cold starts."""

    def __init__(self, base_url, user, hdfs_location, timeout):
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise BackupError("Invalid webhdfs_url")
        self.scheme, self.host = parsed.scheme, parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.base_path, self.user, self.timeout = parsed.path.rstrip("/"), user, timeout
        self._conns = {}

    def close(self):
        for conn in self._conns.values():
            try:
                conn.close()
            except OSError:
                pass
        self._conns.clear()

    @staticmethod
    def _to_path(uri):
        if uri.startswith("hdfs://"):
            _, sep, path = uri[len("hdfs://"):].partition("/")
            if not sep:
                raise BackupError(f"Invalid HDFS URI: {uri}")
            return "/" + path
        if not uri.startswith("/"):
            raise BackupError(f"Expected absolute HDFS path: {uri}")
        return uri

    def _conn(self, scheme, host, port):
        key = (scheme, host, port)
        conn = self._conns.get(key)
        if conn is None:
            cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
            conn = cls(host, port, timeout=self.timeout)
            conn.connect()
            if conn.sock is not None:
                try:
                    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            self._conns[key] = conn
        return conn

    def _raw_request(self, scheme, host, port, method, target, body=None, headers=None):
        req_headers = {"Connection": "keep-alive", **(headers or {})}
        for attempt in range(2):
            conn = self._conn(scheme, host, port)
            try:
                conn.request(method, target, body=body, headers=req_headers)
                resp = conn.getresponse()
                return resp.status, dict(resp.getheaders()), resp.read()
            except (http.client.HTTPException, OSError):
                try:
                    conn.close()
                except OSError:
                    pass
                self._conns.pop((scheme, host, port), None)
                if attempt == 1:
                    raise BackupError(f"WebHDFS {method} failed; check NameNode/DataNode reachability") from None

    def _op(self, method, hdfs_uri, op, params=None, body=None, follow_redirect=False):
        q = {"op": op, "user.name": self.user, **(params or {})}
        target = f"{self.base_path}{quote(self._to_path(hdfs_uri), safe='/')}?{urlencode(q)}"
        status, hdrs, data = self._raw_request(
            self.scheme, self.host, self.port, method, target, body=None if follow_redirect else body
        )
        if follow_redirect and status in (301, 302, 303, 307, 308):
            location = next((v for k, v in hdrs.items() if k.lower() == "location"), None)
            red = urlparse(location or "")
            if red.scheme not in ("http", "https") or not red.hostname:
                raise BackupError(f"WebHDFS {op} returned invalid redirect URL")
            red_port = red.port or (443 if red.scheme == "https" else 80)
            red_target = red.path + (f"?{red.query}" if red.query else "")
            status, hdrs, data = self._raw_request(
                red.scheme, red.hostname, red_port, method, red_target, body=body,
                headers={"Content-Type": "application/octet-stream"} if body is not None else None,
            )
        return status, data

    def execute(self, args, check=True):
        op = args[0]
        try:
            if op == "-mkdir":
                parents = "-p" in args[1:]
                for t in (a for a in args[1:] if not a.startswith("-")):
                    if parents:
                        st, data = self._op("PUT", t, "MKDIRS")
                        if st != 200 or not json.loads(data).get("boolean"):
                            raise BackupError("WebHDFS MKDIRS failed")
                    else:
                        # WebHDFS MKDIRS is idempotent; enforce strict mutual exclusion via GETFILESTATUS
                        # plus atomic NameNode CREATE(overwrite=false) on a hidden marker inside the lock dir.
                        if self._op("GET", t, "GETFILESTATUS")[0] == 200:
                            raise BackupError("Lock directory already exists")
                        st2, _ = self._op("PUT", f"{t}/.lock_excl", "CREATE",
                                          params={"overwrite": "false"}, body=b"", follow_redirect=True)
                        if st2 not in (200, 201):
                            raise BackupError("Exclusive lock creation failed")
                return ""
            if op == "-ls":
                target = args[-1].rstrip("/")
                st, data = self._op("GET", target, "LISTSTATUS")
                if st != 200:
                    raise BackupError("WebHDFS LISTSTATUS failed")
                statuses = json.loads(data).get("FileStatuses", {}).get("FileStatus", [])
                lines = [f"{target}/{item['pathSuffix']}" for item in statuses if item.get("pathSuffix")]
                return "\n".join(lines) + ("\n" if lines else "")
            if op == "-cat":
                chunks = []
                for p in args[1:]:
                    st, data = self._op("GET", p, "OPEN", follow_redirect=True)
                    if st != 200:
                        raise BackupError("WebHDFS OPEN failed")
                    chunks.append(data.decode("utf-8"))
                return "\n".join(chunks)
            if op == "-put":
                st, _ = self._op("PUT", args[2], "CREATE", params={"overwrite": "true"},
                                 body=Path(args[1]).read_bytes(), follow_redirect=True)
                if st not in (200, 201):
                    raise BackupError("WebHDFS CREATE failed")
                return ""
            if op == "-mv":
                st, data = self._op("PUT", args[1], "RENAME", params={"destination": self._to_path(args[2])})
                if st != 200 or not json.loads(data).get("boolean"):
                    raise BackupError("WebHDFS RENAME failed")
                return ""
            if op == "-rm":
                recursive, force = "-r" in args[1:], "-f" in args[1:]
                for t in (a for a in args[1:] if not a.startswith("-")):
                    st, data = self._op("DELETE", t, "DELETE", params={"recursive": str(recursive).lower()})
                    if st == 404 and force:
                        continue
                    if st != 200 or (not json.loads(data).get("boolean") and not force):
                        raise BackupError("WebHDFS DELETE failed")
                return ""
            raise BackupError(f"Unsupported WebHDFS operation: {op}")
        except (BackupError, json.JSONDecodeError, UnicodeDecodeError):
            if not check:
                return None
            raise BackupError(f"webhdfs {op} failed; check WebHDFS access, permissions and any existing lock") from None


class BackupManager:
    def __init__(self, cfg, work_dir):
        self.cfg = cfg
        self.work_dir = Path(work_dir)
        self.owner = self.fencing_token = self._cached_db_id = None
        self.locked = False
        self._webhdfs = (
            WebHdfsTransport(cfg["webhdfs_url"], cfg["webhdfs_user"], cfg["hdfs_location"], cfg["command_timeout"])
            if cfg.get("webhdfs_url") else None
        )

    def close(self):
        if self._webhdfs is not None:
            self._webhdfs.close()

    # ---- Subprocess boundaries (overridable in unit tests) ----

    def run_sql_raw(self, statements):
        """Run SQL statements on one mysql connection without leaking stderr credentials."""
        script = "SET forward_to_master = true;\n" + "\n".join(f"{s};" for s in statements) + "\n"
        cmd = [
            self.cfg["mysql_bin"], f"--defaults-extra-file={self.cfg['mysql_cnf']}",
            "--batch", "--column-names", "--default-character-set=utf8mb4", "--connect-timeout=10",
            f"--host={self.cfg['mysql_host']}", f"--port={self.cfg['mysql_port']}",
        ]
        try:
            proc = subprocess.run(cmd, input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, timeout=self.cfg["command_timeout"], check=False)
        except subprocess.TimeoutExpired:
            raise BackupError("mysql timed out; inspect client/server access. A submitted job may still run.") from None
        if proc.returncode != 0:
            raise BackupError("mysql failed; inspect client/server access. A submitted job may still run.")
        return proc.stdout

    def sql(self, statement):
        return parse_mysql_tsv(self.run_sql_raw([statement]))

    def sql_batch(self, named_statements):
        """Execute multiple queries over one mysql client spawn using sentinel delimiters."""
        sentinel = f"__MASSDB_SEC_{secrets.token_hex(6)}__"
        stmts = [s for key, query in named_statements for s in (f"SELECT '{key}' AS `{sentinel}`", query)]
        return parse_mysql_multi_tsv(self.run_sql_raw(stmts), sentinel)

    def hdfs_cmd(self, args, check=True):
        if self._webhdfs is not None:
            return self._webhdfs.execute(args, check=check)
        try:
            proc = subprocess.run([self.cfg["hdfs_bin"], "dfs", *args], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, timeout=self.cfg["command_timeout"], check=False)
        except subprocess.TimeoutExpired:
            if not check:
                return None
            raise BackupError(
                f"hdfs dfs {args[0]} timed out; check HDFS access, permissions and any existing lock"
            ) from None
        if proc.returncode != 0:
            if not check:
                return None
            raise BackupError(f"hdfs dfs {args[0]} failed; check HDFS access, permissions and any existing lock")
        return proc.stdout

    def hdfs_names(self, directory):
        return sorted(line.strip().rsplit("/", 1)[-1] for line in self.hdfs_cmd(["-ls", "-C", directory]).splitlines()
                      if line.strip())

    def publish_json(self, destination, payload):
        tmp_local = self.work_dir / f"pub_{new_token()}.json"
        tmp_local.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
        tmp_remote = f"{destination.rsplit('/', 1)[0]}/.upload_{new_token()}"
        try:
            self.hdfs_cmd(["-put", str(tmp_local), tmp_remote])
            self.hdfs_cmd(["-mv", tmp_remote, destination])
        finally:
            tmp_local.unlink(missing_ok=True)

    # ---- Repository validation & fenced locking ----

    def snapshot_path(self, label):
        if not self.owner:
            raise BackupError("Repository owner not initialized")
        if not re.fullmatch(rf"mb_{self.owner[:12]}_[0-9]{{8}}T[0-9]{{6}}Z_[0-9a-f]{{8}}", label):
            raise BackupError(f"Foreign snapshot label: {label}")
        return f"{self.cfg['root']}/__ss_{label}"

    def check_repository(self):
        repo = self.cfg["repository"]
        sections = self.sql_batch([("repos", "SHOW REPOSITORIES"), ("ddl", f"SHOW CREATE REPOSITORY `{repo}`")])
        matched = [r for r in sections.get("repos", []) if r.get("RepoName") == repo]
        if len(matched) != 1 or matched[0].get("IsReadOnly", "").lower() != "false":
            raise BackupError("Create a writable repository first")
        ddl = (sections.get("ddl") or [{}])[0].get("CreateStmt")
        if not ddl:
            raise BackupError("Cannot read repository DDL")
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
        if json.loads(self.hdfs_cmd(["-cat", f"{self.cfg['root']}/__repo_info"])).get("name") != repo:
            raise BackupError("HDFS repository identity mismatch")

    def read_owner(self):
        doc = json.loads(self.hdfs_cmd(["-cat", f"{self.cfg['meta']}/owner.json"]))
        if (doc.get("format") != 1 or doc.get("database") != self.cfg["database"]
                or doc.get("repository") != self.cfg["repository"]
                or doc.get("hdfs_location") != self.cfg["hdfs_location"]
                or not OWNER_HEX_RE.match(str(doc.get("owner", "")))):
            raise BackupError("Repository policy identity mismatch")
        self.owner = doc["owner"]
        return self.owner

    def lock_repository(self, initialize):
        self.check_repository()
        meta = self.cfg["meta"]
        if initialize:
            self.hdfs_cmd(["-mkdir", "-p", meta])
        self.hdfs_cmd(["-mkdir", f"{meta}/lock"])
        self.locked, self.fencing_token = True, new_token()
        self.publish_json(f"{meta}/lock/owner.json", {
            "host": socket.gethostname(), "pid": str(os.getpid()),
            "started_at": utc_now(), "fencing_token": self.fencing_token,
        })
        entries = [e for e in self.hdfs_names(meta) if not UPLOAD_ENTRY_RE.match(e)]
        if "owner.json" not in entries:
            if not (initialize and entries == ["lock"]):
                raise BackupError("Metadata directory is not initialized or contains unexpected files")
            self.publish_json(f"{meta}/owner.json", {
                "format": 1, "owner": new_token(), "database": self.cfg["database"],
                "repository": self.cfg["repository"], "hdfs_location": self.cfg["hdfs_location"],
            })
        self.read_owner()
        self.hdfs_cmd(["-mkdir", "-p", f"{meta}/points", f"{meta}/records", f"{meta}/pins"])

    def release_lock(self):
        if not self.locked:
            return True
        meta = self.cfg["meta"]
        raw = self.hdfs_cmd(["-cat", f"{meta}/lock/owner.json"], check=False)
        if raw is not None:
            try:
                holder_token = json.loads(raw).get("fencing_token")
            except json.JSONDecodeError:
                holder_token = None
            if holder_token is not None and holder_token != self.fencing_token:
                log("Lock ownership changed (fencing token mismatch); refusing to delete active lock")
                self.locked = False
                return False
        out = self.hdfs_cmd(["-rm", "-r", "-f", "-skipTrash", f"{meta}/lock"], check=False)
        self.locked = False
        if out is None:
            log("Lock release failed; inspect the owner process and database jobs before removing the stale lock")
            return False
        return True

    # ---- Metadata documents ----

    def documents(self, folder):
        meta = self.cfg["meta"]
        paths, expected = [], []
        for name in self.hdfs_names(f"{meta}/{folder}"):
            if not name or UPLOAD_ENTRY_RE.match(name):
                continue
            if not DOC_FILE_RE.match(name):
                raise BackupError(f"Unexpected entry in metadata folder {folder}: {name}")
            paths.append(f"{meta}/{folder}/{name}")
            expected.append(name[:-5])

        docs = []
        for offset in range(0, len(paths), HDFS_CAT_BATCH_SIZE):
            try:
                docs.extend(parse_concatenated_json(self.hdfs_cmd(["-cat", *paths[offset:offset + HDFS_CAT_BATCH_SIZE]])))
            except json.JSONDecodeError as exc:
                raise BackupError(f"Invalid {folder} metadata JSON: {exc}") from None

        if sorted(str(d.get("id", "")) for d in docs if isinstance(d, dict)) != sorted(expected):
            raise BackupError(f"Invalid {folder} metadata: document ID/filename mismatch")

        record_id_re = re.compile(rf"^mb_{self.owner[:12]}_[0-9]{{8}}T[0-9]{{6}}Z_[0-9a-f]{{8}}$")
        for doc in docs:
            if (not isinstance(doc, dict) or doc.get("format") != 1
                    or doc.get("owner") != self.owner or not isinstance(doc.get("completed_at"), str)):
                raise BackupError(f"Invalid {folder} metadata: foreign or invalid document")
            if folder == "records":
                if not record_id_re.match(doc["id"]):
                    raise BackupError("Invalid records metadata: invalid snapshot ownership")
            elif not POINT_ID_RE.match(doc["id"]) or not isinstance(doc.get("tables"), dict) or not doc["tables"]:
                raise BackupError(f"Invalid {folder} metadata: invalid recovery point")
        return docs

    def save_document(self, folder, doc):
        payload = {**doc, "format": 1, "owner": self.owner}
        if not payload.get("id"):
            raise BackupError("Document missing id")
        self.publish_json(f"{self.cfg['meta']}/{folder}/{payload['id']}.json", payload)

    # ---- Cluster & table observation ----

    def require_idle(self):
        db = self.cfg["database"]
        sections = self.sql_batch([("backup", f"SHOW BACKUP FROM `{db}`"), ("restore", f"SHOW RESTORE FROM `{db}`")])
        for kind, key in (("BACKUP", "backup"), ("RESTORE", "restore")):
            if any(row.get("State") not in ("FINISHED", "CANCELLED") for row in sections.get(key, [])):
                raise BackupError(f"Database has an active {kind} job; inspect it before retrying")

    @staticmethod
    def _extract_master(frontends):
        connected = [f for f in frontends if f.get("CurrentConnected") == "Yes"]
        if len(connected) != 1 or connected[0].get("IsMaster", "").lower() != "true":
            raise BackupError("Connect directly to the current master FE")
        return connected[0]

    def _resolve_db_id(self):
        if self._cached_db_id is None:
            db = self.cfg["database"]
            matched = [r for r in self.sql("SHOW PROC '/dbs'") if r.get("DbName") == db]
            if len(matched) != 1 or not matched[0].get("DbId", "").isdigit():
                raise BackupError(f"Database {db} missing or invalid DbId")
            self._cached_db_id = matched[0]["DbId"]
        return self._cached_db_id

    @staticmethod
    def _match_table_row(rows, table):
        for pred in (lambda r: r.get("TableName") == table, lambda r: r.get("TableName", "").lower() == table.lower()):
            matched = [r for r in rows if pred(r)]
            if len(matched) == 1:
                return matched[0]
        raise BackupError(f"Table {table} is missing or ambiguous")

    def observe(self, table):
        """Collect complete table metadata in 2 batched SQL calls instead of 8 separate spawns."""
        db, db_id = self.cfg["database"], self._resolve_db_id()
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
        ddl = (batch1.get("ddl") or [{}])[0].get("Create Table")
        if not ddl:
            raise BackupError(f"Cannot read CREATE TABLE for {table}")
        partitions_raw = batch1.get("partitions", [])
        if any(p.get("State") != "NORMAL" for p in partitions_raw):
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
                    "job_id": job.get("JobId", ""), "finish_time": job.get("FinishTime", ""),
                    "index_name": job.get("IndexName", ""),
                })
        build_index_jobs.sort(key=lambda j: (j["job_id"], j["index_name"]))

        batch2 = self.sql_batch([
            ("indexes", f"SHOW PROC '/dbs/{db_id}/{table_id}/index_schema'"),
            ("front_after", "SHOW FRONTENDS"),
        ])
        front_after = self._extract_master(batch2.get("front_after", []))
        if any(front_before.get(k) != front_after.get(k) for k in ("Name", "Version", "ClusterId")):
            raise BackupError("FE identity/version changed while reading metadata")

        partitions = sorted([{
            "name": p["PartitionName"], "id": int(p["PartitionId"]), "version": int(p["VisibleVersion"]),
            "buckets": p.get("Buckets", ""),
            "replication": p.get("ReplicationAllocation") or p.get("ReplicationNum", ""),
            "storage_medium": p.get("StorageMedium", ""), "cooldown_time": p.get("CooldownTime", ""),
            "in_memory": p.get("IsInMemory", ""),
        } for p in partitions_raw], key=lambda p: p["id"])
        return {
            "table_id": table_id, "ddl": ddl,
            "engine_version": front_before.get("Version", ""), "cluster_id": front_before.get("ClusterId", ""),
            "partitions": partitions, "indexes": sorted(batch2.get("indexes", []), key=lambda x: int(x["IndexId"])),
            "build_index_jobs": build_index_jobs,
            "running_transactions": int(table_row.get("RunningTransactionNum", "0")),
        }

    def wait_job(self, kind, label, deadline_mono, previous_ids=()):
        db, key, prev_set, last_state = self.cfg["database"], ("SnapshotName" if kind == "BACKUP" else "Label"), set(previous_ids), None
        while time.monotonic() < deadline_mono:
            matched = [r for r in self.sql(f"SHOW {kind} FROM `{db}`")
                       if r.get(key) == label and r.get("JobId") not in prev_set]
            if len(matched) > 1:
                raise BackupError(f"Ambiguous {kind} job identity")
            if len(matched) == 1:
                state, job_id = matched[0].get("State", ""), matched[0].get("JobId", "")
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
        rows = self.sql(f"SHOW SNAPSHOT ON `{self.cfg['repository']}` WHERE SNAPSHOT = '{label}'")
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
        if hashlib.md5(raw_info.encode("utf-8")).hexdigest() != info_name.rsplit(".", 1)[-1]:
            raise BackupError("Native backup info checksum mismatch")

        info = json.loads(raw_info)
        backup_objects = info.get("backup_objects")
        if (info.get("name") != label or info.get("database") != self.cfg["database"]
                or info.get("backup_result") != "succeed" or info.get("content") != "ALL"
                or not isinstance(backup_objects, dict) or list(backup_objects.keys()) != [table]):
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
        started, point_id, deadline = utc_now(), new_id(), time.monotonic() + self.cfg["run_timeout"]
        points, records = self.documents("points"), self.documents("records")
        record_by_id = {r["id"]: r for r in records}
        previous_tables = max(points, key=lambda p: p["completed_at"]).get("tables", {}) if points else {}
        entries, observations, db, repo = {}, {}, self.cfg["database"], self.cfg["repository"]

        for table in self.cfg["tables"]:
            remaining = int(deadline - time.monotonic())
            if remaining < 600:
                raise BackupError("Insufficient time for next backup; no complete recovery point")
            before = self.observe(table)
            if quiesced and before["running_transactions"] != 0:
                raise BackupError(f"{table} has in-flight transactions")

            old_entry = previous_tables.get(table)
            old_record = record_by_id.get(old_entry["label"]) if old_entry else None
            if old_record is not None and (old_record.get("table") != table
                                           or old_record.get("backup_timestamp") != old_entry.get("backup_timestamp")):
                raise BackupError("Previous recovery point/record mismatch")

            if reuse and old_record is not None and old_record.get("reusable") is True and old_record.get("observation") == before:
                label, timestamp = old_record["id"], old_record["backup_timestamp"]
                self.verify_snapshot(label, table, timestamp)
                after = self.observe(table)
                if before != after:
                    raise BackupError(f"{table} changed during reuse verification")
                log(f"REUSE {table}: {label}")
            else:
                label, timeout = f"mb_{self.owner[:12]}_{new_id()}", min(self.cfg["job_timeout"], remaining)
                self.sql(f"BACKUP SNAPSHOT `{db}`.`{label}` TO `{repo}` ON (`{table}`) PROPERTIES ('type'='full','timeout'='{timeout}')")
                self.wait_job("BACKUP", label, time.monotonic() + timeout)
                native = self.verify_snapshot(label, table)
                timestamp, after = native["backup_timestamp"], self.observe(table)
                struct_keys = ("table_id", "ddl", "indexes", "build_index_jobs", "engine_version", "cluster_id")
                if ({k: before[k] for k in struct_keys} != {k: after[k] for k in struct_keys}
                        or int(before["table_id"]) != native["table"]["id"]):
                    raise BackupError(f"Structure of {table} changed during backup; no complete recovery point")
                reusable = False
                if quiesced:
                    if before != after:
                        raise BackupError(f"{table} changed in the declared quiescent window")
                    observed_pv = [{"name": p["name"], "id": p["id"], "version": p["version"]} for p in before["partitions"]]
                    native_pv = sorted(
                        [{"name": k, "id": v["id"], "version": v["version"]}
                         for k, v in native["table"].get("partitions", {}).items()],
                        key=lambda p: p["id"],
                    )
                    if observed_pv != native_pv:
                        raise BackupError(f"{table} native snapshot does not match observed versions")
                    reusable = True
                self.save_document("records", {
                    "id": label, "table": table, "backup_timestamp": timestamp,
                    "completed_at": utc_now(), "observation": before, "reusable": reusable,
                })
            entries[table], observations[table] = {"label": label, "backup_timestamp": timestamp}, after

        if quiesced and any(observations[t] != self.observe(t) for t in self.cfg["tables"]):
            raise BackupError("Table changed before publishing the recovery point")
        self.save_document("points", {
            "id": point_id, "started_at": started, "completed_at": utc_now(), "tables": entries, "quiesced": quiesced,
        })
        log(f"COMPLETE recovery point {point_id}: {len(self.cfg['tables'])} tables")

    def find_point(self, point_ref):
        merged = {p["id"]: p for p in self.documents("points") + self.documents("pins")}
        if not merged:
            raise BackupError("Recovery point not found; use list")
        if point_ref == "latest":
            return max(merged.values(), key=lambda p: p["completed_at"])
        if point_ref not in merged:
            raise BackupError(f"Recovery point {point_ref} not found; use list")
        return merged[point_ref]

    def _build_swap_sql(self, table, target, record):
        db, ddl = self.cfg["database"], record.get("observation", {}).get("ddl", "")
        lines = [
            "-- Restore FINISHED. Validate schema, partitions, rollups and business data before executing.",
            "-- Pause writes/DDL, pause any Routine Load jobs bound to this table, and drain in-flight imports first.",
            "-- Note: Routine Load binds by tableId; after swap=true recreate/update Routine Load to target live table.",
            "-- Note: Async MVs (MTMVs) depending on this table will be marked unavailable and need refresh.",
            f'ALTER TABLE `{db}`.`{table}` REPLACE WITH TABLE `{target}` PROPERTIES ("swap"="true");',
        ]
        if re.search(r'"dynamic_partition\.enable"\s*=\s*"true"', ddl):
            lines += [
                "-- Dynamic partition handoff: disable on swapped-out old table, re-enable on live restored table:",
                f'ALTER TABLE `{db}`.`{target}` SET ("dynamic_partition.enable" = "false");',
                f'ALTER TABLE `{db}`.`{table}` SET ("dynamic_partition.enable" = "true");',
            ]
        colocate = re.search(r'"colocate_with"\s*=\s*"([^"]+)"', ddl)
        if colocate:
            lines += [
                "-- Colocate handoff: detach swapped-out old table and re-attach live restored table:",
                f'ALTER TABLE `{db}`.`{target}` SET ("colocate_with" = "");',
                f'ALTER TABLE `{db}`.`{table}` SET ("colocate_with" = "{colocate.group(1)}");',
            ]
        return "\n".join(lines + ["-- Rebuild optimizer statistics after swap:", f"ANALYZE TABLE `{db}`.`{table}`;"]) + "\n"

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
        matched = [r for r in self.documents("records")
                   if r["id"] == entry["label"] and r.get("table") == table
                   and r.get("backup_timestamp") == entry["backup_timestamp"]]
        if len(matched) != 1:
            raise BackupError("Backup record mismatch")
        record, db = matched[0], self.cfg["database"]
        if any(val.lower() == target.lower() for row in self.sql(f"SHOW TABLES FROM `{db}`") for val in row.values()):
            raise BackupError(f"Restore target {target} already exists")

        label, timestamp = entry["label"], entry["backup_timestamp"]
        self.verify_snapshot(label, table, timestamp)
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        out_path = out_path.resolve()
        swap_file, ddl_file = out_path / f"{target}.swap.sql", out_path / f"{target}.backup-ddl.sql"
        if swap_file.exists() or ddl_file.exists():
            raise BackupError("SQL output already exists")

        prev_jobs = [r.get("JobId") for r in self.sql(f"SHOW RESTORE FROM `{db}`")]
        self.sql(
            f"RESTORE SNAPSHOT `{db}`.`{label}` FROM `{self.cfg['repository']}` ON (`{table}` AS `{target}`) "
            f"PROPERTIES ('backup_timestamp'='{timestamp}','reserve_replica'='{str(reserve_replica).lower()}',"
            f"'timeout'='{self.cfg['job_timeout']}')"
        )
        self.wait_job("RESTORE", label, time.monotonic() + self.cfg["job_timeout"], prev_jobs)
        self.observe(target)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        for path, text in ((ddl_file, record["observation"]["ddl"] + ";\n"),
                           (swap_file, self._build_swap_sql(table, target, record))):
            with os.fdopen(os.open(str(path), flags, 0o600), "w", encoding="utf-8") as fh:
                fh.write(text)
        log(f"RESTORED {db}.{target}; validate it, then use {swap_file}")

    def _hdfs_rm_batched(self, paths, recursive=False):
        flag = ["-rm", "-r", "-f"] if recursive else ["-rm", "-f"]
        for offset in range(0, len(paths), HDFS_RM_BATCH_SIZE):
            self.hdfs_cmd([*flag, *paths[offset:offset + HDFS_RM_BATCH_SIZE]])

    def do_prune(self, apply=False, force_stale=False, gc_orphans=False):
        self.require_idle()
        tz = self.cfg["timezone"]
        cutoff = (datetime.now(tz).date() - timedelta(days=self.cfg["retention_days"] - 1)).strftime("%Y-%m-%d")
        plan = compute_retention_plan(self.documents("points"), self.documents("records"),
                                      self.documents("pins"), cutoff, tz)
        latest_dt = datetime.strptime(plan["latest"]["completed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age = int((datetime.now(timezone.utc) - latest_dt).total_seconds())
        if age < 0:
            raise BackupError("Recovery point is in the future; check clocks")
        if apply and not force_stale and age >= STALE_PRUNE_MAX_AGE_SECONDS:
            raise BackupError("Latest complete recovery point is older than 36 hours; cleanup refused "
                              "(pass --force-stale only after verifying backup health / freeing full HDFS)")

        prefix, meta = ("DELETE" if apply else "WOULD DELETE"), self.cfg["meta"]
        expired_pts = [f"{meta}/points/{p['id']}.json" for p in plan["expired"]]
        for p in plan["expired"]:
            log(f"{prefix} recovery point {p['id']}")
        unused_snaps, unused_recs = [], []
        for r in plan["unused"]:
            log(f"{prefix} unreferenced snapshot {r['id']}")
            unused_snaps.append(self.snapshot_path(r["id"]))
            unused_recs.append(f"{meta}/records/{r['id']}.json")
        orphans = []
        if gc_orphans:
            own_prefix, known = f"__ss_mb_{self.owner[:12]}_", set(plan["all_records"]) | plan["referenced"]
            for entry in self.hdfs_names(self.cfg["root"]):
                if entry.startswith(own_prefix) and entry[len("__ss_"):] not in known:
                    label = entry[len("__ss_"):]
                    orphans.append(self.snapshot_path(label))
                    log(f"{prefix} orphan snapshot directory {label}")
        if apply:
            for paths, rec in ((expired_pts, False), (unused_snaps, True), (unused_recs, False), (orphans, True)):
                if paths:
                    self._hdfs_rm_batched(paths, recursive=rec)
        log(f"Cleanup apply={str(apply).lower()}: {len(plan['expired'])} points, "
            f"{len(plan['unused'])} snapshots, {len(orphans)} orphans")

    def do_pin(self, command, point_ref):
        point = self.find_point(point_ref)
        pid, pinned = point["id"], {p["id"] for p in self.documents("pins")}
        if command == "unpin":
            if pid not in pinned:
                raise BackupError(f"Point {pid} is not pinned")
            self.hdfs_cmd(["-rm", f"{self.cfg['meta']}/pins/{pid}.json"])
        elif pid not in pinned:
            self.save_document("pins", point)
        log(f"{command} {pid}")

    def do_list(self):
        """Read-only listing: does NOT require acquiring the exclusive write lock."""
        self.check_repository()
        self.read_owner()
        pins = self.documents("pins")
        pinned_ids = {p["id"] for p in pins}
        merged = {p["id"]: p for p in self.documents("points") + pins}
        for p in sorted(merged.values(), key=lambda x: x["completed_at"]):
            print(f"{p['id']}\t{p['completed_at']}\t{len(p['tables'])}\t{'PINNED' if p['id'] in pinned_ids else ''}")


def build_parser():
    parser = argparse.ArgumentParser(prog="massdb_backup.py",
                                     description="MassDB SQL daily per-table HDFS backup and restore scheduler.")
    parser.add_argument("--config", required=True, help="Path to JSON backup configuration")
    sub = parser.add_subparsers(dest="command", required=True)
    p_backup = sub.add_parser("backup", help="Run per-table backups and publish a recovery point")
    p_backup.add_argument("--reuse-unchanged", action="store_true", help="Reuse unchanged tables (requires --quiesced)")
    p_backup.add_argument("--quiesced", action="store_true", help="Assert writes/DDL/loads are paused for the whole run")
    sub.add_parser("list", help="List complete recovery points (lock-free read-only)")
    p_restore = sub.add_parser("restore", help="Restore a table into a new table and emit swap SQL")
    for flag, kw in (("--point", {"required": True}), ("--table", {"required": True}),
                     ("--as", {"dest": "target", "required": True}), ("--output-dir", {"required": True}),
                     ("--no-reserve-replica", {"action": "store_true"})):
        p_restore.add_argument(flag, **kw)
    p_prune = sub.add_parser("prune", help="Preview or apply reference-aware retention cleanup")
    for flag in ("--apply", "--force-stale", "--gc-orphans"):
        p_prune.add_argument(flag, action="store_true")
    for name in ("pin", "unpin"):
        sub.add_parser(name).add_argument("--point", required=True)
    return parser


def main(argv=None):
    os.umask(0o077)
    args = build_parser().parse_args(argv)
    if args.command == "backup" and args.reuse_unchanged and not args.quiesced:
        log("ERROR: --reuse-unchanged requires --quiesced")
        return 1
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda signum, _f: (_ for _ in ()).throw(SystemExit(128 + signum)))

    exit_code = 0
    with tempfile.TemporaryDirectory(prefix="massdb-backup.") as work_dir:
        mgr = None
        try:
            mgr = BackupManager(load_config(args.config), work_dir)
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
            if mgr is not None:
                if not mgr.release_lock():
                    exit_code = 1
                mgr.close()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
