#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Isolated MassDB SQL FE/BE cluster harness for backtest, chaos, and soak runs."""

import base64
import dataclasses
import hashlib
import json
import os
import resource
import shutil
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


DEFAULT_JAVA_HOME = "/usr/lib/jvm/jdk-17.0.2"
PROXY_ENV_VARS = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY")

JDK17_ADD_OPENS = (
    "--add-opens=java.base/java.lang=ALL-UNNAMED "
    "--add-opens=java.base/java.lang.invoke=ALL-UNNAMED "
    "--add-opens=java.base/java.lang.reflect=ALL-UNNAMED "
    "--add-opens=java.base/java.io=ALL-UNNAMED "
    "--add-opens=java.base/java.net=ALL-UNNAMED "
    "--add-opens=java.base/java.nio=ALL-UNNAMED "
    "--add-opens=java.base/java.util=ALL-UNNAMED "
    "--add-opens=java.base/java.util.concurrent=ALL-UNNAMED "
    "--add-opens=java.base/java.util.concurrent.atomic=ALL-UNNAMED "
    "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED "
    "--add-opens=java.base/sun.nio.cs=ALL-UNNAMED "
    "--add-opens=java.base/sun.security.action=ALL-UNNAMED "
    "--add-opens=java.base/sun.util.calendar=ALL-UNNAMED "
    "--add-opens=java.security.jgss/sun.security.krb5=ALL-UNNAMED "
    "--add-opens=java.management/sun.management=ALL-UNNAMED "
    "--add-opens=java.base/jdk.internal.ref=ALL-UNNAMED "
    "--add-opens=java.xml/com.sun.org.apache.xerces.internal.jaxp=ALL-UNNAMED"
)


@dataclasses.dataclass
class FeNodeConfig:
    node_id: str
    host: str
    http_port: int
    rpc_port: int
    query_port: int
    edit_log_port: int
    arrow_flight_sql_port: int
    home_dir: Path
    meta_dir: Path
    log_dir: Path
    gc_mode: str = "zgc"
    heap_mb: int = 1024
    extra_conf: Dict[str, str] = dataclasses.field(default_factory=dict)
    helper_addr: Optional[str] = None
    pid: Optional[int] = None

    @property
    def gc_log_path(self) -> Path:
        return self.log_dir / "fe.gc.log"

    @property
    def pid_file(self) -> Path:
        return self.home_dir / "bin" / "fe.pid"


@dataclasses.dataclass
class BeNodeConfig:
    node_id: str
    host: str
    be_port: int
    webserver_port: int
    heartbeat_service_port: int
    brpc_port: int
    arrow_flight_sql_port: int
    home_dir: Path
    storage_dir: Path
    log_dir: Path
    mem_limit: str = "3G"
    jvm_heap_mb: int = 512
    enable_jemalloc_prof: bool = False
    extra_conf: Dict[str, str] = dataclasses.field(default_factory=dict)
    pid: Optional[int] = None

    @property
    def pid_file(self) -> Path:
        return self.home_dir / "bin" / "be.pid"


@dataclasses.dataclass
class SqlResult:
    columns: List[str]
    rows: List[List[str]]
    elapsed_ms: float
    raw_stdout: str


@dataclasses.dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str]
    body: str
    elapsed_ms: float

    def json(self) -> Any:
        return json.loads(self.body)


def detect_java_home(explicit: Optional[str] = None) -> str:
    """Resolve a JDK 17 JAVA_HOME suitable for FE/BE and jcmd/jmap."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    env_java = os.environ.get("JAVA_HOME")
    if env_java:
        candidates.append(env_java)
    candidates.append(DEFAULT_JAVA_HOME)
    for cand in candidates:
        java_bin = Path(cand) / "bin" / "java"
        jcmd_bin = Path(cand) / "bin" / "jcmd"
        if java_bin.is_file() and os.access(java_bin, os.X_OK) and jcmd_bin.is_file():
            return str(Path(cand).resolve())
    raise RuntimeError(
        "Could not locate JDK 17 with jcmd; set JAVA_HOME or install at " + DEFAULT_JAVA_HOME
    )


def build_clean_subprocess_env(java_home: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Return an environment with proxy variables stripped and JAVA_HOME set."""
    env = dict(os.environ)
    for key in PROXY_ENV_VARS:
        env.pop(key, None)
    env["JAVA_HOME"] = java_home
    java_bin = os.path.join(java_home, "bin")
    env["PATH"] = f"{java_bin}:{env.get('PATH', '/usr/bin:/bin')}"
    if extra:
        env.update(extra)
    return env


def raise_nofile_limit(target: int = 65536) -> None:
    """Best-effort raise of soft RLIMIT_NOFILE inside child processes."""
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        desired = target if hard == resource.RLIM_INFINITY else min(target, hard)
        if desired > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
    except (OSError, ValueError):
        pass


def collect_host_limits() -> Dict[str, Any]:
    """Inspect kernel parameters relevant to FE/BE startup and memory behavior."""
    info: Dict[str, Any] = {}
    try:
        info["vm_max_map_count"] = int(Path("/proc/sys/vm/max_map_count").read_text().strip())
    except OSError:
        info["vm_max_map_count"] = None
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        info["nofile_soft"] = soft
        info["nofile_hard"] = hard
    except OSError:
        info["nofile_soft"] = None
        info["nofile_hard"] = None
    try:
        swaps = Path("/proc/swaps").read_text().splitlines()
        info["swap_active_devices"] = max(0, len(swaps) - 1)
    except OSError:
        info["swap_active_devices"] = None
    try:
        meminfo = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                meminfo[parts[0][:-1]] = int(parts[1]) * 1024
        info["mem_total_bytes"] = meminfo.get("MemTotal")
        info["mem_available_bytes"] = meminfo.get("MemAvailable")
    except OSError:
        pass
    return info


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if a TCP port can currently be bound on host."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def allocate_free_ports(count: int, start_port: int = 28000, host: str = "127.0.0.1") -> List[int]:
    """Allocate `count` distinct currently unused local TCP ports."""
    ports: List[int] = []
    candidate = start_port
    while len(ports) < count and candidate < 60000:
        if is_port_free(candidate, host=host):
            ports.append(candidate)
        candidate += 1
    if len(ports) < count:
        raise RuntimeError(f"Could not find {count} free TCP ports starting at {start_port}")
    return ports


def build_fe_java_opts(gc_mode: str, heap_mb: int, log_dir: Path) -> str:
    """Build deterministic JDK 17 JVM options for ZGC or G1GC with NMT and GC logs."""
    gc_mode_norm = gc_mode.strip().lower()
    if gc_mode_norm == "zgc":
        gc_flags = "-XX:+UseZGC -XX:+ZUncommit -XX:ZUncommitDelay=60"
    elif gc_mode_norm == "g1":
        gc_flags = "-XX:+UseG1GC -XX:MaxGCPauseMillis=200"
    else:
        raise ValueError(f"Unsupported gc_mode: {gc_mode!r} (expected 'zgc' or 'g1')")

    gc_log = str(log_dir / "fe.gc.log")
    opts = [
        "-Dfile.encoding=UTF-8",
        "-Djavax.security.auth.useSubjectCredsOnly=false",
        f"-Xms{heap_mb}m",
        f"-Xmx{heap_mb}m",
        gc_flags,
        "-XX:NativeMemoryTracking=detail",
        "-XX:+HeapDumpOnOutOfMemoryError",
        f"-XX:HeapDumpPath={log_dir}",
        f"-Xlog:gc*,safepoint:file={gc_log}:time,uptime,level,tags:filecount=10,filesize=50M",
        "-Darrow.enable_null_check_for_get=false",
        JDK17_ADD_OPENS,
    ]
    return " ".join(opts)


def render_fe_conf(node: FeNodeConfig, java_home: str) -> str:
    """Render an isolated fe.conf for a backtest FE node."""
    java_opts = build_fe_java_opts(node.gc_mode, node.heap_mb, node.log_dir)
    lines = [
        "# Auto-generated by tools/backtest/cluster_harness.py",
        f"JAVA_HOME = {java_home}",
        f"LOG_DIR = {node.log_dir}",
        f'JAVA_OPTS_FOR_JDK_17="{java_opts}"',
        f"meta_dir = {node.meta_dir}",
        f"sys_log_dir = {node.log_dir}",
        f"audit_log_dir = {node.log_dir}",
        f"http_port = {node.http_port}",
        f"rpc_port = {node.rpc_port}",
        f"query_port = {node.query_port}",
        f"edit_log_port = {node.edit_log_port}",
        f"arrow_flight_sql_port = {node.arrow_flight_sql_port}",
        f"priority_networks = {node.host}/32",
        "sys_log_level = INFO",
        "sys_log_mode = ASYNC",
        "enable_https = false",
    ]
    for key, value in sorted(node.extra_conf.items()):
        lines.append(f"{key} = {value}")
    return "\n".join(lines) + "\n"


def render_be_conf(node: BeNodeConfig, java_home: str) -> str:
    """Render an isolated be.conf for a backtest BE node."""
    prof_active = "true" if node.enable_jemalloc_prof else "false"
    jemalloc_conf = (
        "percpu_arena:percpu,background_thread:true,metadata_thp:auto,"
        f"muzzy_decay_ms:5000,dirty_decay_ms:5000,oversize_threshold:0,"
        f"prof:true,prof_active:{prof_active},lg_prof_interval:-1,lg_extent_max_active_fit:8"
    )
    be_java_opts = (
        f"-Dfile.encoding=UTF-8 -Djol.skipHotspotSAAttach=true -Xmx{node.jvm_heap_mb}m "
        f"-DlogPath={node.log_dir}/jni.log "
        f"-Xlog:gc*:{node.log_dir}/be.gc.log:time,uptime:filecount=5,filesize=20M "
        "-Djavax.security.auth.useSubjectCredsOnly=false "
        "-Dsun.java.command=DorisBE -XX:-CriticalJNINatives -XX:+IgnoreUnrecognizedVMOptions "
        "-Darrow.enable_null_check_for_get=false "
        + JDK17_ADD_OPENS
    )
    lines = [
        "# Auto-generated by tools/backtest/cluster_harness.py",
        f"JAVA_HOME = {java_home}",
        f"LOG_DIR = {node.log_dir}",
        f'JAVA_OPTS_FOR_JDK_17="{be_java_opts}"',
        f'JEMALLOC_CONF="{jemalloc_conf}"',
        'JEMALLOC_PROF_PRFIX="jemalloc_heap_profile_"',
        f"be_port = {node.be_port}",
        f"webserver_port = {node.webserver_port}",
        f"heartbeat_service_port = {node.heartbeat_service_port}",
        f"brpc_port = {node.brpc_port}",
        f"arrow_flight_sql_port = {node.arrow_flight_sql_port}",
        f"priority_networks = {node.host}/32",
        f"storage_root_path = {node.storage_dir}",
        f"sys_log_dir = {node.log_dir}",
        f"mem_limit = {node.mem_limit}",
        "enable_https = false",
        "sys_log_level = INFO",
        "AWS_EC2_METADATA_DISABLED=true",
    ]
    for key, value in sorted(node.extra_conf.items()):
        lines.append(f"{key} = {value}")
    return "\n".join(lines) + "\n"


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def http_request(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    basic_auth: Optional[Tuple[str, str]] = None,
    timeout: float = 10.0,
) -> HttpResponse:
    """Perform a direct HTTP request bypassing any environment proxy."""
    req_headers = dict(headers or {})
    if basic_auth is not None:
        token = base64.b64encode(f"{basic_auth[0]}:{basic_auth[1]}".encode("utf-8")).decode("ascii")
        req_headers["Authorization"] = f"Basic {token}"
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    start = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = (time.monotonic() - start) * 1000.0
            return HttpResponse(
                status=resp.status,
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=raw,
                elapsed_ms=elapsed_ms,
            )
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        elapsed_ms = (time.monotonic() - start) * 1000.0
        return HttpResponse(
            status=err.code,
            headers={k.lower(): v for k, v in err.headers.items()},
            body=raw,
            elapsed_ms=elapsed_ms,
        )


def mysql_query(
    host: str,
    port: int,
    sql: str,
    user: str = "root",
    password: str = "",
    database: Optional[str] = None,
    timeout: float = 30.0,
    mysql_bin: str = "/usr/bin/mysql",
    use_stdin: bool = False,
) -> SqlResult:
    """Execute SQL via the local MySQL CLI client and parse TSV output."""
    cmd = [
        mysql_bin,
        "-h",
        host,
        "-P",
        str(port),
        "-u",
        user,
        "--protocol=TCP",
        "--batch",
        "--raw",
        "--connect-timeout=5",
    ]
    if password:
        cmd.append(f"-p{password}")
    if database:
        cmd.extend(["-D", database])
    stdin_payload: Optional[str] = None
    if use_stdin:
        stdin_payload = sql if sql.endswith("\n") else sql + "\n"
    else:
        cmd.extend(["-e", sql])

    start = time.monotonic()
    proc = subprocess.run(
        cmd,
        input=stdin_payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = (time.monotonic() - start) * 1000.0
    if proc.returncode != 0:
        sql_hint = "<redacted-stdin>" if use_stdin else sql[:200]
        raise RuntimeError(
            f"MySQL command failed (rc={proc.returncode}, host={host}:{port}): "
            f"{proc.stderr.strip() or proc.stdout.strip()} | SQL={sql_hint}"
        )
    lines = [line for line in proc.stdout.splitlines() if line != ""]
    if not lines:
        return SqlResult(columns=[], rows=[], elapsed_ms=elapsed_ms, raw_stdout=proc.stdout)
    columns = lines[0].split("\t")
    rows = [line.split("\t") for line in lines[1:]]
    return SqlResult(columns=columns, rows=rows, elapsed_ms=elapsed_ms, raw_stdout=proc.stdout)


def _is_pid_alive(pid: Optional[int]) -> bool:
    if pid is None or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def find_processes_matching(substring: str) -> List[Tuple[int, str]]:
    """Scan /proc for alive processes whose command line contains substring."""
    matches: List[Tuple[int, str]] = []
    my_pid = os.getpid()
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return matches
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode(
                "utf-8", errors="replace"
            )
        except OSError:
            continue
        if substring in cmdline:
            matches.append((pid, cmdline.strip()))
    return matches


def _symlink_if_exists(src: Path, dst: Path) -> None:
    if src.exists() and not dst.exists():
        dst.symlink_to(src.resolve())


class ClusterHarness:
    """Provisions, runs, queries, and cleanly tears down isolated FE/BE clusters."""

    def __init__(
        self,
        output_dir: Path,
        run_dir: Path,
        fe_count: int = 1,
        be_count: int = 1,
        gc_mode: str = "zgc",
        fe_heap_mb: int = 1024,
        be_mem_limit: str = "3G",
        be_jvm_heap_mb: int = 512,
        enable_jemalloc_prof: bool = False,
        base_port: int = 28100,
        java_home: Optional[str] = None,
        fe_extra_conf: Optional[Dict[str, str]] = None,
        be_extra_conf: Optional[Dict[str, str]] = None,
    ) -> None:
        self.output_dir = output_dir.resolve()
        self.fe_dist = self.output_dir / "fe"
        self.be_dist = self.output_dir / "be"
        self.run_dir = run_dir.resolve()
        self.java_home = detect_java_home(java_home)
        self.gc_mode = gc_mode
        self.fe_nodes: List[FeNodeConfig] = []
        self.be_nodes: List[BeNodeConfig] = []

        if not (self.fe_dist / "lib" / "doris-fe.jar").is_file():
            raise FileNotFoundError(f"FE distribution missing: {self.fe_dist / 'lib' / 'doris-fe.jar'}")
        if be_count > 0 and not (self.be_dist / "lib" / "doris_be").is_file():
            raise FileNotFoundError(f"BE distribution missing: {self.be_dist / 'lib' / 'doris_be'}")

        ports_needed = fe_count * 5 + be_count * 5
        ports = allocate_free_ports(ports_needed, start_port=base_port)
        cursor = 0

        master_edit_log_addr: Optional[str] = None
        for idx in range(fe_count):
            fe_ports = ports[cursor : cursor + 5]
            cursor += 5
            node_id = f"fe{idx + 1}"
            home = self.run_dir / node_id
            helper = None if idx == 0 else master_edit_log_addr
            if idx == 0:
                master_edit_log_addr = f"127.0.0.1:{fe_ports[3]}"
            self.fe_nodes.append(
                FeNodeConfig(
                    node_id=node_id,
                    host="127.0.0.1",
                    http_port=fe_ports[0],
                    rpc_port=fe_ports[1],
                    query_port=fe_ports[2],
                    edit_log_port=fe_ports[3],
                    arrow_flight_sql_port=fe_ports[4],
                    home_dir=home,
                    meta_dir=home / "doris-meta",
                    log_dir=home / "log",
                    gc_mode=gc_mode,
                    heap_mb=fe_heap_mb,
                    extra_conf=dict(fe_extra_conf or {}),
                    helper_addr=helper,
                )
            )

        for idx in range(be_count):
            be_ports = ports[cursor : cursor + 5]
            cursor += 5
            node_id = f"be{idx + 1}"
            home = self.run_dir / node_id
            self.be_nodes.append(
                BeNodeConfig(
                    node_id=node_id,
                    host="127.0.0.1",
                    be_port=be_ports[0],
                    webserver_port=be_ports[1],
                    heartbeat_service_port=be_ports[2],
                    brpc_port=be_ports[3],
                    arrow_flight_sql_port=be_ports[4],
                    home_dir=home,
                    storage_dir=home / "storage",
                    log_dir=home / "log",
                    mem_limit=be_mem_limit,
                    jvm_heap_mb=be_jvm_heap_mb,
                    enable_jemalloc_prof=enable_jemalloc_prof,
                    extra_conf=dict(be_extra_conf or {}),
                )
            )

    def stage_nodes(self) -> None:
        """Create isolated per-node directories sharing read-only dist libs via symlinks."""
        self.run_dir.mkdir(parents=True, exist_ok=True)
        for fe in self.fe_nodes:
            self._stage_fe_node(fe)
        for be in self.be_nodes:
            self._stage_be_node(be)

    def _stage_fe_node(self, node: FeNodeConfig) -> None:
        node.home_dir.mkdir(parents=True, exist_ok=True)
        node.meta_dir.mkdir(parents=True, exist_ok=True)
        node.log_dir.mkdir(parents=True, exist_ok=True)

        bin_dir = node.home_dir / "bin"
        if not bin_dir.exists():
            shutil.copytree(self.fe_dist / "bin", bin_dir)
        conf_dir = node.home_dir / "conf"
        if not conf_dir.exists():
            shutil.copytree(self.fe_dist / "conf", conf_dir)
        (conf_dir / "fe.conf").write_text(render_fe_conf(node, self.java_home), encoding="utf-8")

        for name in (
            "lib",
            "webroot",
            "minidump",
            "arthas",
            "plugins",
            "mysql_ssl_default_certificate",
            "licenses",
        ):
            _symlink_if_exists(self.fe_dist / name, node.home_dir / name)

    def _stage_be_node(self, node: BeNodeConfig) -> None:
        node.home_dir.mkdir(parents=True, exist_ok=True)
        node.storage_dir.mkdir(parents=True, exist_ok=True)
        node.log_dir.mkdir(parents=True, exist_ok=True)

        bin_dir = node.home_dir / "bin"
        if not bin_dir.exists():
            shutil.copytree(self.be_dist / "bin", bin_dir)
        conf_dir = node.home_dir / "conf"
        if not conf_dir.exists():
            shutil.copytree(self.be_dist / "conf", conf_dir)
        (conf_dir / "be.conf").write_text(render_be_conf(node, self.java_home), encoding="utf-8")

        for name in ("lib", "www", "dict", "tools", "plugins", "licenses"):
            _symlink_if_exists(self.be_dist / name, node.home_dir / name)

    def start_fe(self, node: FeNodeConfig, wait_timeout: float = 120.0, use_helper: bool = True) -> int:
        """Start an FE node as a daemon and wait for bootstrap + SQL readiness."""
        cmd = ["bash", str(node.home_dir / "bin" / "start_fe.sh"), "--daemon"]
        if use_helper and node.helper_addr:
            cmd.extend(["--helper", node.helper_addr])
        env = build_clean_subprocess_env(self.java_home)
        proc = subprocess.run(
            cmd,
            cwd=str(node.home_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=raise_nofile_limit,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to launch {node.node_id}: rc={proc.returncode} "
                f"stdout={proc.stdout.strip()} stderr={proc.stderr.strip()}"
            )
        pid = self._read_pid_with_retry(node.pid_file, timeout=10.0)
        node.pid = pid
        self._wait_for_fe_ready(node, timeout=wait_timeout)
        return pid

    def start_be(self, node: BeNodeConfig, wait_timeout: float = 90.0) -> int:
        """Start a BE node as a daemon and wait for HTTP /api/health readiness."""
        cmd = ["bash", str(node.home_dir / "bin" / "start_be.sh"), "--daemon"]
        env = build_clean_subprocess_env(self.java_home, extra={"SKIP_CHECK_ULIMIT": "true"})
        proc = subprocess.run(
            cmd,
            cwd=str(node.home_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=raise_nofile_limit,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to launch {node.node_id}: rc={proc.returncode} "
                f"stdout={proc.stdout.strip()} stderr={proc.stderr.strip()}"
            )
        # start_be.sh does not write be.pid until doris_be itself writes it or wait for process.
        pid = self._read_pid_with_retry(node.pid_file, timeout=20.0)
        node.pid = pid
        self._wait_for_be_health(node, timeout=wait_timeout)
        return pid

    def register_and_wait_be(self, master: FeNodeConfig, be: BeNodeConfig, timeout: float = 60.0) -> None:
        """Register a BE with the master FE and wait until SHOW BACKENDS reports Alive=true."""
        addr = f"{be.host}:{be.heartbeat_service_port}"
        mysql_query(master.host, master.query_port, f'ALTER SYSTEM ADD BACKEND "{addr}"')
        deadline = time.monotonic() + timeout
        last_rows: List[List[str]] = []
        while time.monotonic() < deadline:
            res = mysql_query(master.host, master.query_port, "SHOW BACKENDS")
            last_rows = res.rows
            col_idx = {name: i for i, name in enumerate(res.columns)}
            hb_i = col_idx.get("HeartbeatPort")
            alive_i = col_idx.get("Alive")
            if hb_i is not None and alive_i is not None:
                for row in res.rows:
                    if (
                        len(row) > max(hb_i, alive_i)
                        and row[hb_i] == str(be.heartbeat_service_port)
                        and row[alive_i].lower() == "true"
                    ):
                        return
            time.sleep(1.0)
        raise TimeoutError(
            f"BE {be.node_id} ({addr}) did not become Alive within {timeout}s; "
            f"SHOW BACKENDS rows={last_rows}"
        )

    def import_license_file(self, master: FeNodeConfig, license_file: Path) -> None:
        """Import a compact JWS license certificate via mysql stdin without leaking it in argv."""
        cert_bytes = license_file.read_bytes().strip()
        if len(cert_bytes) == 0 or len(cert_bytes) > 64 * 1024:
            raise ValueError(f"License file {license_file} must be between 1 and 65536 bytes")
        cert = cert_bytes.decode("ascii")
        if cert.count(".") != 2 or any(ch.isspace() or ch in "'\";" for ch in cert):
            raise ValueError(f"License file {license_file} does not look like a compact JWS")
        mysql_query(
            master.host,
            master.query_port,
            f"ADMIN IMPORT LICENSE '{cert}';",
            use_stdin=True,
            timeout=30.0,
        )

    def start_all(
        self,
        register_backends: bool = True,
        license_file: Optional[Path] = None,
    ) -> None:
        """Stage and start all configured FE and BE nodes."""
        self.stage_nodes()
        if not self.fe_nodes:
            raise RuntimeError("At least one FE node is required")
        master = self.fe_nodes[0]
        self.start_fe(master, use_helper=False)

        for follower in self.fe_nodes[1:]:
            addr = f"{follower.host}:{follower.edit_log_port}"
            mysql_query(master.host, master.query_port, f'ALTER SYSTEM ADD FOLLOWER "{addr}"')
            self.start_fe(follower, use_helper=True)

        if license_file is not None:
            self.import_license_file(master, license_file)

        for be in self.be_nodes:
            self.start_be(be)
            if register_backends:
                self.register_and_wait_be(master, be)

    def kill_node(self, node: Any, sig: int = signal.SIGKILL) -> None:
        """Send a signal directly to a node's PID (used in chaos testing)."""
        if node.pid and _is_pid_alive(node.pid):
            os.kill(node.pid, sig)

    def stop_all(self, grace_seconds: float = 15.0) -> Dict[str, Any]:
        """Stop all BE and FE nodes and verify zero orphan processes remain."""
        stopped: List[str] = []
        force_killed: List[int] = []

        for be in self.be_nodes:
            self._stop_single_node(be, "stop_be.sh", grace_seconds, stopped, force_killed)
        for fe in reversed(self.fe_nodes):
            self._stop_single_node(fe, "stop_fe.sh", grace_seconds, stopped, force_killed)

        # Sweep any straggler processes referencing this run_dir.
        stragglers = find_processes_matching(str(self.run_dir))
        for pid, _cmdline in stragglers:
            try:
                os.kill(pid, signal.SIGKILL)
                force_killed.append(pid)
            except OSError:
                pass
        if stragglers:
            time.sleep(1.0)

        remaining_in_run_dir = find_processes_matching(str(self.run_dir))
        return {
            "stopped_nodes": stopped,
            "force_killed_pids": force_killed,
            "remaining_run_dir_pids": [pid for pid, _ in remaining_in_run_dir],
            "clean_teardown": len(remaining_in_run_dir) == 0,
        }

    def _stop_single_node(
        self,
        node: Any,
        stop_script: str,
        grace_seconds: float,
        stopped: List[str],
        force_killed: List[int],
    ) -> None:
        pid = node.pid
        if pid is None and node.pid_file.is_file():
            try:
                pid = int(node.pid_file.read_text().strip())
            except ValueError:
                pid = None
        script = node.home_dir / "bin" / stop_script
        if script.is_file() and _is_pid_alive(pid):
            subprocess.run(
                ["bash", str(script)],
                cwd=str(node.home_dir),
                env=build_clean_subprocess_env(self.java_home),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
        deadline = time.monotonic() + grace_seconds
        while _is_pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.5)
        if _is_pid_alive(pid) and pid is not None:
            try:
                os.kill(pid, signal.SIGKILL)
                force_killed.append(pid)
            except OSError:
                pass
            time.sleep(0.5)
        stopped.append(node.node_id)
        node.pid = None

    def _read_pid_with_retry(self, pid_file: Path, timeout: float) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pid_file.is_file():
                text = pid_file.read_text(encoding="utf-8", errors="replace").strip()
                if text.isdigit():
                    pid = int(text)
                    if _is_pid_alive(pid):
                        return pid
            time.sleep(0.3)
        raise TimeoutError(f"PID file {pid_file} did not yield a live PID within {timeout}s")

    def _wait_for_fe_ready(self, node: FeNodeConfig, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        last_err = "not started"
        url = f"http://{node.host}:{node.http_port}/api/bootstrap"
        while time.monotonic() < deadline:
            if not _is_pid_alive(node.pid):
                fe_out = self._tail_file(node.log_dir / "fe.out", 40)
                raise RuntimeError(
                    f"FE {node.node_id} (pid={node.pid}) exited prematurely during startup.\n"
                    f"fe.out tail:\n{fe_out}"
                )
            try:
                resp = http_request(url, timeout=3.0)
                if resp.status == 200:
                    payload = resp.json()
                    if payload.get("msg") == "success":
                        mysql_query(node.host, node.query_port, "SHOW FRONTENDS", timeout=5.0)
                        return
                    last_err = f"bootstrap body={resp.body[:200]}"
                else:
                    last_err = f"bootstrap status={resp.status}"
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)
            time.sleep(1.0)
        fe_out = self._tail_file(node.log_dir / "fe.out", 40)
        raise TimeoutError(
            f"FE {node.node_id} did not become ready within {timeout}s (last_err={last_err}).\n"
            f"fe.out tail:\n{fe_out}"
        )

    def _wait_for_be_health(self, node: BeNodeConfig, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        last_err = "not started"
        url = f"http://{node.host}:{node.webserver_port}/api/health"
        while time.monotonic() < deadline:
            if not _is_pid_alive(node.pid):
                be_out = self._tail_file(node.log_dir / "be.out", 40)
                raise RuntimeError(
                    f"BE {node.node_id} (pid={node.pid}) exited prematurely during startup.\n"
                    f"be.out tail:\n{be_out}"
                )
            try:
                resp = http_request(url, timeout=3.0)
                if resp.status == 200:
                    return
                last_err = f"health status={resp.status} body={resp.body[:160]}"
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)
            time.sleep(1.0)
        be_out = self._tail_file(node.log_dir / "be.out", 40)
        raise TimeoutError(
            f"BE {node.node_id} did not pass /api/health within {timeout}s (last_err={last_err}).\n"
            f"be.out tail:\n{be_out}"
        )

    @staticmethod
    def _tail_file(path: Path, max_lines: int = 40) -> str:
        if not path.is_file():
            return f"<missing: {path}>"
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])
