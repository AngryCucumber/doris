#!/usr/bin/env bash
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLLECTOR="$SCRIPT_DIR/fe-stall-collect.sh"
OPENSSL_BIN="${MASSDB_TEST_OPENSSL:-/usr/bin/openssl}"

TMP_DIR="$(mktemp -d /tmp/test-fe-stall-collect-XXXXXX)"
PIDS_TO_CLEAN=()
cleanup() {
    for p in "${PIDS_TO_CLEAN[@]:-}"; do
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

assert_eq() {
    local expected=$1 actual=$2 msg=$3
    if [[ "$expected" != "$actual" ]]; then
        printf 'FAIL: %s (expected=%q actual=%q)\n' "$msg" "$expected" "$actual" >&2
        exit 1
    fi
}

assert_grep() {
    local pattern=$1 file=$2 msg=$3
    if ! grep -Eq "$pattern" "$file"; then
        printf 'FAIL: %s (pattern=%q not found in %s)\n' "$msg" "$pattern" "$file" >&2
        cat "$file" >&2 || true
        exit 1
    fi
}

assert_fail() {
    local msg=$1
    shift
    if "$@" >/dev/null 2>&1; then
        printf 'FAIL: %s (unexpected success)\n' "$msg" >&2
        exit 1
    fi
}

# Start a harmless local target process.
sleep 120 &
TARGET_PID=$!
PIDS_TO_CLEAN+=("$TARGET_PID")

echo "Test 1: CLI validation rejects incompatible flag combinations"
assert_fail "--jvm-locks without --jvm" bash "$COLLECTOR" --pid "$TARGET_PID" --output "$TMP_DIR/bad1" --jvm-locks
assert_fail "--https without --http-port" bash "$COLLECTOR" --pid "$TARGET_PID" --output "$TMP_DIR/bad2" --https
assert_fail "--insecure-localhost without --https" bash "$COLLECTOR" --pid "$TARGET_PID" --output "$TMP_DIR/bad3" --http-port 8030 --insecure-localhost
assert_fail "--cacert without --https" bash "$COLLECTOR" --pid "$TARGET_PID" --output "$TMP_DIR/bad4" --http-port 8030 --cacert "$COLLECTOR"
assert_fail "--cacert with --insecure-localhost" bash "$COLLECTOR" --pid "$TARGET_PID" --output "$TMP_DIR/bad5" --http-port 8050 --https --cacert "$COLLECTOR" --insecure-localhost

echo "Test 2: Default collection creates 0700 dir, captures /proc, and confirms PID starttime"
OUT1="$TMP_DIR/default-run"
bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT1" --rpc-port 9020 >/dev/null
assert_eq "700" "$(stat -c '%a' "$OUT1")" "output dir permissions"
test -s "$OUT1/process-status.txt"
test -s "$OUT1/process-stat.txt"
test -s "$OUT1/process-fd-count.txt"
test -s "$OUT1/system-meminfo.txt"
assert_grep "PID_CHECK pid=$TARGET_PID .* preserved=true" "$OUT1/collection.txt" "PID preserved check"
assert_fail "existing output directory rejected" bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT1"

echo "Test 3: --jvm defaults to Thread.print WITHOUT -l and caps output bytes; --jvm-locks opts in to -l"
FAKE_JCMD="$TMP_DIR/fake-jcmd.sh"
JCMD_LOG="$TMP_DIR/jcmd-args.log"
cat > "$FAKE_JCMD" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$JCMD_LOG"
# Emit > 4096 bytes on sample 1, fail on sample 2 to keep test fast (avoids waiting full 10s).
count=\$(wc -l < "$JCMD_LOG")
if ((count == 1)); then
    python3 -c 'import sys; sys.stdout.write("T" * 12000)'
    exit 0
fi
exit 1
EOF
chmod +x "$FAKE_JCMD"

OUT2="$TMP_DIR/jvm-default"
bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT2" --jvm --jcmd "$FAKE_JCMD" --jvm-max-bytes 4096 >/dev/null
assert_eq "$TARGET_PID Thread.print" "$(head -n 1 "$JCMD_LOG")" "default jcmd omits -l"
assert_eq "4096" "$(wc -c < "$OUT2/jvm-threads-1.txt" | tr -d '[:space:]')" "jvm sample capped to 4096 bytes"
assert_grep "TRUNCATED jvm-threads-1.txt limit=4096B" "$OUT2/collection.txt" "jvm truncation logged"
assert_grep "END jvm-threads-1.txt exit=0 bytes=4096" "$OUT2/collection.txt" "capped sample records exit=0"
assert_grep "STOP JVM samples" "$OUT2/collection.txt" "stops after sample 2 failure"

: > "$JCMD_LOG"
cat > "$FAKE_JCMD" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$JCMD_LOG"
exit 1
EOF
OUT3="$TMP_DIR/jvm-locks"
bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT3" --jvm --jvm-locks --jcmd "$FAKE_JCMD" >/dev/null
assert_eq "$TARGET_PID Thread.print -l" "$(head -n 1 "$JCMD_LOG")" "--jvm-locks passes -l"

echo "Test 4: Chunked HTTP /metrics without Content-Length is genuinely capped by piped head -c"
PORT_FILE="$TMP_DIR/http.port"
python3 - "$PORT_FILE" <<'PY' &
import http.server, sys

class ChunkedHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.send_response(200)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        chunk = b"metric_sample_line 42\n" * 100
        encoded = f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n"
        try:
            for _ in range(30):
                self.wfile.write(encoded)
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        except BrokenPipeError:
            pass
    def log_message(self, *args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), ChunkedHandler)
with open(sys.argv[1], "w") as fh:
    fh.write(str(server.server_address[1]))
server.serve_forever()
PY
HTTP_SRV_PID=$!
PIDS_TO_CLEAN+=("$HTTP_SRV_PID")
for _ in $(seq 1 50); do [[ -s "$PORT_FILE" ]] && break; sleep 0.05; done
HTTP_PORT="$(cat "$PORT_FILE")"

OUT4="$TMP_DIR/http-chunked"
bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT4" --http-port "$HTTP_PORT" --metrics-max-bytes 4096 >/dev/null
assert_eq "4096" "$(wc -c < "$OUT4/metrics.txt" | tr -d '[:space:]')" "chunked metrics capped to 4096 bytes"
assert_grep "TRUNCATED metrics.txt limit=4096B" "$OUT4/collection.txt" "metrics truncation logged"
assert_grep "END metrics.txt exit=0 bytes=4096" "$OUT4/collection.txt" "capped chunked metrics exit=0"

echo "Test 5: HTTPS /metrics with --cacert, --insecure-localhost, and fail-closed default verification"
CERT_PEM="$TMP_DIR/localhost.crt"
KEY_PEM="$TMP_DIR/localhost.key"
"$OPENSSL_BIN" req -x509 -newkey rsa:2048 -nodes -keyout "$KEY_PEM" -out "$CERT_PEM" \
    -days 1 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

HTTPS_PORT_FILE="$TMP_DIR/https.port"
python3 - "$HTTPS_PORT_FILE" "$CERT_PEM" "$KEY_PEM" <<'PY' &
import http.server, ssl, sys

class MetricsHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"massdb_https_ok 1\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), MetricsHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=sys.argv[2], keyfile=sys.argv[3])
server.socket = ctx.wrap_socket(server.socket, server_side=True)
with open(sys.argv[1], "w") as fh:
    fh.write(str(server.server_address[1]))
server.serve_forever()
PY
HTTPS_SRV_PID=$!
PIDS_TO_CLEAN+=("$HTTPS_SRV_PID")
for _ in $(seq 1 50); do [[ -s "$HTTPS_PORT_FILE" ]] && break; sleep 0.05; done
HTTPS_PORT="$(cat "$HTTPS_PORT_FILE")"

OUT5_CA="$TMP_DIR/https-cacert"
bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT5_CA" --http-port "$HTTPS_PORT" --https --cacert "$CERT_PEM" >/dev/null
assert_eq "massdb_https_ok 1" "$(tr -d '\r\n' < "$OUT5_CA/metrics.txt")" "https --cacert fetched metrics"
assert_grep "END metrics.txt exit=0" "$OUT5_CA/collection.txt" "https --cacert exit=0"

OUT5_INSEC="$TMP_DIR/https-insecure"
bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT5_INSEC" --http-port "$HTTPS_PORT" --https --insecure-localhost >/dev/null
assert_eq "massdb_https_ok 1" "$(tr -d '\r\n' < "$OUT5_INSEC/metrics.txt")" "https --insecure-localhost fetched metrics"

OUT5_UNTRUSTED="$TMP_DIR/https-untrusted"
bash "$COLLECTOR" --pid "$TARGET_PID" --output "$OUT5_UNTRUSTED" --http-port "$HTTPS_PORT" --https >/dev/null
assert_grep "END metrics.txt exit=[1-9]" "$OUT5_UNTRUSTED/collection.txt" "https rejects untrusted self-signed cert by default"
assert_eq "0" "$(wc -c < "$OUT5_UNTRUSTED/metrics.txt" | tr -d '[:space:]')" "untrusted https wrote no body"

echo "Test 6: Process exit during collection is detected via starttime check"
sleep 30 &
DYING_PID=$!
PIDS_TO_CLEAN+=("$DYING_PID")
KILL_JCMD="$TMP_DIR/kill-jcmd.sh"
cat > "$KILL_JCMD" <<EOF
#!/usr/bin/env bash
kill -9 "$DYING_PID" 2>/dev/null || true
sleep 0.1
printf 'sample-before-exit\n'
EOF
chmod +x "$KILL_JCMD"
OUT6="$TMP_DIR/process-exited"
WARN_OUT=$(bash "$COLLECTOR" --pid "$DYING_PID" --output "$OUT6" --jvm --jcmd "$KILL_JCMD" 2>&1 >/dev/null || true)
assert_grep "PID_CHECK pid=$DYING_PID .* final_starttime_ticks=exited preserved=false" "$OUT6/collection.txt" "process exit detected"
assert_grep "SKIP: selected process exited or its PID was reused" "$OUT6/collection.txt" "subsequent samples skipped"
[[ "$WARN_OUT" == *"Warning: PID $DYING_PID exited or was recycled"* ]] || {
    printf 'FAIL: expected stderr warning on PID exit, got: %s\n' "$WARN_OUT" >&2
    exit 1
}

echo "ALL 6 fe-stall-collect.sh TESTS PASSED"
