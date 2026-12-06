#!/usr/bin/env bash
# ==============================================================================
# nanopulse Automated Validation Test Suite
# ==============================================================================
# End-to-end tests for nanopulse:
#   1. Keygen token generation
#   2. Encrypted 1-RTT JSON telemetry stream (valid secret)
#   3. Authentication rejection (invalid secret)
#   4. Prometheus /metrics endpoint
#   5. Unix domain socket JSON stream (for perfdeck)
#   6. Agent resident memory (RSS) footprint (< 15 MB)
# ==============================================================================

set -u

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

PASSED=0
FAILED=0
TOTAL=0

BIN="./target/release/nanopulse"
AGENT_PORT="49200"
PROM_PORT="49100"
HOST="127.0.0.1"
UNIX_SOCK="/tmp/nanopulse_test_$$.sock"
TEST_LOG="/tmp/nanopulse_test_app_$$.log"
SECRET="test_secret_$(date +%s)_$RANDOM"
AGENT_PID=""

cleanup() {
    if [ -n "$AGENT_PID" ]; then
        kill "$AGENT_PID" 2>/dev/null || true
        wait "$AGENT_PID" 2>/dev/null || true
    fi
    rm -f "$UNIX_SOCK" "$TEST_LOG" /tmp/nanopulse_agent_test.log
}
trap cleanup EXIT INT TERM

if [ ! -f "$BIN" ]; then
    echo -e "${RED}[ERROR] Binary not found at $BIN${NC}"
    echo "Please build with: cargo build --release"
    exit 1
fi

log_header() {
    echo -e "\n${BOLD}${BLUE}================================================================${NC}"
    echo -e "${BOLD}${BLUE}  $1${NC}"
    echo -e "${BOLD}${BLUE}================================================================${NC}"
}

report_result() {
    local name="$1"
    local status="$2"
    local detail="${3:-}"
    TOTAL=$((TOTAL + 1))
    if [ "$status" -eq 0 ]; then
        PASSED=$((PASSED + 1))
        echo -e "  ${GREEN}✓ [PASS]${NC} $name ${CYAN}$detail${NC}"
    else
        FAILED=$((FAILED + 1))
        echo -e "  ${RED}✗ [FAIL]${NC} $name ${YELLOW}$detail${NC}"
    fi
}

# ------------------------------------------------------------------------------
# 1. Keygen Check
# ------------------------------------------------------------------------------
log_header "1. Keygen & Agent Initialization"

KEYGEN_OUT=$("$BIN" keygen 2>&1 || true)
if echo "$KEYGEN_OUT" | grep -Eq '^[0-9a-f]{64}$'; then
    report_result "Keygen 256-bit Hex Token" 0
else
    report_result "Keygen 256-bit Hex Token" 1 "Unexpected keygen output: $KEYGEN_OUT"
fi

echo "hello nanopulse log line" > "$TEST_LOG"

"$BIN" agent \
    --bind "$HOST:$AGENT_PORT" \
    --secret "$SECRET" \
    --interval-ms 250 \
    --prom-bind "$HOST:$PROM_PORT" \
    --unix-sock "$UNIX_SOCK" \
    --log "$TEST_LOG" \
    > /tmp/nanopulse_agent_test.log 2>&1 &
AGENT_PID=$!

sleep 0.8
if ! kill -0 "$AGENT_PID" 2>/dev/null; then
    echo -e "${RED}[ERROR] Failed to start nanopulse agent!${NC}"
    cat /tmp/nanopulse_agent_test.log
    exit 1
fi
echo -e "${GREEN}Agent started with PID $AGENT_PID${NC}"

# ------------------------------------------------------------------------------
# 2. Encrypted 1-RTT JSON Telemetry Stream
# ------------------------------------------------------------------------------
log_header "2. Encrypted Telemetry & Authentication"

JSON_LINE=$("$BIN" top --connect "$HOST:$AGENT_PORT" --secret "$SECRET" --json 2>/dev/null | head -n 1 || true)
if echo "$JSON_LINE" | grep -q '"hostname"' && echo "$JSON_LINE" | grep -q '"cpu_total_pct"'; then
    report_result "1-RTT Encrypted JSON Snapshot" 0 "(Received TelemetrySnapshot)"
else
    report_result "1-RTT Encrypted JSON Snapshot" 1 "Did not receive valid JSON snapshot: $JSON_LINE"
fi

# Invalid secret rejection
BAD_OUT=$("$BIN" top --connect "$HOST:$AGENT_PORT" --secret "WRONG_SECRET_999" --json 2>&1 || true)
if echo "$BAD_OUT" | grep -iq "authentication failed\|invalid secret\|failed"; then
    report_result "Invalid Secret Rejection" 0 "(Clean rejection)"
else
    report_result "Invalid Secret Rejection" 1 "Unexpected output: $BAD_OUT"
fi

# ------------------------------------------------------------------------------
# 3. Prometheus /metrics & Unix Socket
# ------------------------------------------------------------------------------
log_header "3. Prometheus & Unix Socket Integrations"

PROM_OUT=$(curl --noproxy '*' -sf "http://$HOST:$PROM_PORT/metrics" 2>&1 || true)
if echo "$PROM_OUT" | grep -q "nanopulse_cpu_total_percent" && echo "$PROM_OUT" | grep -q "nanopulse_memory_used_bytes"; then
    report_result "Prometheus /metrics Endpoint" 0
else
    report_result "Prometheus /metrics Endpoint" 1 "Missing expected metrics"
fi

UNIX_LINE=$(python3 -c "
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect('$UNIX_SOCK')
data = b''
while b'\n' not in data:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode('utf-8', errors='replace').splitlines()[0] if data else '')
" 2>&1 || true)

if echo "$UNIX_LINE" | grep -q '"hostname"' && echo "$UNIX_LINE" | grep -q '"mem_total_kb"'; then
    report_result "Unix Domain Socket JSON Stream" 0
else
    report_result "Unix Domain Socket JSON Stream" 1 "Unexpected output: $UNIX_LINE"
fi

# ------------------------------------------------------------------------------
# 4. Agent Memory (RSS) Footprint Check
# ------------------------------------------------------------------------------
log_header "4. Agent Memory (RSS) Footprint Check"

RSS_KB=$(ps -o rss= -p "$AGENT_PID" 2>/dev/null | tr -d ' ' || echo "0")
if [ "$RSS_KB" -gt 0 ]; then
    RSS_MB=$(awk "BEGIN {printf \"%.2f\", $RSS_KB / 1024}")
    if [ "$RSS_KB" -lt 15360 ]; then
        report_result "Agent Memory Footprint Under 15MB" 0 "(Current RSS: ${RSS_KB} KB / ~${RSS_MB} MB)"
    else
        report_result "Agent Memory Footprint Under 15MB" 1 "High memory: ${RSS_KB} KB"
    fi
else
    report_result "Agent Memory Footprint Inspection" 1 "Could not read RSS for PID $AGENT_PID"
fi

# ------------------------------------------------------------------------------
# 5. Summary
# ------------------------------------------------------------------------------
log_header "Test Summary"
echo -e "  Total Tests Run: ${BOLD}$TOTAL${NC}"
echo -e "  Passed:          ${GREEN}${BOLD}$PASSED${NC}"
echo -e "  Failed:          ${RED}${BOLD}$FAILED${NC}"

if [ "$FAILED" -eq 0 ]; then
    echo -e "\n${GREEN}${BOLD}✓ ALL TESTS PASSED! nanopulse is healthy and validated.${NC}\n"
    exit 0
else
    echo -e "\n${RED}${BOLD}✗ SOME TESTS FAILED! Please inspect logs above.${NC}\n"
    exit 1
fi
