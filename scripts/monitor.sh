#!/usr/bin/env bash
# ==============================================================================
# eBPF Security Monitor
# ==============================================================================
# Uses BCC/eBPF tools to continuously monitor:
#   - File activity   (opensnoop, optional; may be broken on some BCC versions) -> file_monitoring.log
#   - Process activity (execsnoop/exitsnoop/threadsnoop) -> process_monitoring.log (noisy execs filtered)
#   - Network activity (tcpconnect/tcpaccept/tcpdrop) -> network_monitoring.log
#
# Prefers -bpfcc tools when present; falls back to unprefixed names (e.g. execsnoop) so it works with both bpfcc-tools package and BCC-from-source installs.
# Log format: headers and "=== TOOL STARTED: date ===" section markers. Execsnoop output filtered (date, true, false).
#
# FILTERING NOTE:
#   All log pipelines use a single python3 process (no while-read + subprocess per line).
#   This avoids spawning date/awk/tr for every log line, which would otherwise be
#   captured by execsnoop creating a feedback noise loop. python3 -u ensures unbuffered
#   output. Python is guaranteed present (BCC tools are Python-based).
#
# Usage:
#   sudo bash monitor.sh          # Start all monitors
#   sudo bash monitor.sh start    # Same as above
#   sudo bash monitor.sh stop     # Stop all monitors
#   sudo bash monitor.sh status   # Check monitor status
#   sudo bash monitor.sh restart  # Restart all monitors
# ==============================================================================

set -euo pipefail

# Configuration
BCC_TOOLS_DIR="/usr/share/bcc/tools"
LOG_DIR="/var/log/ebpf_security"
PID_DIR="/var/run/ebpf_monitor"

FILE_LOG="${LOG_DIR}/file_monitoring.log"
PROCESS_LOG="${LOG_DIR}/process_monitoring.log"
NETWORK_LOG="${LOG_DIR}/network_monitoring.log"

FILE_PID="${PID_DIR}/file_monitor.pid"
PROCESS_EXEC_PID="${PID_DIR}/process_exec_monitor.pid"
PROCESS_EXIT_PID="${PID_DIR}/process_exit_monitor.pid"
PROCESS_THREAD_PID="${PID_DIR}/process_thread_monitor.pid"
NETWORK_CONNECT_PID="${PID_DIR}/network_connect_monitor.pid"
NETWORK_ACCEPT_PID="${PID_DIR}/network_accept_monitor.pid"
NETWORK_DROP_PID="${PID_DIR}/network_drop_monitor.pid"

# Commands to exclude from execsnoop and file monitoring (reduces log noise)
# These are spawned by the monitor script itself and would create feedback loops.
EXEC_NOISE_COMMS="date true false awk tr"
FILE_NOISE_COMMS="date awk tr systemd-oomd"

# Log rotation: max size in bytes (100MB)
MAX_LOG_SIZE=$((100 * 1024 * 1024))

# ==============================================================================
# Helper functions
# ==============================================================================

log_msg() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

ensure_dirs() {
    mkdir -p "${LOG_DIR}" "${PID_DIR}"
    chmod 750 "${LOG_DIR}"
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "Error: This script must be run as root (eBPF tools require root privileges)"
        exit 1
    fi
}

check_bcc_tools() {
    local required=("execsnoop" "exitsnoop" "tcpconnect" "tcpaccept" "tcpdrop")
    for tool in "${required[@]}"; do
        local path
        path=$(tool_path "$tool")
        if [[ -z "${path}" ]]; then
            echo "Error: BCC tool not found: ${BCC_TOOLS_DIR}/${tool}-bpfcc or ${BCC_TOOLS_DIR}/${tool}"
            echo "Install: apt-get install bpfcc-tools (or install BCC from source)"
            exit 1
        fi
    done
    if [[ -z "$(tool_path opensnoop)" ]]; then
        log_msg "Note: opensnoop(-bpfcc) not found; file monitoring will be skipped"
    fi
    if [[ -n "$(tool_path threadsnoop)" ]]; then
        : # threadsnoop optional
    fi
}


is_running() {
    local pidfile="$1"
    if [[ -f "${pidfile}" ]]; then
        local pid
        pid=$(cat "${pidfile}")
        if kill -0 "${pid}" 2>/dev/null; then
            return 0
        fi
        rm -f "${pidfile}"
    fi
    return 1
}

stop_process() {
    local pidfile="$1"
    local name="$2"
    if is_running "${pidfile}"; then
        local pid
        pid=$(cat "${pidfile}")
        log_msg "Stopping ${name} (PID ${pid})..."
        kill "${pid}" 2>/dev/null || true
        # Wait for graceful shutdown
        local waited=0
        while kill -0 "${pid}" 2>/dev/null && [[ ${waited} -lt 5 ]]; do
            sleep 1
            waited=$((waited + 1))
        done
        # Force kill if still running
        if kill -0 "${pid}" 2>/dev/null; then
            kill -9 "${pid}" 2>/dev/null || true
        fi
        rm -f "${pidfile}"

        log_msg "${name} stopped"
    fi
}


rotate_log() {
    local logfile="$1"
    if [[ -f "${logfile}" ]]; then
        local size
        # Linux: stat --format=%s; BSD/macOS: stat -f%z
        size=$(stat --format=%s "${logfile}" 2>/dev/null || stat -f%z "${logfile}" 2>/dev/null || echo 0)
        if [[ ${size} -gt ${MAX_LOG_SIZE} ]]; then
            mv "${logfile}" "${logfile}.1"
            log_msg "Rotated ${logfile} (${size} bytes)"
        fi
    fi
}

# Prefer -bpfcc if present; otherwise use unprefixed. Checks BCC_TOOLS_DIR then PATH (bpfcc-tools often installs to /usr/sbin/).
tool_path() {
    local name="$1"
    if [[ -x "${BCC_TOOLS_DIR}/${name}-bpfcc" ]]; then
        echo "${BCC_TOOLS_DIR}/${name}-bpfcc"
        return
    fi
    if [[ -x "${BCC_TOOLS_DIR}/${name}" ]]; then
        echo "${BCC_TOOLS_DIR}/${name}"
        return
    fi
    local in_path
    in_path=$(command -v "${name}-bpfcc" 2>/dev/null)
    if [[ -n "${in_path}" && -x "${in_path}" ]]; then
        echo "${in_path}"
        return
    fi
    in_path=$(command -v "${name}" 2>/dev/null)
    if [[ -n "${in_path}" && -x "${in_path}" ]]; then
        echo "${in_path}"
        return
    fi
    echo ""
}

# Section header date format: "Fri Dec  5 03:58:44 PM PKT 2025"
section_date() {
    date '+%a %b %e %I:%M:%S %p %Z %Y'
}

# ==============================================================================
# Monitor functions
# ==============================================================================

# ---------------------------------------------------------------------------
# All monitor functions below pipe tool output through a SINGLE awk process
# that handles both filtering and timestamping. This is critical because the
# previous while-read + $(date) + $(awk) approach spawned subprocesses for
# every log line, and execsnoop captured those subprocesses — creating a
# feedback loop of noise (date, awk, tr appearing in the logs).
#
# awk's strftime() produces timestamps without forking, and the noise filter
# is built into the same awk program.
# ---------------------------------------------------------------------------

start_file_monitor() {
    if is_running "${FILE_PID}"; then
        log_msg "File monitor already running"
        return
    fi

    local opensnoop_path="/usr/sbin/opensnoop-bpfcc"
    if [[ ! -x "${opensnoop_path}" ]]; then
        log_msg "Skipping file monitor: ${opensnoop_path} not found"
        return
    fi

    log_msg "Starting file monitor (opensnoop)..."
    rotate_log "${FILE_LOG}"

    {
        echo "# eBPF File Monitoring Log"
        echo "# Started: $(section_date)"
        echo "# Tool: opensnoop"
        echo "# ============================================================================"
        echo "=== OPENSNOOP STARTED: $(section_date) ==="
    } >> "${FILE_LOG}"

    # opensnoop -T output may glue a float timestamp to COMM (e.g. "1234.567date").
    # Extract COMM by stripping leading digits/dots from each field until we find
    # one that has alpha characters. Filter against FILE_NOISE_COMMS.
    # Single python3 process — no subprocesses spawned per line, no gawk dependency.
    (
        "${opensnoop_path}" -T 2>/dev/null | python3 -u -c "
import sys, re, datetime
noise = set('''${FILE_NOISE_COMMS}'''.split())
for line in sys.stdin:
    line = line.rstrip('\n')
    comm = ''
    for field in line.split():
        candidate = re.sub(r'^[0-9.]+', '', field)
        if candidate:
            comm = candidate
            break
    if comm in noise:
        continue
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f'{ts} {line}', flush=True)
" >> "${FILE_LOG}"
    ) &
    local pid=$!
    echo $pid > "${FILE_PID}"
    sleep 2
    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f "${FILE_PID}"
        log_msg "opensnoop exited. File monitoring disabled."
        return
    fi
    log_msg "File monitor started (PID $pid) -> ${FILE_LOG}"
}

start_process_monitor() {
    local exec_path exits_path thread_path
    exec_path=$(tool_path "execsnoop")
    exits_path=$(tool_path "exitsnoop")
    thread_path=$(tool_path "threadsnoop")

    # Rotate and write process log header once (before any tool)
    if ! is_running "${PROCESS_EXEC_PID}" && ! is_running "${PROCESS_EXIT_PID}" && ! is_running "${PROCESS_THREAD_PID}"; then
        rotate_log "${PROCESS_LOG}"
        {
            echo "# eBPF Process Monitoring Log"
            echo "# Started: $(section_date)"
            echo "# Tools: execsnoop, exitsnoop, threadsnoop"
            echo "# ============================================================================"
        } >> "${PROCESS_LOG}"
    fi

    # 1. THREADSNOOP first (so STARTED order in log: THREAD, EXIT, EXEC)
    if is_running "${PROCESS_THREAD_PID}"; then
        log_msg "Process thread monitor already running"
    elif [[ -n "${thread_path}" ]]; then
        log_msg "Starting process thread monitor (threadsnoop)..."
        echo "=== THREADSNOOP STARTED: $(section_date) ===" >> "${PROCESS_LOG}"
        # Single python3 — no while-read subprocess noise
        ( "${thread_path}" -T 2>/dev/null | python3 -u -c "
import sys, datetime
for line in sys.stdin:
    line = line.rstrip('\n')
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f'{ts} [THREAD] {line}', flush=True)
" >> "${PROCESS_LOG}" ) &
        echo $! > "${PROCESS_THREAD_PID}"
        log_msg "Process thread monitor started (PID $(cat ${PROCESS_THREAD_PID}))"
    fi

    # 2. EXITSNOOP — no filtering needed, just timestamp via awk
    if is_running "${PROCESS_EXIT_PID}"; then
        log_msg "Process exit monitor already running"
    else
        log_msg "Starting process exit monitor (exitsnoop)..."
        echo "=== EXITSNOOP STARTED: $(section_date) ===" >> "${PROCESS_LOG}"
        ( "${exits_path}" -T -t 2>/dev/null | python3 -u -c "
import sys, datetime
for line in sys.stdin:
    line = line.rstrip('\n')
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f'{ts} [EXIT] {line}', flush=True)
" >> "${PROCESS_LOG}" ) &
        echo $! > "${PROCESS_EXIT_PID}"
        log_msg "Process exit monitor started (PID $(cat ${PROCESS_EXIT_PID}))"
    fi

    # 3. EXECSNOOP (filter noisy commands)
    #
    # execsnoop -T -t output format (typical):
    #   TIME     TIMESTAMP+COMM      PID    PPID   RET  ARGS
    #   18:44:50 8797.660date        1755173 3166694 0   /usr/bin/date ...
    #
    # The float timestamp is GLUED to COMM in $2 (e.g. "8797.660date").
    # Previous code used awk '{print $3}' which grabbed PID, so the filter
    # never matched. Fix: strip leading digits/dots from $2 to get COMM.
    if is_running "${PROCESS_EXEC_PID}"; then
        log_msg "Process exec monitor already running"
    else
        log_msg "Starting process exec monitor (execsnoop)..."
        echo "=== EXECSNOOP STARTED: $(section_date) ===" >> "${PROCESS_LOG}"

        (
            "${exec_path}" -T -t 2>/dev/null | python3 -u -c "
import sys, re, datetime
noise = set('''${EXEC_NOISE_COMMS}'''.split())
for line in sys.stdin:
    line = line.rstrip('\n')
    parts = line.split()
    if len(parts) >= 2:
        # \$2 is like '8797.660date' — strip leading digits and dots to get COMM
        comm = re.sub(r'^[0-9.]+', '', parts[1])
        if comm in noise:
            continue
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f'{ts} [EXEC] {line}', flush=True)
" >> "${PROCESS_LOG}"
        ) &
        echo $! > "${PROCESS_EXEC_PID}"
        log_msg "Process exec monitor started (PID $(cat ${PROCESS_EXEC_PID}))"
    fi

    log_msg "Process monitors -> ${PROCESS_LOG}"
}

start_network_monitor() {
    # Start tcpconnect (outbound TCP connections)
    if is_running "${NETWORK_CONNECT_PID}"; then
        log_msg "Network connect monitor already running"
    else
        log_msg "Starting network connect monitor (tcpconnect)..."
        rotate_log "${NETWORK_LOG}"

        (
            "${BCC_TOOLS_DIR}/tcpconnect" -T -t 2>/dev/null | python3 -u -c "
import sys, datetime
for line in sys.stdin:
    line = line.rstrip('\n')
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f'{ts} [CONNECT] {line}', flush=True)
" >> "${NETWORK_LOG}"
        ) &
        echo $! > "${NETWORK_CONNECT_PID}"
        log_msg "Network connect monitor started (PID $(cat ${NETWORK_CONNECT_PID}))"
    fi

    # Start tcpaccept (inbound TCP connections)
    if is_running "${NETWORK_ACCEPT_PID}"; then
        log_msg "Network accept monitor already running"
    else
        log_msg "Starting network accept monitor (tcpaccept)..."

        (
            "${BCC_TOOLS_DIR}/tcpaccept" -T -t 2>/dev/null | python3 -u -c "
import sys, datetime
for line in sys.stdin:
    line = line.rstrip('\n')
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f'{ts} [ACCEPT] {line}', flush=True)
" >> "${NETWORK_LOG}"
        ) &
        echo $! > "${NETWORK_ACCEPT_PID}"
        log_msg "Network accept monitor started (PID $(cat ${NETWORK_ACCEPT_PID}))"
    fi

    # Start tcpdrop (TCP drops)
    if is_running "${NETWORK_DROP_PID}"; then
        log_msg "Network drop monitor already running"
    else
        log_msg "Starting network drop monitor (tcpdrop)..."

        (
            "${BCC_TOOLS_DIR}/tcpdrop" -T 2>/dev/null | python3 -u -c "
import sys, datetime
for line in sys.stdin:
    line = line.rstrip('\n')
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f'{ts} [DROP] {line}', flush=True)
" >> "${NETWORK_LOG}"
        ) &
        echo $! > "${NETWORK_DROP_PID}"
        log_msg "Network drop monitor started (PID $(cat ${NETWORK_DROP_PID}))"
    fi

    log_msg "Network monitors -> ${NETWORK_LOG}"
}

# ==============================================================================
# Control functions
# ==============================================================================

do_start() {
    check_root
    check_bcc_tools
    ensure_dirs

    log_msg "=== Starting eBPF Security Monitors ==="

    start_file_monitor
    start_process_monitor
    start_network_monitor

    log_msg "=== All monitors started ==="
    log_msg "Log directory: ${LOG_DIR}"
    log_msg "  File monitoring:    ${FILE_LOG}"
    log_msg "  Process monitoring: ${PROCESS_LOG}"
    log_msg "  Network monitoring: ${NETWORK_LOG}"
}

do_stop() {
    log_msg "=== Stopping eBPF Security Monitors ==="

    stop_process "${FILE_PID}" "file monitor"
    stop_process "${PROCESS_EXEC_PID}" "process exec monitor"
    stop_process "${PROCESS_EXIT_PID}" "process exit monitor"
    stop_process "${PROCESS_THREAD_PID}" "process thread monitor"
    stop_process "${NETWORK_CONNECT_PID}" "network connect monitor"
    stop_process "${NETWORK_ACCEPT_PID}" "network accept monitor"
    stop_process "${NETWORK_DROP_PID}" "network drop monitor"

    # Also kill any orphaned BCC tool processes
    pkill -f "opensnoop" 2>/dev/null || true
    pkill -f "execsnoop" 2>/dev/null || true
    pkill -f "exitsnoop" 2>/dev/null || true
    pkill -f "threadsnoop" 2>/dev/null || true
    pkill -f "tcpconnect" 2>/dev/null || true
    pkill -f "tcpaccept" 2>/dev/null || true
    pkill -f "tcpdrop" 2>/dev/null || true

    log_msg "=== All monitors stopped ==="
}

do_status() {
    echo "=== eBPF Security Monitor Status ==="
    echo ""

    local all_running=true

    for pidfile in "${FILE_PID}" "${PROCESS_EXEC_PID}" "${PROCESS_EXIT_PID}" "${PROCESS_THREAD_PID}" \
                   "${NETWORK_CONNECT_PID}" "${NETWORK_ACCEPT_PID}" "${NETWORK_DROP_PID}"; do
        local name
        name=$(basename "${pidfile}" .pid)
        if is_running "${pidfile}"; then
            echo "  [RUNNING] ${name} (PID $(cat ${pidfile}))"
        else
            echo "  [STOPPED] ${name}"
            all_running=false
        fi
    done

    echo ""

    # Show log file sizes
    echo "=== Log Files ==="
    for logfile in "${FILE_LOG}" "${PROCESS_LOG}" "${NETWORK_LOG}"; do
        if [[ -f "${logfile}" ]]; then
            local size
            size=$(du -h "${logfile}" | cut -f1)
            local lines
            lines=$(wc -l < "${logfile}")
            echo "  ${logfile}: ${size} (${lines} lines)"
        else
            echo "  ${logfile}: (not created yet)"
        fi
    done

    if ${all_running}; then
        return 0
    else
        return 1
    fi
}

do_restart() {
    do_stop
    sleep 2
    do_start
}

# ==============================================================================
# Watch mode: run monitors and restart any that exit (e.g. after kernel update)
# ==============================================================================

WATCH_SLEEP=60

do_watch() {
    check_root
    check_bcc_tools
    ensure_dirs

    log_msg "=== Starting eBPF Security Monitors (watch mode) ==="
    do_start

    while true; do
        sleep "${WATCH_SLEEP}"

        if ! is_running "${FILE_PID}"; then
            log_msg "File monitor died, restarting..."
            start_file_monitor
        fi
        if ! is_running "${PROCESS_EXEC_PID}"; then
            log_msg "Process exec monitor died, restarting..."
            start_process_monitor
        fi
        if ! is_running "${PROCESS_EXIT_PID}"; then
            log_msg "Process exit monitor died, restarting..."
            start_process_monitor
        fi
        if ! is_running "${PROCESS_THREAD_PID}" && [[ -x "${BCC_TOOLS_DIR}/threadsnoop" ]]; then
            log_msg "Process thread monitor died, restarting..."
            start_process_monitor
        fi
        if ! is_running "${NETWORK_CONNECT_PID}"; then
            log_msg "Network connect monitor died, restarting..."
            start_network_monitor
        fi
        if ! is_running "${NETWORK_ACCEPT_PID}"; then
            log_msg "Network accept monitor died, restarting..."
            start_network_monitor
        fi
        if ! is_running "${NETWORK_DROP_PID}"; then
            log_msg "Network drop monitor died, restarting..."
            start_network_monitor
        fi
    done
}

# ==============================================================================
# Signal handling for graceful shutdown
# ==============================================================================

cleanup() {
    log_msg "Caught signal, shutting down..."
    do_stop
    exit 0
}

trap cleanup SIGINT SIGTERM

# ==============================================================================
# Main
# ==============================================================================

case "${1:-start}" in
    start)
        do_start
        ;;
    stop)
        do_stop
        ;;
    status)
        do_status
        ;;
    restart)
        do_restart
        ;;
    watch)
        do_watch
        ;;
    *)
        echo "Usage: $0 {start|stop|status|restart|watch}"
        echo "  start   - Start all monitors (default)"
        echo "  stop    - Stop all monitors"
        echo "  status  - Show status and log sizes"
        echo "  restart - Stop then start"
        echo "  watch   - Start and restart any failed monitor every ${WATCH_SLEEP}s"
        exit 1
        ;;
esac