#!/usr/bin/env bash
# reaper — malware static + dynamic analysis pipeline
# Usage: ./scripts/analyze.sh <target.js> [options]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
DOCKER_DIR="$PROJECT_DIR/docker"
IMAGE_NAME="reaper-sandbox"
IMAGE_TAG="latest"

# ── Defaults ─────────────────────────────────────────────────────────────────
TARGET=""
STATIC=true
DYNAMIC=true
TIMEOUT=20
OUTPUT_DIR=""
OBSERVE_NETWORK=false
BLOCK_EVAL=false
BLOCK_FS=false

usage() {
  cat <<EOF
Usage: $0 <target.js> [options]

Options:
  --static-only        Only run static analysis (no Docker)
  --dynamic-only       Only run dynamic sandbox execution
  --timeout <sec>      Container wall-clock timeout (default: 20)
  --output-dir <dir>   Write static JSON report to this directory

Sandbox runtime modes (dynamic only):
  --observe-network    Real egress stays blocked (docker --network none),
                       but a stub fetch/http/https responder is installed
                       inside the container so the target script proceeds
                       past network calls. Lets you see what URLs / methods /
                       bodies it would have used to fetch second-stage code.
  --block-eval         eval() and Function() throw after logging — observe
                       what code the script tries to execute without
                       actually running it.
  --block-fs           File-system writes throw after logging.

  -h, --help           Show this help

Examples:
  $0 suspicious.js
  $0 malware.js --timeout 30 --output-dir ./reports
  $0 packed.js --static-only
  $0 etherhiding.js --observe-network --block-eval --timeout 30
EOF
  exit 1
}

# ── Arg parsing ───────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    --static-only)      DYNAMIC=false;        shift ;;
    --dynamic-only)     STATIC=false;         shift ;;
    --timeout)          TIMEOUT="$2";         shift 2 ;;
    --output-dir)       OUTPUT_DIR="$2";      shift 2 ;;
    --observe-network)  OBSERVE_NETWORK=true; shift ;;
    --block-eval)       BLOCK_EVAL=true;      shift ;;
    --block-fs)         BLOCK_FS=true;        shift ;;
    -h|--help)          usage ;;
    -*)                 echo "Unknown option: $1"; usage ;;
    *)                  TARGET="$1";          shift ;;
  esac
done

[[ -z "$TARGET" ]] && { echo "Error: no target file specified."; usage; }
[[ ! -f "$TARGET" ]] && { echo "Error: file not found: $TARGET"; exit 1; }

TARGET_ABS="$(realpath "$TARGET")"
case "$TARGET_ABS" in
  *$'\n'*) echo "Error: target path contains a newline; refusing."; exit 1 ;;
esac
TARGET_EXT="${TARGET_ABS##*.}"
TARGET_BASENAME="$(basename "$TARGET_ABS")"

# ── Header ────────────────────────────────────────────────────────────────────
echo ""
echo "  ██████╗ ███████╗ █████╗ ██████╗ ███████╗██████╗ "
echo "  ██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗"
echo "  ██████╔╝█████╗  ███████║██████╔╝█████╗  ██████╔╝"
echo "  ██╔══██╗██╔══╝  ██╔══██║██╔═══╝ ██╔══╝  ██╔══██╗"
echo "  ██║  ██║███████╗██║  ██║██║     ███████╗██║  ██║"
echo "  ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝"
echo ""
echo "  target : $TARGET_ABS"
echo "  date   : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo ""

# ── Static Analysis ───────────────────────────────────────────────────────────
if $STATIC; then
  echo "━━━ STATIC ANALYSIS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

  STATIC_ARGS=("$TARGET_ABS")

  if [[ -n "$OUTPUT_DIR" ]]; then
    mkdir -p "$OUTPUT_DIR"
    # Resolve to absolute before the cd below, or a relative --output-dir is
    # written relative to PROJECT_DIR and the report is lost when run from
    # outside the repo.
    OUTPUT_DIR="$(realpath "$OUTPUT_DIR")"
    REPORT_FILE="$OUTPUT_DIR/${TARGET_BASENAME%.js}.reaper.json"
    STATIC_ARGS+=("--output" "$REPORT_FILE")
    echo "  report → $REPORT_FILE"
  fi

  cd "$PROJECT_DIR"
  # The scan exits 1 when it has findings; that is expected, not a failure.
  # Any other non-zero code (crash, bad path, missing tsx) is a real error.
  SCAN_RC=0
  npx tsx src/cli.ts "${STATIC_ARGS[@]}" || SCAN_RC=$?
  if [[ $SCAN_RC -ne 0 && $SCAN_RC -ne 1 ]]; then
    echo "  [ERROR] Static scan failed (exit $SCAN_RC)."
    exit $SCAN_RC
  fi
fi

# ── Dynamic Sandbox ───────────────────────────────────────────────────────────
if $DYNAMIC; then
  echo "━━━ DYNAMIC SANDBOX ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

  if [[ "$TARGET_EXT" == "ts" || "$TARGET_EXT" == "tsx" ]]; then
    echo ""
    echo "  [SKIP] TypeScript source cannot be executed directly."
    echo "         Compile first:  npx tsc --outDir /tmp/compiled $TARGET_ABS"
    echo "         Then re-run:    $0 /tmp/compiled/${TARGET_BASENAME%.ts}.js --dynamic-only"
    echo ""
  else
    # Verify Docker is available
    if ! command -v docker &>/dev/null; then
      echo "  [ERROR] Docker not found. Install Docker to run dynamic analysis."
      exit 1
    fi

    # Build sandbox image if missing or Dockerfile changed
    echo "  Building sandbox image ($IMAGE_NAME:$IMAGE_TAG)..."
    docker build -q -t "$IMAGE_NAME:$IMAGE_TAG" "$DOCKER_DIR"
    echo "  Sandbox ready."
    echo ""
    echo "  Constraints:"
    echo "    network    : none (no egress)"
    echo "    ipc        : none (no IPC namespace sharing)"
    echo "    memory     : 256 MB (hard cap, no swap)"
    echo "    cpus       : 0.5 (half a core)"
    echo "    pids       : 64 (fork-bomb guard)"
    echo "    open files : 128 / proc"
    echo "    procs/uid  : 64"
    echo "    file size  : 16 MB max (single file)"
    echo "    core dumps : disabled"
    echo "    oom-prio   : 1000 (this container killed first under host pressure)"
    echo "    rootfs     : read-only"
    echo "    /tmp       : 16 MB tmpfs, noexec/nosuid/nodev"
    echo "    timeout    : ${TIMEOUT}s wall-clock"
    echo "    user       : sandbox (uid 1001, non-root)"
    echo "    caps       : all dropped"
    echo "    privs      : no-new-privileges"
    echo ""
    echo "  Executing..."
    echo ""

    SANDBOX_TIMEOUT_MS=$(( (TIMEOUT - 2) * 1000 ))

    # Runtime-mode env vars (--observe-network / --block-eval / --block-fs)
    RUNTIME_ENV=()
    if $OBSERVE_NETWORK; then RUNTIME_ENV+=(-e REAPER_OBSERVE_NETWORK=1); echo "    mode    : observe-network (stub responders, real egress still blocked)"; fi
    if $BLOCK_EVAL;      then RUNTIME_ENV+=(-e REAPER_BLOCK_EVAL=1);      echo "    mode    : block-eval (eval/Function throw after logging)"; fi
    if $BLOCK_FS;        then RUNTIME_ENV+=(-e REAPER_BLOCK_FS=1);        echo "    mode    : block-fs (writes throw after logging)"; fi
    [ ${#RUNTIME_ENV[@]} -gt 0 ] && echo ""

    # Copy the sample into a fresh temp dir under a fixed, safe inner name and
    # bind-mount the fixed-name file. The caller controls the original
    # filename; a colon in it breaks Docker's src:dst:opts mount parsing and
    # other metacharacters are best kept out of the mount spec entirely.
    SANDBOX_INPUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/reaper-sandbox.XXXXXX")"
    SANDBOX_CONTAINER="reaper-sandbox-$$-$RANDOM"
    cleanup() {
      docker kill "$SANDBOX_CONTAINER" >/dev/null 2>&1 || true
      rm -rf "$SANDBOX_INPUT_DIR"
    }
    trap cleanup EXIT
    cp "$TARGET_ABS" "$SANDBOX_INPUT_DIR/target.js"

    # Hardened docker run flags. The clusters:
    #
    # Network / IPC isolation:
    #   --network none           no egress, no inbound
    #   --ipc=none               no IPC namespace sharing
    #
    # Hardware-resource caps (defend host availability):
    #   --memory / --memory-swap hard memory cap incl. swap
    #   --cpus                   CPU bandwidth cap
    #   --pids-limit             total processes/threads in container
    #   --ulimit nofile          per-process file descriptor cap
    #   --ulimit nproc           per-uid process cap (additional to pids-limit)
    #   --ulimit fsize           single-file size cap (bytes); matches tmpfs
    #   --ulimit core            disable core dumps (avoid mem disclosure)
    #   --oom-score-adj 1000     under host OOM pressure, kill this first
    #
    # Filesystem hardening:
    #   --read-only              rootfs immutable
    #   --tmpfs /tmp …,noexec,nosuid,nodev,size=16m   only writable surface
    #   -v fixed-name:ro         sample copy bind-mounted read-only under a
    #                            safe fixed name (caller's filename never
    #                            reaches the mount spec)
    #
    # Privilege / kernel-surface hardening:
    #   --cap-drop ALL           no Linux capabilities
    #   --security-opt no-new-privileges   block setuid escalation
    #   --user 1001:1001         non-root inside container too
    #
    # Lifecycle:
    #   --init                   run an init as PID 1 so it reaps and forwards
    #                            signals; node as PID 1 ignores SIGTERM, which
    #                            let a busy loop outlive the host timeout
    #   --name                   fixed name so the cleanup trap can docker kill
    #                            the container if the host CLI is force-killed
    #   --rm                     remove container after exit
    #   timeout (host)           wall-clock kill; runner.js has an inner kill;
    #                            the cleanup trap docker-kills the named
    #                            container as a hard backstop
    timeout "$TIMEOUT" docker run \
      --init \
      --name "$SANDBOX_CONTAINER" \
      --rm \
      --network none \
      --ipc none \
      --memory 256m \
      --memory-swap 256m \
      --cpus 0.5 \
      --pids-limit 64 \
      --ulimit nofile=128:128 \
      --ulimit nproc=64:64 \
      --ulimit fsize=16777216 \
      --ulimit core=0 \
      --oom-score-adj 1000 \
      --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
      --cap-drop ALL \
      --security-opt no-new-privileges \
      --user 1001:1001 \
      -e "SANDBOX_TIMEOUT=${SANDBOX_TIMEOUT_MS}" \
      "${RUNTIME_ENV[@]}" \
      -v "${SANDBOX_INPUT_DIR}/target.js:/sandbox/target.js:ro" \
      -- \
      "$IMAGE_NAME:$IMAGE_TAG" \
      /sandbox/target.js 2>&1 || {
        EXIT=$?
        echo ""
        if [[ $EXIT -eq 124 ]]; then
          echo "  [TIMEOUT] Container killed after ${TIMEOUT}s."
        else
          echo "  [EXIT] Container exited with code $EXIT"
        fi
      }

    echo ""
    echo "  [DONE] Dynamic analysis complete."
  fi
fi

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
