#!/bin/sh
# Reproducible local benchmark for Aegix.
#
# Usage:
#   cargo build --release -p aegix-cli
#   ./scripts/benchmark.sh
#
# Environment:
#   AEGIX_BIN    Path to the aegix binary (default: target/release/aegix)
#   ITERATIONS   Measured batches per case (default: 5)
#   WARMUP       Warmup batches per case (default: 1)
#   BATCH        Scans per measured batch (default: 50)
#
# The benchmark uses GNU time for wall-clock and peak-RSS measurements. On
# macOS, install it as `gtime` (brew install gnu-time).

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${AEGIX_BIN:-$ROOT/target/release/aegix}"
ITERATIONS="${ITERATIONS:-5}"
WARMUP="${WARMUP:-1}"
BATCH="${BATCH:-50}"

if [ ! -x "$BIN" ]; then
    echo "error: $BIN not found; run: cargo build --release -p aegix-cli" >&2
    exit 1
fi

if command -v /usr/bin/time >/dev/null 2>&1; then
    TIME_BIN=/usr/bin/time
elif command -v gtime >/dev/null 2>&1; then
    TIME_BIN=$(command -v gtime)
else
    echo "error: GNU time not found; install gnu-time (gtime on macOS)" >&2
    exit 1
fi

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

cat >"$TMP_DIR/batch.sh" <<'EOF'
#!/bin/sh
set -e
i=0
while [ "$i" -lt "$BATCH" ]; do
    "$@" >/dev/null
    i=$((i + 1))
done
EOF
chmod +x "$TMP_DIR/batch.sh"

cd "$ROOT"

printf 'Aegix benchmark\n'
printf 'Binary:     %s\n' "$BIN"
printf 'Version:    %s\n' "$("$BIN" --version)"
printf 'Batches:    %s x %s scans (warmup: %s)\n' "$ITERATIONS" "$BATCH" "$WARMUP"
printf 'Host:       %s\n\n' "$(uname -srm)"

printf '%-34s %12s %12s\n' "Case" "Mean wall" "Peak RSS"
printf '%-34s %12s %12s\n' "----------------------------------" "------------" "------------"

bench() {
    label=$1
    shift
    i=0
    while [ "$i" -lt "$WARMUP" ]; do
        BATCH="$BATCH" "$TMP_DIR/batch.sh" "$@" >/dev/null 2>&1 || true
        i=$((i + 1))
    done
    : >"$TMP_DIR/times"
    i=0
    while [ "$i" -lt "$ITERATIONS" ]; do
        BATCH="$BATCH" "$TIME_BIN" -f '%e %M' -o "$TMP_DIR/one" \
            "$TMP_DIR/batch.sh" "$@" >/dev/null
        cat "$TMP_DIR/one" >>"$TMP_DIR/times"
        i=$((i + 1))
    done
    awk -v label="$label" -v batch="$BATCH" \
        '{wall += $1; if ($2 > peak) peak = $2} END {printf "%-34s %10.3fs %9.1f MiB\n", label, wall / NR / batch, peak / 1024}' \
        "$TMP_DIR/times"
}

bench "SAST + secrets (fixture app)" \
    "$BIN" scan tests/fixtures/vulnerable-app --no-container
bench "Dogfood scan (baseline)" \
    "$BIN" scan . --exclude tests --exclude target --exclude fuzz \
    --no-container --baseline tests/fixtures/dogfood/aegix-self.baseline.json
bench "SCA audit (root Cargo.lock)" \
    "$BIN" audit Cargo.lock

findings=$("$BIN" scan tests/fixtures/vulnerable-app --no-container --format sarif \
    | grep -c '"ruleId"' || true)
printf '\nDetection check: '
if [ "$findings" = "5" ]; then
    printf 'PASS (5/5 deduplicated findings on the vulnerable fixture app)\n'
else
    printf 'FAIL (expected 5 deduplicated findings, got %s)\n' "$findings"
    exit 1
fi
