#!/usr/bin/env bash
# =============================================================================
# check-toolchain-pin.sh: the Rust toolchain may not change without a diff
# =============================================================================
#
# Ported from artifact-keeper/artifact-keeper (scripts/ci/check-toolchain-pin.sh,
# #3551). rust-toolchain.toml pins the compiler; this gate keeps the pin honest:
#
#   1. rust-toolchain.toml names a concrete version, not a channel.
#   2. No workflow re-floats it. Every `dtolnay/rust-toolchain` step is pinned
#      by commit sha and passes `toolchain: <the pinned version>`. A branch ref
#      such as `@stable` or `@1.100.1` can move under the same name. The one
#      exception is the MSRV check, which may use Cargo.toml's rust-version.
#   3. The Dockerfile's `rust:` builder tag names the same version.
#   4. Every taiki-e/install-action step is sha-pinned and gives each tool an
#      explicit version.
#   5. With --active, the rustc this job will actually run is the pinned one.
#      A runner whose cargo is not a rustup shim ignores rust-toolchain.toml.
#
# No network, no cargo build.
#
# Usage:
#   ./scripts/ci/check-toolchain-pin.sh            # static checks only
#   ./scripts/ci/check-toolchain-pin.sh --active   # + assert the live rustc
#
# Env:
#   REPO_ROOT   directory to inspect (default: the repository this script is in)
# =============================================================================
set -euo pipefail

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
TOOLCHAIN_FILE="$REPO_ROOT/rust-toolchain.toml"
WORKFLOW_DIR="$REPO_ROOT/.github/workflows"
DOCKERFILE="$REPO_ROOT/Dockerfile"
CARGO_TOML="$REPO_ROOT/Cargo.toml"

CHECK_ACTIVE=0
[ "${1:-}" = "--active" ] && CHECK_ACTIVE=1

failures=0
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }

# --- 1. the pin exists and names a concrete version -------------------------
if [ ! -f "$TOOLCHAIN_FILE" ]; then
  echo "FAIL: $TOOLCHAIN_FILE is missing. Without it the compiler is whatever" >&2
  echo "      the runner resolves 'stable' to on the day." >&2
  exit 1
fi

PINNED="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
  "$TOOLCHAIN_FILE" | head -1)"

if [ -z "$PINNED" ]; then
  fail "rust-toolchain.toml has no [toolchain] channel = \"...\" entry."
elif ! [[ "$PINNED" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  fail "rust-toolchain.toml pins channel = \"$PINNED\", which is not an exact
      version (e.g. \"1.100.1\"). 'stable', 'beta' and 'nightly' resolve at
      run time."
else
  echo "  pinned channel: $PINNED  (rust-toolchain.toml)"
fi

# The MSRV job is allowed to name Cargo.toml's rust-version instead.
MSRV="$(sed -n 's/^[[:space:]]*rust-version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
  "$CARGO_TOML" 2>/dev/null | head -1)"
[ -n "$MSRV" ] && echo "  msrv:           $MSRV  (Cargo.toml rust-version)"

# Emits one row per `uses: <action>@<ref>` step: file, line, ref, and the value
# of the step's `with:` key named by K (empty when absent). The step ends at
# the next line indented no deeper than its `- `.
steps_of() {
  local action="$1" key="$2" f
  for f in "$WORKFLOW_DIR"/*.yml "$WORKFLOW_DIR"/*.yaml; do
    [ -f "$f" ] || continue
    awk -v F="$f" -v A="$action" -v K="$key" '
      function flush() { if (ln) { printf "%s\t%s\t%s\t%s\n", F, ln, ref, val }; ln = "" }
      {
        sub(/\r$/, "")
        if (ln && $0 !~ /^[[:space:]]*(#.*)?$/) {
          match($0, /^[[:space:]]*/); ind = RLENGTH
          if (ind <= dash) flush()
        }
        if (ln && $0 ~ ("^[[:space:]]*" K ":[[:space:]]*[^[:space:]]")) {
          v = $0; sub("^[[:space:]]*" K ":[[:space:]]*", "", v); sub(/[[:space:]]+#.*/, "", v)
          gsub(/["\047]/, "", v); val = v
        }
        if (index($0, "uses: " A "@") && $0 ~ /^[[:space:]]*(-[[:space:]]+)?uses:/) {
          flush()
          r = $0; sub(".*" A "@", "", r); sub(/[[:space:]].*/, "", r)
          match($0, /^[[:space:]]*/); u = RLENGTH
          dash = ($0 ~ /^[[:space:]]*-[[:space:]]/) ? u : u - 2
          ln = NR; ref = r; val = ""
        }
      }
      END { flush() }' "$f"
  done
}

if [ -d "$WORKFLOW_DIR" ]; then
  # --- 2. no workflow re-floats or contradicts the pin -----------------------
  while IFS=$'\t' read -r file line ref tc; do
    [ -z "$file" ] && continue
    where="$(basename "$file"):$line"
    if [[ "$ref" =~ ^[0-9a-f]{40}$ ]]; then
      if [ "$tc" != "$PINNED" ]; then
        fail "$where pins dtolnay/rust-toolchain by sha but passes
      'toolchain: ${tc:-<none>}'. It must pass 'toolchain: $PINNED'
      (rust-toolchain.toml): at a sha, the input chooses the compiler."
      fi
    elif [ -n "$MSRV" ] && [ "$ref" = "$MSRV" ] && [ -z "$tc" ]; then
      : # the MSRV check, deliberately on Cargo.toml's rust-version
    else
      fail "$where uses dtolnay/rust-toolchain@$ref. Pin the action by commit
      sha with 'toolchain: $PINNED' as its input. A branch or channel ref can
      move under the same name."
    fi
  done < <(steps_of "dtolnay/rust-toolchain" "toolchain")

  # --- 4. install-action is sha-pinned and every tool is versioned ----------
  while IFS=$'\t' read -r file line ref tools; do
    [ -z "$file" ] && continue
    where="$(basename "$file"):$line"
    if ! [[ "$ref" =~ ^[0-9a-f]{40}$ ]]; then
      fail "$where uses taiki-e/install-action@$ref. Pin it by commit sha."
    fi
    IFS=',' read -r -a list <<<"$tools"
    for t in "${list[@]}"; do
      t="${t// /}"
      [ -z "$t" ] && continue
      if ! [[ "$t" =~ ^[A-Za-z0-9_-]+@[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        fail "$where installs '$t' with no exact version. Write it as
      '<tool>@<x.y.z>' so the tool cannot change without a diff."
      fi
    done
  done < <(steps_of "taiki-e/install-action" "tool")
fi

# --- 3. the Dockerfile builds with the same compiler -------------------------
if [ -f "$DOCKERFILE" ]; then
  while IFS= read -r tag; do
    ver="${tag%%-*}"
    if [ "$ver" != "$PINNED" ]; then
      fail "Dockerfile builds FROM rust:$tag but rust-toolchain.toml pins
      $PINNED. Use rust:$PINNED-<variant>."
    else
      echo "  docker builder: rust:$tag  (Dockerfile)"
    fi
  done < <(sed -n 's/^[[:space:]]*FROM[[:space:]]\{1,\}\(docker\.io\/\)\{0,1\}\(library\/\)\{0,1\}rust:\([^[:space:]@]*\).*/\3/p' "$DOCKERFILE")
fi

# --- 5. the pin is actually in force ----------------------------------------
if [ "$CHECK_ACTIVE" = "1" ]; then
  if ! command -v rustc >/dev/null 2>&1; then
    fail "--active was requested but no rustc is on PATH."
  # stdout and stderr kept apart: rustup may print "info: syncing channel
  # updates" to stderr while it installs the pinned toolchain on first use.
  elif rustc_err="$(mktemp)" && ! rustc_out="$(cd "$REPO_ROOT" && rustc --version 2>"$rustc_err")"; then
    fail "\`rustc --version\` failed inside the repository. rustc said:
$(sed 's/^/        /' "$rustc_err"; rm -f "$rustc_err")"
  else
    rm -f "${rustc_err:-}"
    active="$(awk '{print $2}' <<<"$rustc_out")"
    echo "  active rustc:   $active  ($rustc_out)"
    if [ "$active" != "$PINNED" ]; then
      fail "rust-toolchain.toml pins $PINNED but this job compiles with rustc
      $active, so the pin is NOT in force here. Most likely RUSTUP_TOOLCHAIN
      is set or cargo/rustc are not rustup shims."
    fi
  fi
fi

if [ "$failures" -gt 0 ]; then
  echo "" >&2
  echo "$failures toolchain-pin problem(s). See rust-toolchain.toml for how to" >&2
  echo "take a compiler upgrade deliberately." >&2
  exit 1
fi

if [ "$CHECK_ACTIVE" = "1" ]; then
  echo "OK: Rust toolchain pin is consistent and in force."
else
  echo "OK: Rust toolchain pin is consistent."
fi
