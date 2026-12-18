#!/usr/bin/env bash
# The perl programs below are single-quoted on purpose: values reach them
# through %ENV, so no version string is ever spliced into code.
# shellcheck disable=SC2016
# =============================================================================
# bump-toolchain.sh: move the pinned Rust toolchain and CI tools to the latest
# =============================================================================
#
# rust-toolchain.toml pins the compiler (see that file for why), and
# check-toolchain-pin.sh keeps every other copy of the version in step with it.
# A pin that nobody moves goes stale, so .github/workflows/toolchain-bump.yml
# runs this daily and turns any change into one pull request.
#
# What it rewrites, all in the working tree of REPO_ROOT:
#   - rust-toolchain.toml        channel = "<latest stable>"
#   - .github/workflows/*.yml    `toolchain: <old>` inputs naming the old pin
#   - Dockerfile                 FROM rust:<old>-<variant>
#   - .github/workflows/*.yml    `tool: <crate>@<x.y.z>` install-action pins
#
# The MSRV job (Cargo.toml rust-version) is left alone: it has no `toolchain:`
# input and does not name the pinned version.
#
# The Rust bump is skipped, not half-done, while Docker Hub has no
# rust:<new>-<variant> image yet: the pin gate requires all copies to agree.
#
# Output: a Markdown summary of what changed on stdout (empty when nothing did).
# Diagnostics go to stderr. Exit 0 whether or not anything changed; non-zero
# only when something could not be read or the result fails the pin gate.
#
# Env (all optional; mainly for testing):
#   REPO_ROOT        tree to rewrite (default: the repository this script is in)
#   LATEST_RUST      skip the lookup and use this stable version
#   LATEST_TOOLS     skip crates.io for these, e.g. "cargo-audit=0.24.0 foo=1.2.3"
#   SKIP_DOCKER_CHECK=1  do not ask Docker Hub whether the image tag exists
# =============================================================================
set -euo pipefail

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
TOOLCHAIN_FILE="$REPO_ROOT/rust-toolchain.toml"
WORKFLOW_DIR="$REPO_ROOT/.github/workflows"
DOCKERFILE="$REPO_ROOT/Dockerfile"
export REPO_ROOT
UA="artifact-keeper-toolchain-bump (+https://github.com/artifact-keeper/artifact-keeper-cli)"
SEMVER='^[0-9]+\.[0-9]+\.[0-9]+$'

log() { echo "$*" >&2; }
die() { echo "ERROR: $*" >&2; exit 2; }

# Edits use perl, which behaves the same on Linux runners and macOS. Values
# reach it through the environment, never interpolated into the program.
edit() { local f="$1" prog="$2"; perl -pi -e "$prog" "$f"; }

summary=()

# --- Rust ------------------------------------------------------------------
[ -f "$TOOLCHAIN_FILE" ] || die "$TOOLCHAIN_FILE is missing"
current="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$TOOLCHAIN_FILE" | head -1)"
[[ "$current" =~ $SEMVER ]] || die "rust-toolchain.toml channel '$current' is not x.y.z"

if [ -n "${LATEST_RUST:-}" ]; then
  latest="$LATEST_RUST"
else
  # The [pkg.rust] table's version line: version = "1.100.1 (20ddd0171 2026-11-25)"
  # Fetched whole first: awk exits at the match, and with pipefail a writer
  # still feeding the closed pipe would fail the script.
  channel="$(curl -fsSL --retry 3 -A "$UA" https://static.rust-lang.org/dist/channel-rust-stable.toml)" \
    || die "could not fetch the stable channel manifest"
  latest="$(awk '/^\[pkg\.rust\]$/{f=1; next} /^\[/{f=0} f && /^version = /{gsub(/"/, ""); print $3; exit}' <<<"$channel")"
fi
[[ "$latest" =~ $SEMVER ]] || die "could not read the latest stable Rust (got '$latest')"
log "rust: pinned $current, latest stable $latest"

newer() { # is $1 strictly newer than $2?
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)" = "$1" ]
}

if newer "$latest" "$current"; then
  variants="$(OLD="$current" perl -ne 'print "$1\n" if /^\s*FROM\s+rust:\Q$ENV{OLD}\E-(\S+?)(\s|@|$)/' "$DOCKERFILE" 2>/dev/null | sort -u)"
  missing=""
  if [ "${SKIP_DOCKER_CHECK:-0}" != 1 ]; then
    for v in $variants; do
      code="$(curl -s -o /dev/null -w '%{http_code}' --retry 3 -A "$UA" \
        "https://hub.docker.com/v2/repositories/library/rust/tags/$latest-$v")"
      [ "$code" = 200 ] || missing="$missing rust:$latest-$v($code)"
    done
  fi
  if [ -n "$missing" ]; then
    log "rust: $latest is out but Docker Hub has no$missing yet; leaving Rust at $current this run"
  else
    export OLD="$current" NEW="$latest"
    edit "$TOOLCHAIN_FILE" 's/^(\s*channel\s*=\s*")\Q$ENV{OLD}\E"/$1$ENV{NEW}"/'
    for f in "$WORKFLOW_DIR"/*.yml "$WORKFLOW_DIR"/*.yaml; do
      [ -f "$f" ] || continue
      edit "$f" 's/^(\s*toolchain:\s*["\x27]?)\Q$ENV{OLD}\E(?=["\x27]?\s*(#.*)?$)/$1$ENV{NEW}/'
    done
    [ -f "$DOCKERFILE" ] && edit "$DOCKERFILE" 's/^(\s*FROM\s+rust:)\Q$ENV{OLD}\E-/$1$ENV{NEW}-/'
    unset OLD NEW
    summary+=("- Rust \`$current\` -> \`$latest\` (rust-toolchain.toml, workflow \`toolchain:\` inputs, Dockerfile)")
  fi
fi

# --- install-action tool pins ----------------------------------------------
latest_crate() { # crates.io's newest non-prerelease, non-yanked version
  local name="$1" pair
  for pair in ${LATEST_TOOLS:-}; do
    [ "${pair%%=*}" = "$name" ] && { echo "${pair#*=}"; return; }
  done
  local json
  json="$(curl -fsSL --retry 3 -A "$UA" "https://crates.io/api/v1/crates/$name")" || return 0
  sed -n 's/.*"max_stable_version":"\([^"]*\)".*/\1/p' <<<"$json" | sed -n 1p
}

pins="$(grep -hoE "^[[:space:]]*tool:[[:space:]]*[^#]*" "$WORKFLOW_DIR"/*.yml 2>/dev/null \
  | sed 's/^[[:space:]]*tool:[[:space:]]*//' | tr ',' '\n' | tr -d " \"'" \
  | grep -E "^[A-Za-z0-9_-]+@[0-9]+\.[0-9]+\.[0-9]+$" | sort -u || true)"

for pin in $pins; do
  name="${pin%@*}" have="${pin#*@}"
  want="$(latest_crate "$name")"
  if ! [[ "$want" =~ $SEMVER ]]; then
    log "tool: could not read the latest $name from crates.io (got '$want'); leaving $have"
    continue
  fi
  log "tool: $name pinned $have, latest $want"
  if newer "$want" "$have"; then
    for f in "$WORKFLOW_DIR"/*.yml "$WORKFLOW_DIR"/*.yaml; do
      [ -f "$f" ] || continue
      OLD="$name@$have" NEW="$name@$want" \
        edit "$f" 's/(?<=[\s,"\x27])\Q$ENV{OLD}\E(?=[\s,"\x27]|$)/$ENV{NEW}/g if /^\s*tool:/'
    done
    summary+=("- \`$name\` \`$have\` -> \`$want\` (taiki-e/install-action \`tool:\` pins)")
  fi
done

# --- the result must still pass the pin gate --------------------------------
if [ -x "$REPO_ROOT/scripts/ci/check-toolchain-pin.sh" ]; then
  "$REPO_ROOT/scripts/ci/check-toolchain-pin.sh" >&2 \
    || die "the rewritten tree fails check-toolchain-pin.sh"
fi

if [ "${#summary[@]}" -gt 0 ]; then
  printf '%s\n' "${summary[@]}"
fi
