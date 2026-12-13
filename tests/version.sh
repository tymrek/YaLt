#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# End-to-end test for YaLt --version and --help git source identity.
# Builds in temporary clones/copies only, uses local temporary tags only, and removes
# all remotes in every temporary clone so nothing can ever push a tag.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT

PASS=0
FAIL=0

ok()  { echo "PASS  $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL  $*"; FAIL=$((FAIL + 1)); }

VER=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)
if [[ -z $VER ]]; then
  echo "ERROR: could not read package version from $ROOT/Cargo.toml" >&2
  exit 2
fi

# Share one temporary target directory across builds so dependency compilation happens once,
# while forcing yalt's build.rs to run fresh for each working tree state.
export CARGO_TARGET_DIR="$TMP/target"

build_and_check() {
  local dir=$1
  (cd "$dir" && { cargo build --offline --locked --quiet 2>/dev/null || cargo build --locked --quiet; })
  "$CARGO_TARGET_DIR/debug/yalt" --version
}

help_first_line() {
  "$CARGO_TARGET_DIR/debug/yalt" --help | head -n 1
}

# Create a local clone of the current checkout (including working-tree edits by committing
# into the temporary clone, never touching the real repository).
CLONE="$TMP/clone"
mkdir -p "$CLONE"
tar -C "$ROOT" --exclude='./target' --exclude='./.git' -cf - . | tar -C "$CLONE" -xf -
git -C "$CLONE" init -q
git -C "$CLONE" config user.name "YaLt Test"
git -C "$CLONE" config user.email "test@example.invalid"
git -C "$CLONE" add -A
git -C "$CLONE" commit -q -m "base snapshot"

# 1. Clean checkout on a temporary local tag matching Cargo.toml (v<VER>)
git -C "$CLONE" tag -a "v${VER}" -m "temporary local test tag"
got=$(build_and_check "$CLONE")
want="yalt ${VER}"
if [[ $got == "$want" ]]; then ok "clean matching tag v${VER}: '$got'"; else bad "clean matching tag: got '$got', want '$want'"; fi
hline=$(help_first_line)
if [[ $hline == "YaLt ${VER} — "* ]]; then ok "help matches clean tag: '$hline'"; else bad "help mismatch on clean tag: '$hline'"; fi

# 2. One commit after the tag
printf '\n# test commit\n' >> "$CLONE/yalt.example.toml"
git -C "$CLONE" add yalt.example.toml
git -C "$CLONE" commit -q -m "one commit after tag"
got=$(build_and_check "$CLONE")
if [[ $got =~ ^yalt\ ${VER}\ \(git\ v${VER}-1-g[0-9a-f]+\)$ ]]; then
  ok "one commit after tag: '$got'"
else
  bad "one commit after tag: got '$got'"
fi
suffix=${got#yalt }
hline=$(help_first_line)
if [[ $hline == "YaLt ${suffix} — "* ]]; then ok "help matches post-tag build: '$hline'"; else bad "help mismatch post-tag: '$hline'"; fi

# 3. Dirty working tree (stage a change so .git/index updates and build.rs re-runs)
printf '# dirty line\n' >> "$CLONE/yalt.example.toml"
git -C "$CLONE" add yalt.example.toml
got=$(build_and_check "$CLONE")
if [[ $got =~ ^yalt\ ${VER}\ \(git\ v${VER}-1-g[0-9a-f]+-dirty\)$ ]]; then
  ok "dirty working tree: '$got'"
else
  bad "dirty working tree: got '$got'"
fi
git -C "$CLONE" reset -q --hard HEAD

# 4. Tag/version mismatch (temporary local tag v9.9.9 on HEAD)
git -C "$CLONE" tag -a "v9.9.9" -m "mismatched local tag"
got=$(build_and_check "$CLONE")
want="yalt ${VER} (git v9.9.9)"
if [[ $got == "$want" ]]; then ok "tag/version mismatch shows both: '$got'"; else bad "tag/version mismatch: got '$got', want '$want'"; fi

# 5. Copy with no .git directory
NOGIT="$TMP/nogit"
mkdir -p "$NOGIT"
tar -C "$CLONE" --exclude='./.git' -cf - . | tar -C "$NOGIT" -xf -
got=$(build_and_check "$NOGIT")
want="yalt ${VER} (git unknown)"
if [[ $got == "$want" ]]; then ok "copy with no .git: '$got'"; else bad "copy with no .git: got '$got', want '$want'"; fi

# 6. Copy with no .git nested inside an unrelated outer git repository
OUTER="$TMP/outer"
mkdir -p "$OUTER/nested/yalt"
git -C "$OUTER" init -q
git -C "$OUTER" config user.name "Outer Repo"
git -C "$OUTER" config user.email "outer@example.invalid"
echo "outer" > "$OUTER/README"
git -C "$OUTER" add README
git -C "$OUTER" commit -q -m "outer commit"
git -C "$OUTER" tag -a "v8.8.8" -m "outer tag"
tar -C "$CLONE" --exclude='./.git' -cf - . | tar -C "$OUTER/nested/yalt" -xf -
got=$(build_and_check "$OUTER/nested/yalt")
want="yalt ${VER} (git unknown)"
if [[ $got == "$want" ]]; then ok "nested inside unrelated git repo: '$got'"; else bad "nested inside outer repo: got '$got', want '$want'"; fi

EXPECTED=8
echo ""
echo "tests/version.sh: ${PASS} passed, ${FAIL} failed (expected ${EXPECTED})"
if [[ $FAIL -ne 0 || $PASS -ne $EXPECTED ]]; then
  exit 1
fi
