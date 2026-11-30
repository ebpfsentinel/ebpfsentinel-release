#!/usr/bin/env bash
# Fixture test for check-embedded-licence-keys.sh: builds a policy/keys
# directory and component trees from random bytes of the right lengths (the
# check only hashes and compares, so no real key is needed) and asserts which
# trees the release build accepts. Run by scripts/guard.sh.
set -uo pipefail
cd "$(dirname "$0")/.."

check="scripts/check-embedded-licence-keys.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failures=0
pass() { echo "    ok: $1"; }
fail() { echo "    FAIL: $1"; failures=1; }

# A raw pair in <dir>/raw.{ed,ml}; prints its key id.
make_pair() {
  local dir="$1"
  mkdir -p "$dir"
  head -c 32 /dev/urandom > "${dir}/raw.ed"
  head -c 1952 /dev/urandom > "${dir}/raw.ml"
  cat "${dir}/raw.ed" "${dir}/raw.ml" | sha256sum | cut -c1-16
}

# Publishes a raw pair in a policy/keys directory under <ed name> <ml name>.
publish() {
  local pair="$1" keys="$2" ed_name="$3" ml_name="$4"
  mkdir -p "$keys"
  base64 -w0 < "${pair}/raw.ed" > "${keys}/${ed_name}"
  base64 -w0 < "${pair}/raw.ml" > "${keys}/${ml_name}"
}

# Embeds a raw pair in a tree under <crate>/keys/license/<id>/.
embed() {
  local pair="$1" tree="$2" crate="$3" id="$4"
  mkdir -p "${tree}/${crate}/keys/license/${id}"
  cp "${pair}/raw.ed" "${tree}/${crate}/keys/license/${id}/ed25519.pub.bin"
  cp "${pair}/raw.ml" "${tree}/${crate}/keys/license/${id}/ml-dsa-65.pub.bin"
}

# expect <pass|fail> <description> <keys> <tree> [text the output must contain]
expect() {
  local want="$1" what="$2" keys="$3" tree="$4" needle="${5:-}" out rc
  out="$(bash "$check" "$keys" "$tree" 2>&1)"
  rc=$?
  if { [ "$want" = pass ] && [ "$rc" -ne 0 ]; } || { [ "$want" = fail ] && [ "$rc" -eq 0 ]; }; then
    fail "${what}: expected ${want}, exit ${rc}"
    echo "$out" | sed 's/^/      /'
    return
  fi
  if [ -n "$needle" ] && ! grep -qF -- "$needle" <<<"$out"; then
    fail "${what}: output does not name '${needle}'"
    echo "$out" | sed 's/^/      /'
    return
  fi
  pass "$what"
}

ceremony_id="$(make_pair "${work}/ceremony")"
foreign_id="$(make_pair "${work}/foreign")"
old_id="$(make_pair "${work}/old")"

keys="${work}/keys"
publish "${work}/ceremony" "$keys" license-signing.pub license-signing-pq.pub

# No licence key published yet: the state before the ceremony.
empty_keys="${work}/empty-keys"
mkdir -p "$empty_keys"
tree="${work}/t-matching"
embed "${work}/ceremony" "$tree" crates/agent "$ceremony_id"
expect fail "no ceremony key in policy/keys" "$empty_keys" "$tree" "license-signing.pub"

# The matching tree, in one crate and in two.
expect pass "tree embeds the ceremony pair" "$keys" "$tree"
embed "${work}/ceremony" "$tree" crates/other "$ceremony_id"
expect pass "two crates embed the ceremony pair" "$keys" "$tree"

# A foreign key id alone: the dev pair a release must never ship.
tree="${work}/t-foreign"
embed "${work}/foreign" "$tree" crates/agent "$foreign_id"
expect fail "tree embeds only a foreign key id" "$keys" "$tree" "$foreign_id"
expect fail "tree without the ceremony pair says which id it lacks" "$keys" "$tree" "$ceremony_id"

# The ceremony pair plus a foreign one: "and no other".
tree="${work}/t-extra"
embed "${work}/ceremony" "$tree" crates/agent "$ceremony_id"
embed "${work}/foreign" "$tree" crates/agent "$foreign_id"
expect fail "tree embeds the ceremony pair and a foreign one" "$keys" "$tree" "$foreign_id"

# One crate right, another wrong.
tree="${work}/t-split"
embed "${work}/ceremony" "$tree" crates/agent "$ceremony_id"
embed "${work}/foreign" "$tree" crates/other "$foreign_id"
expect fail "second crate embeds a foreign pair" "$keys" "$tree" "crates/other"

# A directory named by the ceremony id holding other bytes.
tree="${work}/t-misnamed"
embed "${work}/foreign" "$tree" crates/agent "$ceremony_id"
expect fail "ceremony id over foreign bytes" "$keys" "$tree" "$foreign_id"

# A half missing.
tree="${work}/t-half"
embed "${work}/ceremony" "$tree" crates/agent "$ceremony_id"
rm "${tree}/crates/agent/keys/license/${ceremony_id}/ml-dsa-65.pub.bin"
expect fail "pair missing its ML-DSA-65 half" "$keys" "$tree" "ml-dsa-65.pub.bin"

# Nothing to check.
tree="${work}/t-none"
mkdir -p "${tree}/crates/agent/src"
expect fail "tree with no keys/license directory" "$keys" "$tree" "keys/license"

# A rotation: the superseded pair is published under a dated name and may stay.
rotated="${work}/rotated-keys"
publish "${work}/ceremony" "$rotated" license-signing.pub license-signing-pq.pub
publish "${work}/old" "$rotated" license-signing.2026.pub license-signing-pq.2026.pub
tree="${work}/t-rotated"
embed "${work}/ceremony" "$tree" crates/agent "$ceremony_id"
embed "${work}/old" "$tree" crates/agent "$old_id"
expect pass "superseded pair published under a dated name" "$rotated" "$tree"
expect fail "superseded pair no longer published" "$keys" "$tree" "$old_id"

# Build output is not the tree.
tree="${work}/t-target"
embed "${work}/ceremony" "$tree" crates/agent "$ceremony_id"
embed "${work}/foreign" "$tree" target/debug/build "$foreign_id"
expect pass "keys under target/ are ignored" "$keys" "$tree"

exit "$failures"
