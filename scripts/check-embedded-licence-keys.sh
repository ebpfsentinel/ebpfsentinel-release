#!/usr/bin/env bash
# Holds the licence public keys a component tree compiles in to the ones the
# key ceremony published in policy/keys.
#
# Usage: check-embedded-licence-keys.sh <policy/keys directory> <checked-out tree>
#
# The enterprise agent, the dashboard and the operator each embed the licence
# pairs they trust as raw bytes under `<crate>/keys/license/<key id>/`
# (`ed25519.pub.bin`, `ml-dsa-65.pub.bin`), the key id being the first sixteen
# hex characters of SHA-256 over both halves. A release that ships a binary
# trusting a pair the ceremony did not publish accepts licences nobody can trace
# to the issuer and refuses every one the issuer signs. So this fails unless,
# in every `keys/license` directory of the tree:
#   - the current published pair (license-signing.pub, license-signing-pq.pub)
#     is present under its key id, byte for byte;
#   - every other pair is a superseded one still published under its dated name
#     (license-signing.<suffix>.pub beside license-signing-pq.<suffix>.pub);
#   - every directory is named by the id its bytes produce.
# A tree with no `keys/license` directory fails too: a build that embeds its
# keys somewhere this script cannot see is not checked.
set -euo pipefail

keys_dir="${1:?usage: check-embedded-licence-keys.sh <policy/keys directory> <checked-out tree>}"
tree="${2:?usage: check-embedded-licence-keys.sh <policy/keys directory> <checked-out tree>}"

ED25519_LEN=32
ML_DSA_65_LEN=1952

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

problems=0
problem() {
  echo "::error::$*" >&2
  problems=1
}

# Decodes one published base64 key into a raw file, checking its length.
decode() {
  local file="$1" length="$2" out="$3"
  if ! tr -d '[:space:]' < "$file" | base64 -d > "$out" 2>/dev/null; then
    echo "::error file=${file}::not base64 - see docs/KEY-MANAGEMENT.md" >&2
    exit 1
  fi
  if [ "$(wc -c < "$out")" -ne "$length" ]; then
    echo "::error file=${file}::decodes to $(wc -c < "$out") bytes, expected ${length}" >&2
    exit 1
  fi
}

# The key id of a raw pair: first sixteen hex characters of SHA-256(ed || ml).
key_id() {
  cat "$1" "$2" | sha256sum | cut -c1-16
}

current_ed="${keys_dir}/license-signing.pub"
current_ml="${keys_dir}/license-signing-pq.pub"
for file in "$current_ed" "$current_ml"; do
  if [ ! -s "$file" ]; then
    echo "::error file=${file}::the licence key ceremony has not published $(basename "$file") in policy/keys yet. A release build refuses until it has: the binaries would otherwise trust a licence key nobody can trace to the ceremony. Run the ceremony (docs/KEY-MANAGEMENT.md, 'Generating the license signing pair'), commit both .pub files to policy/keys and the same pair to the three trees step 3 names." >&2
    exit 1
  fi
done

# Every published pair, by key id: the current one and each superseded one.
declare -A published=()
decode "$current_ed" "$ED25519_LEN" "${work}/current.ed"
decode "$current_ml" "$ML_DSA_65_LEN" "${work}/current.ml"
current_id="$(key_id "${work}/current.ed" "${work}/current.ml")"
published["$current_id"]="${work}/current"

shopt -s nullglob
for ed in "${keys_dir}"/license-signing.*.pub; do
  suffix="${ed#"${keys_dir}"/license-signing.}"
  ml="${keys_dir}/license-signing-pq.${suffix}"
  if [ ! -f "$ml" ]; then
    echo "::error file=${ed}::superseded Ed25519 licence key has no ML-DSA-65 half named license-signing-pq.${suffix}" >&2
    exit 1
  fi
  decode "$ed" "$ED25519_LEN" "${work}/old-${suffix}.ed"
  decode "$ml" "$ML_DSA_65_LEN" "${work}/old-${suffix}.ml"
  published["$(key_id "${work}/old-${suffix}.ed" "${work}/old-${suffix}.ml")"]="${work}/old-${suffix}"
done
for ml in "${keys_dir}"/license-signing-pq.*.pub; do
  suffix="${ml#"${keys_dir}"/license-signing-pq.}"
  if [ ! -f "${keys_dir}/license-signing.${suffix}" ]; then
    echo "::error file=${ml}::superseded ML-DSA-65 licence key has no Ed25519 half named license-signing.${suffix}" >&2
    exit 1
  fi
done

if [ ! -d "$tree" ]; then
  echo "::error::${tree} is not a directory" >&2
  exit 1
fi

mapfile -t anchors < <(find "$tree" \
  \( -name .git -o -name target -o -name node_modules \) -prune -o \
  -type d -path '*/keys/license' -print | sort)
if [ "${#anchors[@]}" -eq 0 ]; then
  echo "::error::${tree} holds no keys/license directory, so the licence keys it compiles in cannot be checked against policy/keys. The development pair under keys/license-dev is never checked here and never embedded in a stamped build; the ceremony pair goes under keys/license/<key id>/ (docs/KEY-MANAGEMENT.md, step 3)" >&2
  exit 1
fi

for anchor in "${anchors[@]}"; do
  rel="${anchor#"${tree}"/}"
  has_current=0
  for entry in "$anchor"/* "$anchor"/.[!.]*; do
    name="$(basename "$entry")"
    if [ ! -d "$entry" ] || ! [[ "$name" =~ ^[0-9a-f]{16}$ ]]; then
      problem "${rel}/${name} is not a directory named by a key id (sixteen lowercase hex characters)"
      continue
    fi
    ed="${entry}/ed25519.pub.bin"
    ml="${entry}/ml-dsa-65.pub.bin"
    if [ ! -f "$ed" ] || [ ! -f "$ml" ]; then
      problem "${rel}/${name} must hold ed25519.pub.bin and ml-dsa-65.pub.bin"
      continue
    fi
    actual="$(key_id "$ed" "$ml")"
    if [ "$actual" != "$name" ]; then
      problem "${rel}/${name} holds the pair whose key id is ${actual}"
      continue
    fi
    if [ -z "${published[$name]+set}" ]; then
      problem "${rel}/${name} is a licence key policy/keys does not publish (current pair is ${current_id}); remove it from the tree or publish it under a dated name"
      continue
    fi
    if ! cmp -s "$ed" "${published[$name]}.ed" || ! cmp -s "$ml" "${published[$name]}.ml"; then
      problem "${rel}/${name} differs from the pair policy/keys publishes under that id"
      continue
    fi
    [ "$name" = "$current_id" ] && has_current=1
  done
  if [ "$has_current" -ne 1 ]; then
    problem "${rel} does not carry the current published licence pair ${current_id}; add it under ${rel}/${current_id}/ (docs/KEY-MANAGEMENT.md, step 3)"
  fi
done

if [ "$problems" -ne 0 ]; then
  exit 1
fi
echo "licence keys in ${tree}: ${#anchors[@]} anchor(s), every pair published in ${keys_dir}, current ${current_id} present"
