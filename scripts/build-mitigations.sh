#!/usr/bin/env bash
# Copy the exploit mitigations set into content/sets/mitigations, or with
# --check fail unless the committed file is exactly the enterprise tree's.
#
# The set is written and proved in ebpfsentinel-enterprise: every entry names
# the two tests of its integration suite that carry it, and a test there refuses
# an entry whose tests are missing or whose rules are not in shadow. A copy that
# drifted from that file would be a set nobody proved.
#
#   ENTERPRISE  path to an ebpfsentinel-enterprise checkout
#               (default: ../ebpfsentinel-enterprise beside this repository)
set -euo pipefail
cd "$(dirname "$0")/.."

check=0
case "${1:-}" in
  --check) check=1 ;;
  "") ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

enterprise="${ENTERPRISE:-$PWD/../ebpfsentinel-enterprise}"
source_file="$enterprise/content/mitigations/mitigations.json"
target="$PWD/content/sets/mitigations/mitigations.json"
if [ ! -f "$source_file" ]; then
  echo "no mitigations set at $source_file; set ENTERPRISE" >&2
  exit 2
fi

if [ "$check" = 1 ]; then
  if ! cmp -s "$source_file" "$target"; then
    echo "content/sets/mitigations/mitigations.json is not the enterprise tree's; run $0" >&2
    exit 1
  fi
  echo "mitigations: identical to $source_file"
  exit 0
fi
mkdir -p "$(dirname "$target")"
cp "$source_file" "$target"
echo "mitigations: copied from $source_file; set version, entries and provenance.revision in set.json"
