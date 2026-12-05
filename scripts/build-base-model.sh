#!/usr/bin/env bash
# Rebuild the base anomaly model into content/sets/ml-models, or with --check
# fail unless the committed files are exactly what the enterprise source builds.
#
# The model is trained on synthetic windows by a deterministic trainer, so the
# graph and its card are a function of the source and the version number in
# set.json and of nothing else. A model nobody can rebuild from its source is
# a binary we ask a customer to trust; this is what makes it not one.
#
#   ENTERPRISE  path to an ebpfsentinel-enterprise checkout
#               (default: ../ebpfsentinel-enterprise beside this repository)
set -euo pipefail
cd "$(dirname "$0")/.."

mode=()
case "${1:-}" in
  --check) mode=(--check) ;;
  "") ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

set_dir="$PWD/content/sets/ml-models"
enterprise="${ENTERPRISE:-$PWD/../ebpfsentinel-enterprise}"
if [ ! -f "$enterprise/crates/xtask/Cargo.toml" ]; then
  echo "no ebpfsentinel-enterprise checkout at $enterprise; set ENTERPRISE" >&2
  exit 2
fi
version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$set_dir/set.json")"

cd "$enterprise"
cargo run --quiet --release -p xtask -- train-base-model \
  --version "$version" --out "$set_dir" "${mode[@]}"
