#!/usr/bin/env bash
# Verify an eBPFsentinel image, blob or SHA256SUMS against the release
# signing identity, or a content bundle against its publishing identity.
#
# Two things are checked, not one:
#   1. the certificate SUBJECT - our signing workflow on a v* tag;
#   2. the certificate SOURCE REPOSITORY - the repo that called that workflow.
#
# (2) matters because Sigstore records the *called* reusable workflow as the
# subject, so the subject alone does not prove who asked for the signature.
# Without it, a signature minted by an unrelated repository calling our public
# reusable workflow would verify here.
#
# A content bundle is signed by `publish-content.yml`, which is not reusable and
# runs here only, on the tag `content-v<N>` where N is the bundle's version. Its
# identity is therefore pinned whole: this workflow, this repository, and the
# tag naming the very bundle being checked, read from its manifest. A bundle
# signed under another bundle's tag is refused.
set -euo pipefail

ORG="${ORG:-ebpfsentinel}"
ISSUER="https://token.actions.githubusercontent.com"
# One identity per artefact kind: an image (or OCI chart) is signed by
# sign-image.yml, a blob or a checksum file by sign-blob.yml. Accepting either
# for both would let a signature minted for one kind of artefact pass as the
# other.
id_re() {
  echo "^https://github.com/${ORG}/ebpfsentinel-release/.github/workflows/$1\.yml@refs/tags/v.*$"
}

# Repositories whose releases we sign. Every artifact is built and signed by
# cut-release.yml in the release repository, whatever component it came from,
# so this is a single entry. Keep in sync with ALLOWED_CALLERS in
# .github/workflows/sign-{image,blob}.yml.
ALLOWED_SOURCE_REPOS="${ALLOWED_SOURCE_REPOS:-${ORG}/ebpfsentinel-release}"

# SOURCE_REPO=<owner>/<repo> pins one exact origin. Unset means "any of the
# repositories listed above", which is still a closed set.
if [ -n "${SOURCE_REPO:-}" ]; then
  CANDIDATE_REPOS="$SOURCE_REPO"
else
  CANDIDATE_REPOS="$ALLOWED_SOURCE_REPOS"
fi

# Set by the subcommand before try_repos runs.
FLAGS=()
signing_identity() {
  FLAGS=(--certificate-oidc-issuer "$ISSUER" --certificate-identity-regexp "$(id_re "$1")")
  [ "${OFFLINE:-0}" != 0 ] && FLAGS+=(--offline)
  return 0
}

usage() {
  cat >&2 <<EOF
usage:
  $0 image <ref@sha256:digest>
  $0 blob  <file> <file.sig> <file.crt>
  $0 sums  <SHA256SUMS> <SHA256SUMS.sig> <SHA256SUMS.crt>
  $0 content <bundle directory>

env:
  ORG=...          override the org (default: ${ORG})
  SOURCE_REPO=...  pin the exact repository the artifact was released from,
                   e.g. SOURCE_REPO=${ORG}/ebpfsentinel-release, which is
                   also what the default accepts.
  OFFLINE=1        air-gapped verification (no Rekor network call)
  REVOCATIONS=...  path to a verified revocations.json; the digest is also
                   checked against it (see docs/REVOCATION.md)
EOF
  exit 2
}

# A valid signature does not mean an artifact is still fit to run - that is
# what the revocation list is for. Checked only when the caller supplies one,
# because silently skipping it would be worse than not offering it.
check_revoked() {
  local digest="$1"
  [ -n "${REVOCATIONS:-}" ] || return 0
  local checker
  checker="$(dirname "$0")/check-revocation.sh"
  if [ ! -x "$checker" ]; then
    echo "ERROR: REVOCATIONS is set but $checker is missing or not executable" >&2
    return 1
  fi
  "$checker" "$REVOCATIONS" "$digest"
}

# Run a cosign verify subcommand once per candidate source repository and
# succeed on the first match. Fails closed: no candidate => no verification.
try_repos() {
  local subcmd="$1"; shift
  local repo last_err=""
  while IFS= read -r repo; do
    repo="$(echo "$repo" | xargs)"
    [ -z "$repo" ] && continue
    if last_err="$(cosign "$subcmd" "${FLAGS[@]}" \
        --certificate-github-workflow-repository "$repo" "$@" 2>&1)"; then
      echo "$last_err"
      echo "source repository: $repo"
      return 0
    fi
  done <<EOF
$CANDIDATE_REPOS
EOF
  echo "$last_err" >&2
  echo "ERROR: no valid signature from ${ORG} release identity for any of:" >&2
  echo "$CANDIDATE_REPOS" >&2
  return 1
}

cmd="${1:-}"
shift || usage

case "$cmd" in
  image)
    [ "$#" -eq 1 ] || usage
    signing_identity sign-image
    try_repos verify "$1"
    case "$1" in
      *@sha256:*) check_revoked "${1##*@}" ;;
      *) echo "note: reference is not digest-pinned, revocation not checked" >&2 ;;
    esac
    ;;
  blob | sums)
    [ "$#" -eq 3 ] || usage
    signing_identity sign-blob
    if [ "${OFFLINE:-0}" != 0 ]; then
      try_repos verify-blob --bundle "${1}.bundle" "$1"
    else
      try_repos verify-blob --signature "$2" --certificate "$3" "$1"
    fi
    if [ "$cmd" = "sums" ]; then
      echo "SHA256SUMS signature OK - now check the files:"
      echo "  sha256sum -c $1"
    fi
    ;;
  content)
    [ "$#" -eq 1 ] || usage
    manifest="$1/content-manifest.json"
    sigstore="$1/content-manifest.cosign.bundle"
    for f in "$manifest" "$sigstore"; do
      [ -f "$f" ] || { echo "ERROR: no $f" >&2; exit 2; }
    done
    version="$(python3 -c "import json,sys; v=json.load(open(sys.argv[1])).get('bundle_version'); print(v if isinstance(v,int) and not isinstance(v,bool) and v>0 else '')" "$manifest")"
    [ -n "$version" ] || { echo "ERROR: $manifest carries no bundle_version" >&2; exit 2; }
    content_flags=(--certificate-oidc-issuer "$ISSUER"
      --certificate-identity "https://github.com/${ORG}/ebpfsentinel-release/.github/workflows/publish-content.yml@refs/tags/content-v${version}"
      --certificate-github-workflow-repository "${ORG}/ebpfsentinel-release")
    [ "${OFFLINE:-0}" != 0 ] && content_flags+=(--offline)
    cosign verify-blob --bundle "$sigstore" "${content_flags[@]}" "$manifest"
    echo "OK: content bundle ${version} verified against the ${ORG} content publishing identity."
    exit 0
    ;;
  *)
    usage
    ;;
esac

echo "OK: $cmd verified against ${ORG} release identity."
