#!/usr/bin/env bash
# Repo self-checks for the trust anchor.
#
# Everything here is an invariant that, if it silently drifted, would weaken
# the guarantee this repo exists to provide. Run in CI on every PR; run it
# locally with `./scripts/guard.sh` before pushing.
set -uo pipefail
cd "$(dirname "$0")/.."

fail=0
ok()  { echo "  PASS: $1"; }
bad() { echo "  FAIL: $1"; fail=1; }

# ---------------------------------------------------------------------------
echo "[1] third-party actions are pinned to a commit SHA"
# A mutable tag on an action means an upstream account compromise silently
# changes what our signing identity executes.
#
# `./`-relative uses are exempt and cannot drift: a path into this repository
# resolves to the calling commit, and a path into a component checkout (e.g.
# ./src/.github/actions/stamp-version) resolves to the commit sha the release
# manifest pinned for that component.
unpinned="$(grep -hoE '^\s*-?\s*uses:\s*[^ ]+' .github/workflows/*.yml \
  | sed -E 's/^\s*-?\s*uses:\s*//' \
  | grep -v '^ebpfsentinel/ebpfsentinel-release/' \
  | grep -v '^\./' \
  | grep -vE '@[0-9a-f]{40}$' || true)"
if [ -n "$unpinned" ]; then
  bad "actions not pinned to a SHA:"
  echo "$unpinned" | sed 's/^/    /'
else
  ok "all third-party actions pinned"
fi

# ---------------------------------------------------------------------------
echo "[2] our own reusable workflows are called by tag, not SHA"
# The keyless identity is 'this workflow at refs/tags/v*'. A SHA ref would
# produce a certificate no published policy accepts.
selfrefs="$(grep -hoE 'uses:\s*ebpfsentinel/ebpfsentinel-release/[^ ]+' .github/workflows/*.yml \
  | sed -E 's/^uses:\s*//' | grep -vE '@v[0-9]+$' || true)"
if [ -n "$selfrefs" ]; then
  bad "self-references not on a v* tag:"
  echo "$selfrefs" | sed 's/^/    /'
else
  ok "self-references use a v* tag"
fi

# ---------------------------------------------------------------------------
echo "[3] caller allowlists agree across signing and verification"
# sign-image.yml, sign-blob.yml and verify.sh each hold the same list. If they
# drift, either a legitimate repo cannot sign, or verification accepts an
# origin we no longer sign for.
python3 - <<'PY'
import re, sys, yaml

def from_workflow(path):
    env = yaml.safe_load(open(path)).get("env", {})
    return sorted(x.strip() for x in env.get("ALLOWED_CALLERS", "").split("\n") if x.strip())

def from_verify(path):
    src = open(path).read()
    # One repo fits on the line; several use a backslash continuation.
    m = re.search(r'ALLOWED_SOURCE_REPOS="\$\{ALLOWED_SOURCE_REPOS:-\\?\n?(.*?)\}"', src, re.S)
    if not m:
        print("  FAIL: could not locate ALLOWED_SOURCE_REPOS in", path)
        sys.exit(1)
    return sorted(x.strip().replace("${ORG}", "ebpfsentinel")
                  for x in m.group(1).split("\n") if x.strip())

lists = {
    ".github/workflows/sign-image.yml": from_workflow(".github/workflows/sign-image.yml"),
    ".github/workflows/sign-blob.yml": from_workflow(".github/workflows/sign-blob.yml"),
    "policy/verify.sh": from_verify("policy/verify.sh"),
}
ref = lists[".github/workflows/sign-image.yml"]
if not ref:
    print("  FAIL: allowlist is empty")
    sys.exit(1)
bad = {k: v for k, v in lists.items() if v != ref}
if bad:
    print("  FAIL: allowlists disagree")
    for k, v in lists.items():
        print("   ", k, "->", v)
    sys.exit(1)
print(f"  PASS: {len(ref)} repositories, consistent across all three")
PY
[ $? -eq 0 ] || fail=1

# ---------------------------------------------------------------------------
echo "[4] no private key material committed"
leaked="$(grep -rlE 'BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY' \
  --exclude-dir=.git . 2>/dev/null || true)"
if [ -n "$leaked" ]; then
  bad "possible private key in:"
  echo "$leaked" | sed 's/^/    /'
else
  ok "no PEM private keys in the tree"
fi
if ls policy/keys/*.key >/dev/null 2>&1; then
  bad "policy/keys/ contains a .key file - only .pub belongs there"
else
  ok "policy/keys/ holds no private keys"
fi

# A published key is only useful if it is the key it claims to be. A truncated
# file, or a pair committed under swapped filenames, verifies nothing - and it
# would be found by a customer, at an air-gapped site, with nobody to ask. The
# filename declares the algorithm, so decode and check the length against it.
python3 - <<'PY'
import base64, binascii, glob, os, sys

# Raw public key length, by algorithm.
ED25519, ML_DSA_65 = ("Ed25519", 32), ("ML-DSA-65", 1952)

def declared(path):
    stem = os.path.basename(path)[: -len(".pub")]
    head, _, tail = stem.rpartition(".")
    if head and tail.isdigit():   # dated copy kept across a rotation
        stem = head
    return ML_DSA_65 if stem.endswith(("-mldsa", "-pq")) else ED25519

keys = sorted(glob.glob("policy/keys/*.pub"))
if not keys:
    print("  SKIP: policy/keys/ holds no public keys yet")
    sys.exit(0)

bad = False
for path in keys:
    algorithm, length = declared(path)
    try:
        raw = base64.b64decode(open(path).read().strip(), validate=True)
    except (binascii.Error, ValueError) as e:
        print(f"  FAIL: {path} is not base64 ({e})")
        bad = True
        continue
    if len(raw) != length:
        print(f"  FAIL: {path} decodes to {len(raw)} bytes, "
              f"{algorithm} public keys are {length}")
        bad = True
if bad:
    sys.exit(1)
print(f"  PASS: {len(keys)} public key(s) match the algorithm in their name")
PY
[ $? -eq 0 ] || fail=1

# ---------------------------------------------------------------------------
echo "[5] revocation list is well-formed"
if command -v jq >/dev/null 2>&1; then
  LIST=policy/revocations.json
  schema="$(jq -r '.schema // empty' "$LIST" 2>/dev/null)"
  serial="$(jq -r '.serial // empty' "$LIST" 2>/dev/null)"
  if [ "$schema" != "ebpfsentinel.revocations/v1" ]; then
    bad "revocations.json schema is '$schema'"
  elif ! printf '%s' "$serial" | grep -qE '^[0-9]+$'; then
    bad "revocations.json has no numeric serial"
  else
    incomplete="$(jq -r '.revocations[] | select(
        (.kind | IN("image","binary") | not)
        or (.digest // "" | test("^sha256:[0-9a-f]{64}$") | not)
        or ((.reason // "") == "") or ((.advisory // "") == "")
      ) | .digest // "<no digest>"' "$LIST")"
    if [ -n "$incomplete" ]; then
      bad "incomplete revocation entries: $incomplete"
    else
      ok "revocations.json valid (serial $serial)"
    fi
  fi
else
  echo "  SKIP: jq not installed"
fi

# ---------------------------------------------------------------------------
echo "[6] scripts parse"
for f in policy/*.sh scripts/*.sh; do
  [ -f "$f" ] || continue
  if bash -n "$f" 2>/dev/null; then ok "$f"; else bad "$f does not parse"; fi
done
for f in scripts/*.py; do
  [ -f "$f" ] || continue
  if python3 -m py_compile "$f" 2>/dev/null; then ok "$f"; else bad "$f does not parse"; fi
done
rm -rf scripts/__pycache__

# The policy floor is only useful if it parses and still has a [require]
# section - an emptied baseline would let every workspace through.
if python3 -c "
import sys, tomllib
req = tomllib.load(open('configs/deny-baseline.toml','rb')).get('require', {})
sys.exit(0 if req.get('licenses_allow_superset') and 'sources_unknown_git' in req else 1)
" 2>/dev/null; then
  ok "configs/deny-baseline.toml defines a floor"
else
  bad "configs/deny-baseline.toml is missing or has an empty [require] floor"
fi

# ---------------------------------------------------------------------------
echo "[7] curated VEX statements are valid"
if ls vex/*.openvex.json >/dev/null 2>&1; then
  if python3 scripts/check-vex.py vex/*.openvex.json; then
    ok "VEX documents valid"
  else
    bad "invalid VEX document"
  fi
else
  echo "  SKIP: no curated VEX statements"
fi

# ---------------------------------------------------------------------------
echo "[8] release coordination manifests are valid"
# TEMPLATE.yaml is excluded: it is the thing you copy, not a declared release.
rel_manifests="$(ls releases/*.yaml 2>/dev/null | grep -v '/TEMPLATE\.yaml$' || true)"
if [ -n "$rel_manifests" ]; then
  # shellcheck disable=SC2086
  if python3 scripts/check-release-manifest.py $rel_manifests; then
    ok "release manifests valid"
  else
    bad "invalid release manifest"
  fi
else
  echo "  SKIP: no release manifests declared yet"
fi
# The portal vendors the index this writes, so a manifest or a committed
# checksum file it cannot read is a release no customer is shown.
if python3 scripts/emit-release-index.py > /dev/null; then
  ok "release index builds"
else
  bad "release index does not build"
fi
# The index sorts each component's notes into security, features and fixes,
# and refuses a heading it has no group for. Read the unreleased notes as if
# they were being declared now, so that heading fails this PR rather than the
# release that renames the section.
notes_tmp="$(mktemp -d)"
mkdir -p "$notes_tmp/releases" "$notes_tmp/changelogs"
for log in changelogs/*.md; do
  [ "$(basename "$log")" = "README.md" ] && continue
  sed 's/^## \[Unreleased\].*/## [2026.6.1] - 2026-06-30/' "$log" > "$notes_tmp/changelogs/$(basename "$log")"
done
cp releases/TEMPLATE.yaml "$notes_tmp/releases/2026.6.1.yaml"
if python3 scripts/emit-release-index.py --releases-dir "$notes_tmp/releases" --changelog-dir "$notes_tmp/changelogs" > /dev/null; then
  ok "unreleased notes sort into the index"
else
  bad "unreleased notes carry a heading the index cannot sort"
fi
rm -rf "$notes_tmp"
if [ -f releases/TEMPLATE.yaml ]; then
  # The template is what everyone copies; a broken one propagates.
  if python3 -c "import yaml,sys; yaml.safe_load(open('releases/TEMPLATE.yaml'))" 2>/dev/null; then
    ok "releases/TEMPLATE.yaml parses"
  else
    bad "releases/TEMPLATE.yaml does not parse"
  fi
fi

# ---------------------------------------------------------------------------
echo "[9] workflows and policies are valid YAML"
python3 - <<'PY'
import glob, sys, yaml
bad = []
files = sorted(set(glob.glob(".github/workflows/*.yml")
                   + glob.glob("policy/*.yaml")
                   + glob.glob(".github/*.yml")))
for f in files:
    try:
        # Manifests are multi-document (---), workflows are not; load_all covers both.
        list(yaml.safe_load_all(open(f)))
    except Exception as e:
        bad.append(f"{f}: {e}")
if bad:
    print("  FAIL:")
    for b in bad:
        print("   ", b)
    sys.exit(1)
print("  PASS: all YAML parses")
PY
[ $? -eq 0 ] || fail=1

# ---------------------------------------------------------------------------
echo "[10] shell inside workflows parses"
# A workflow can be flawless YAML and still hold a `run:` block that does not
# parse. Those only break at run time - which for the signing workflows means
# in the middle of a release, after the artifacts are already published.
python3 - <<'PY'
import glob, subprocess, sys, yaml
bad = total = 0
for path in sorted(glob.glob(".github/workflows/*.yml")):
    doc = yaml.safe_load(open(path))
    for job_name, job in (doc.get("jobs") or {}).items():
        for i, step in enumerate(job.get("steps") or []):
            script = step.get("run")
            if not script:
                continue
            total += 1
            # GitHub runs `bash -e {0}`; `bash -n` is the parse-only equivalent.
            r = subprocess.run(["bash", "-n"], input=script,
                               capture_output=True, text=True)
            if r.returncode != 0:
                bad += 1
                print(f"  FAIL: {path}::{job_name}::{step.get('name', f'step{i}')}")
                print("   ", r.stderr.strip())
if bad:
    sys.exit(1)
print(f"  PASS: {total} run: blocks parse")
PY
[ $? -eq 0 ] || fail=1

echo "[11] no typographic dash in tracked text"
python3 <<'DASHPY' || fail=1
import re, subprocess, sys

# The four dashes a word processor or a paste from a web page introduces. The
# rule across every repository here is a plain hyphen, in code, comments, docs,
# workflow text and anything a reader ever sees. It is enforced rather than
# asked for because it arrives one character at a time: this repository had
# accumulated 224 of them across 36 files before anybody counted, and the
# repositories that do have a check for it measure zero.
#
# The class is built from code points rather than written out, so this guard is
# not its own first failure and nothing here rests on an escape surviving an
# edit.
DASHES = re.compile("[" + "".join(chr(c) for c in (0x2012, 0x2013, 0x2014, 0x2015)) + "]")

# Byte formats a text rule cannot speak about, and in which these same bytes
# turn up by chance.
BINARY = (
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2", ".ttf",
    ".otf", ".mp4", ".webm", ".wav", ".zip", ".gz", ".tar", ".bin", ".onnx",
)

files = [
    rel
    for rel in subprocess.run(
        ["git", "ls-files", "-z"], capture_output=True, text=True, check=True
    ).stdout.split("\0")
    if rel
]

bad = 0
for rel in files:
    if rel.lower().endswith(BINARY):
        continue
    try:
        with open(rel, encoding="utf-8") as fh:
            lines = fh.readlines()
    except (OSError, UnicodeDecodeError):
        continue
    for n, line in enumerate(lines, 1):
        if DASHES.search(line):
            bad += 1
            print(f"  FAIL: {rel}:{n} carries a typographic dash, use a plain hyphen")
            print(f"        {line.strip()[:120]}")

if bad:
    sys.exit(1)
print(f"  PASS: {len(files)} tracked files carry no typographic dash")
DASHPY
[ $? -eq 0 ] || fail=1

# ---------------------------------------------------------------------------
# The container deployment a release ships is held to its shape by
# check-container-assets.sh, which only ever runs inside a release build. Prove
# here, on every push, that the check still accepts a good directory and still
# refuses each way a bad one can reach a reader.
echo "[12] the container asset check accepts a good deployment and refuses bad ones"
cat_check="scripts/check-container-assets.sh"
work="$(mktemp -d)"
printf '{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}\n' > "${work}/reference.json"
write_good() {
  rm -rf "${work}/d"
  mkdir -p "${work}/d"
  cp "${work}/reference.json" "${work}/d/ebpfsentinel-agent.json"
  cat > "${work}/d/compose.yaml" <<'YAML'
services:
  warden:
    image: ghcr.io/ebpfsentinel/ebpfsentinel-warden:9.9.9
  agent:
    image: ghcr.io/ebpfsentinel/ebpfsentinel:9.9.9
    security_opt:
      - seccomp=./ebpfsentinel-agent.json
    volumes:
      - ./ebpfsentinel.yaml:/etc/ebpfsentinel/config.yaml
YAML
  touch "${work}/d/ebpfsentinel.yaml"
}
expect_refused() {
  if bash "$cat_check" "${work}/d" "${work}/reference.json" 9.9.9 >/dev/null 2>&1; then
    bad "check-container-assets.sh accepted $1"
  else
    ok "refuses $1"
  fi
}
write_good
if bash "$cat_check" "${work}/d" "${work}/reference.json" 9.9.9 >/dev/null 2>&1; then
  ok "accepts a stamped compose.yaml beside the reference profile"
else
  bad "check-container-assets.sh refused a good deployment:"
  bash "$cat_check" "${work}/d" "${work}/reference.json" 9.9.9 2>&1 | sed 's/^/    /'
fi
write_good; sed -i 's|^  agent:|  agent:\n    build: .|' "${work}/d/compose.yaml"
expect_refused "a build context"
write_good; sed -i 's|- ./ebpfsentinel.yaml:|- ../ebpfsentinel.yaml:|' "${work}/d/compose.yaml"
expect_refused "a path outside the directory"
write_good; sed -i 's|seccomp=./ebpfsentinel-agent.json|seccomp=./dist/seccomp/ebpfsentinel-agent.json|' "${work}/d/compose.yaml"
expect_refused "a profile path other than ./ebpfsentinel-agent.json"
write_good; sed -i 's|:9\.9\.9$|:0.0.0-dev|' "${work}/d/compose.yaml"
expect_refused "the unstamped 0.0.0-dev tag"
write_good; sed -i 's|ghcr.io/ebpfsentinel/ebpfsentinel:9.9.9|docker.io/library/busybox:9.9.9|' "${work}/d/compose.yaml"
expect_refused "an image outside the release"
write_good; printf ' ' >> "${work}/d/ebpfsentinel-agent.json"
expect_refused "a profile differing from the reference by one byte"
write_good; rm "${work}/d/ebpfsentinel-agent.json"
expect_refused "a missing profile"
write_good; rm "${work}/d/compose.yaml"
expect_refused "a missing compose.yaml"
write_good; rm "${work}/d/ebpfsentinel-agent.json"; ln -s ../reference.json "${work}/d/ebpfsentinel-agent.json"
expect_refused "a symlinked profile"
rm -rf "$work"

# ---------------------------------------------------------------------------
echo "[13] kernel program loaders are signed once per release, with a key that dies with the run"
# One build signs for both editions, with a key made in that job and shredded
# whatever happened; every other build downloads its artifact. The
# measurements record the certificate's digest and refuse the committed test
# certificate. A drift in any of these ships loaders signed by a key that
# outlived its release, or two certificates for one release.
python3 - <<'PY'
import glob, sys, yaml
problems = []
def load(path):
    return yaml.safe_load(open(path))
ebpf = load(".github/workflows/build-ebpf.yml")
steps = ebpf["jobs"]["build-ebpf"]["steps"]
sign = [s for s in steps if "cargo xtask ebpf-build" in str(s.get("run", ""))]
if len(sign) != 1:
    problems.append("build-ebpf.yml: expected exactly one step running `cargo xtask ebpf-build`")
else:
    env = sign[0].get("env", {})
    if str(env.get("EBPFSENTINEL_RELEASE_BUILD", "")) in ("", "0"):
        problems.append("build-ebpf.yml: the signing step does not set EBPFSENTINEL_RELEASE_BUILD")
    for var in ("EBPFSENTINEL_LOADER_SIGNING_KEY", "EBPFSENTINEL_LOADER_SIGNING_CERT"):
        if var not in env:
            problems.append(f"build-ebpf.yml: the signing step does not set {var}")
destroy = [s for s in steps if "shred" in str(s.get("run", ""))]
if not destroy or str(destroy[0].get("if", "")).strip() != "always()":
    problems.append("build-ebpf.yml: no `if: always()` step shreds the signing key")
make = [s for s in steps if "openssl req" in str(s.get("run", ""))]
if not make or "RUNNER_TEMP" not in str(make[0].get("run", "")):
    problems.append("build-ebpf.yml: the signing key is not made under RUNNER_TEMP")
for f in sorted(glob.glob(".github/workflows/*.yml")):
    if f.endswith("/build-ebpf.yml"):
        continue
    if "cargo xtask ebpf-build" in open(f).read():
        problems.append(f"{f}: builds eBPF itself; only build-ebpf.yml signs loaders")
ent = open(".github/workflows/build-enterprise.yml").read()
if "ebpf-out=signed-ebpf" not in ent:
    problems.append("build-enterprise.yml: the enterprise agent does not take the signed objects as its `ebpf-out` context")
if "loader-cert=signed-ebpf" not in ent:
    problems.append("build-enterprise.yml: the enterprise warden does not take the release certificate as its `loader-cert` context")
cut = load(".github/workflows/cut-release.yml")["jobs"]
for job in ("ebpfsentinel", "enterprise"):
    needs = cut[job].get("needs", [])
    if "ebpf" not in needs:
        problems.append(f"cut-release.yml: job {job} does not need the one signed eBPF build")
meas = open(".github/workflows/issue-measurements.yml").read()
test_digest = "f93340d803570e80340806d2ad0dc9dc25f90b8c1a3d0584f58e82d1bc1a78aa"
if test_digest not in meas:
    problems.append("issue-measurements.yml: does not refuse the committed test certificate")
if "loader_certificate_sha256" not in meas:
    problems.append("issue-measurements.yml: does not record the loader certificate digest")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: one signed build, key shredded, enterprise reuses it, measurements record the certificate")
PY
[ $? -eq 0 ] || fail=1

# ---------------------------------------------------------------------------
echo "[14] the anchor names nothing we run only for ourselves"
# A customer verifying a release must not learn our internal systems exist.
# The words are built from parts so this check does not find itself.
python3 - <<'PY2'
import re, subprocess, sys
words = ["private" + "-release", "private" + r"\s+anchor", "private" + r"\s+trust\s+anchor"]
pattern = re.compile("|".join(words), re.I)
files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True).stdout.split("\0")
problems = []
for rel in filter(None, files):
    try:
        text = open(rel, encoding="utf-8").read()
    except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
        continue
    for n, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            problems.append(f"{rel}:{n} names a system customers never run")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: no tracked file names our own release system")
PY2
[ $? -eq 0 ] || fail=1

echo "[15] every gh release create says whether it is latest"
python3 - <<'PY3'
import glob, re, sys, yaml

# GitHub marks the newest release latest unless told otherwise, and
# `releases/latest/download/` must keep serving the product release. A
# create that leaves it implicit lets a measurements or revocation release
# take the pointer, so every one carries `--latest` or `--latest=<bool>`.
LATEST = re.compile(r"(?<!\S)--latest(=(true|false))?(?!\S)")

def commands(script):
    """Logical command lines, backslash continuations joined."""
    return re.sub(r"\\\n", " ", script).splitlines()

def offenders(source, script):
    return [f"{source}: {line.strip()[:120]}"
            for line in commands(script)
            if re.search(r"\bgh\s+release\s+create\b", line) and not LATEST.search(line)]

sample = 'gh release create "$TAG" pub/* \\\n  --title t \\\n  --notes n\n'
if not offenders("sample", sample) or offenders("sample", sample.replace("--title t", "--latest=false --title t")):
    print("  FAIL: the latest-flag check does not tell an implicit create from an explicit one")
    sys.exit(1)

found = total = 0
problems = []
for path in sorted(glob.glob(".github/workflows/*.yml")):
    doc = yaml.safe_load(open(path)) or {}
    for job_name, job in (doc.get("jobs") or {}).items():
        for i, step in enumerate(job.get("steps") or []):
            script = step.get("run") or ""
            total += len(re.findall(r"\bgh\s+release\s+create\b", script))
            problems += offenders(f"{path}::{job_name}::{step.get('name', f'step{i}')}", script)
for path in sorted(glob.glob("scripts/*.sh") + glob.glob("policy/*.sh")):
    if path == "scripts/guard.sh":
        continue
    script = open(path).read()
    total += len(re.findall(r"\bgh\s+release\s+create\b", script))
    problems += offenders(path, script)
if problems:
    for p in problems:
        print("  FAIL: gh release create without an explicit --latest flag in", p)
    sys.exit(1)
print(f"  PASS: {total} gh release create call(s), each with an explicit --latest flag")
PY3
[ $? -eq 0 ] || fail=1

echo "[16] every secret, variable and environment a workflow reads is in the prerequisites table"
python3 - <<'PY4'
import glob, os, re, sys, yaml

# A release owner configures the repository from one table in
# docs/RELEASES.md. A name a workflow reads and the table omits is a run that
# fails on the day it matters; a name the table lists and nothing reads is a
# secret kept alive for no one. The table's "Read by" column is checked too,
# so it cannot keep naming a workflow that stopped reading the value.
TABLE_DOC = "docs/RELEASES.md"
KINDS = {"secret": "secret", "environment secret": "secret",
         "variable": "variable", "environment": "environment"}
EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
REF = re.compile(r"\b(secrets|vars)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\])")

def reads(text, doc):
    found = set()
    for expr in EXPR.findall(text):
        for scope, dotted, indexed in REF.findall(expr):
            name = dotted or indexed
            if scope == "secrets" and name == "GITHUB_TOKEN":
                continue
            found.add(("secret" if scope == "secrets" else "variable", name))
    for job in ((doc or {}).get("jobs") or {}).values():
        env = (job or {}).get("environment")
        if isinstance(env, dict):
            env = env.get("name")
        if env:
            found.add(("environment", str(env)))
    return found

def table(text):
    section = text.split("## One-time prerequisites", 1)
    if len(section) < 2:
        return None
    body = section[1].split("\n## ", 1)[0]
    rows = {}
    for line in body.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5 or not line.lstrip().startswith("|"):
            continue
        name = re.fullmatch(r"`([A-Za-z0-9_-]+)`", cells[0])
        kind = KINDS.get(re.sub(r"\s*\(.*\)$", "", cells[1]))
        if not name or not kind:
            continue
        rows[(kind, name.group(1))] = set(re.findall(r"`([A-Za-z0-9_.-]+\.yml)`", cells[2]))
    return rows

sample = 'env:\n  A: ${{ secrets.ONE }}\n  B: ${{ vars[\'TWO\'] }}\n  C: ${{ secrets.GITHUB_TOKEN }}\n'
if reads(sample, {"jobs": {"j": {"environment": {"name": "three"}}}}) != {
        ("secret", "ONE"), ("variable", "TWO"), ("environment", "three")}:
    print("  FAIL: the reader does not find secrets, variables and environments in a sample workflow")
    sys.exit(1)

used = {}
for path in sorted(glob.glob(".github/workflows/*.yml")):
    text = open(path).read()
    for key in reads(text, yaml.safe_load(text)):
        used.setdefault(key, set()).add(os.path.basename(path))

listed = table(open(TABLE_DOC).read())
if not listed:
    print(f"  FAIL: no prerequisites table found in {TABLE_DOC}")
    sys.exit(1)

problems = []
for key in sorted(set(used) - set(listed)):
    problems.append(f"{key[0]} {key[1]} is read by {', '.join(sorted(used[key]))} and not in the table")
for key in sorted(set(listed) - set(used)):
    problems.append(f"{key[0]} {key[1]} is in the table and no workflow reads it")
for key in sorted(set(used) & set(listed)):
    if used[key] != listed[key]:
        problems.append(f"{key[0]} {key[1]}: table says read by {sorted(listed[key])}, workflows read it in {sorted(used[key])}")
if problems:
    for p in problems:
        print(f"  FAIL: {p} ({TABLE_DOC})")
    sys.exit(1)
print(f"  PASS: {len(used)} secret(s), variable(s) and environment(s), each listed with the workflows that read it")
PY4
[ $? -eq 0 ] || fail=1

echo "[17] release notes never ask for the AppArmor user-namespace restriction"
python3 - <<'PY5'
import glob, re, sys

# The agent self-unshares a user namespace; with the restriction on (=1) it
# cannot, so the only value a release note may present is 0.
WRONG = re.compile(r"apparmor_restrict_unprivileged_userns\s*=\s*1\b")
if not WRONG.search("requires kernel.apparmor_restrict_unprivileged_userns = 1") or WRONG.search(
        "requires kernel.apparmor_restrict_unprivileged_userns=0"):
    print("  FAIL: the sysctl check does not tell 1 from 0")
    sys.exit(1)
problems = []
for path in sorted(glob.glob("releases/*.yaml") + glob.glob("changelogs/*.md") + glob.glob("docs/*.md")):
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        if WRONG.search(line):
            problems.append(f"{path}:{n} presents kernel.apparmor_restrict_unprivileged_userns=1, "
                            "which stops the agent's user namespace; the requirement is 0 "
                            "or the shipped AppArmor profile")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: no release note asks for the restriction the agent cannot run under")
PY5
[ $? -eq 0 ] || fail=1

echo "[18] every released image is claimed by every admission rule, by tag and by digest"
if python3 scripts/audit-admission.py; then
  ok "admission rules claim every reference form of every released image"
else
  bad "an admission rule lets a reference form of a released image through unverified"
fi

echo "[19] the enterprise images, FIPS edition included, are signed only once their executables match the tarball"
python3 - <<'PY6'
import sys, yaml
jobs = yaml.safe_load(open(".github/workflows/build-enterprise.yml"))["jobs"]
problems = []
compare = jobs.get("compare-image-binaries")
if not compare:
    problems.append("build-enterprise.yml has no compare-image-binaries job")
else:
    script = "\n".join(str(s.get("run", "")) for s in compare.get("steps") or [])
    for binary in ("ebpfsentinel-enterprise-agent", "ebpfsentinel-license", "enterprise-warden", "ebpfsentinel-pkcs11-bridge"):
        if f" {binary}" not in script:
            problems.append(f"compare-image-binaries does not compare {binary}")
    if set((compare.get("strategy") or {}).get("matrix", {}).get("arch") or []) != {"amd64", "arm64"}:
        problems.append("compare-image-binaries does not run for both architectures")
    if set((compare.get("strategy") or {}).get("matrix", {}).get("flavor") or []) != {"standard", "fips"}:
        problems.append("compare-image-binaries does not run for both editions (standard, fips)")
    if "build-release" not in (compare.get("needs") or []):
        problems.append("compare-image-binaries does not wait for the tarballs")
build = jobs.get("build-release") or {}
if set((build.get("strategy") or {}).get("matrix", {}).get("flavor") or []) != {"standard", "fips"}:
    problems.append("build-release does not cut both editions (standard, fips)")
for job in ("sign", "sign-warden", "sign-pkcs11-bridge", "sign-fips"):
    if "compare-image-binaries" not in (jobs.get(job, {}).get("needs") or []):
        problems.append(f"job {job} signs an image without waiting for compare-image-binaries")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: four executables compared per edition and architecture before any image is signed")
PY6
[ $? -eq 0 ] || fail=1

echo "[20] every call here names only what its reusable workflow declares (counted with the product repos in surfaces.yml)"
if python3 scripts/audit-workflow-inputs.py --interface-only; then
  ok "every name a caller here passes is declared, and every required one passed"
else
  bad "a reusable workflow's interface and its callers disagree"
fi

echo "[21] every build that compiles a licence key in holds it to the key policy/keys publishes"
# The enterprise agent, the dashboard and the operator embed the licence pairs
# they trust. A release that ships one trusting a pair the ceremony did not
# publish refuses every licence the issuer signs, so each build runs the check
# before it compiles, and the check itself is exercised on fixtures here.
if bash scripts/test-check-embedded-licence-keys.sh; then
  ok "the check refuses a foreign key id and accepts the published one"
else
  bad "scripts/check-embedded-licence-keys.sh does not behave as its fixtures expect"
fi
python3 - <<'PY7'
import sys, yaml
# workflow -> jobs that compile a licence anchor from the checked-out tree
EXPECTED = {
    "build-enterprise.yml": ("build-release", "build-images"),
    "build-dashboard.yml": ("build-and-push",),
    "build-operator.yml": ("build-and-push",),
}
CALL = "scripts/check-embedded-licence-keys.sh release/policy/keys src"
problems = []
for workflow, names in EXPECTED.items():
    jobs = yaml.safe_load(open(f".github/workflows/{workflow}"))["jobs"]
    for name in names:
        steps = (jobs.get(name) or {}).get("steps") or []
        runs = [str(s.get("run", "")) for s in steps]
        at = next((i for i, r in enumerate(runs) if CALL in r), None)
        if at is None:
            problems.append(f"{workflow} job {name} compiles licence keys without checking them against policy/keys")
            continue
        build = next((i for i, s in enumerate(steps)
                      if "docker/build-push-action" in str(s.get("uses", ""))
                      or "docker buildx build" in str(s.get("run", ""))
                      or "cargo build" in str(s.get("run", ""))), None)
        if build is not None and build < at:
            problems.append(f"{workflow} job {name} builds before it checks the licence keys")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: enterprise, dashboard and operator builds check their licence keys before building")
PY7
[ $? -eq 0 ] || fail=1

echo "[22] cut-release verifies every signature with policy/verify.sh before the release exists"
# A release published unverified is found wrong only once it is latest, by
# every customer at once. The publish job runs the customer's own command on
# each checksum file and image before `gh release create` or `--draft=false`.
python3 - <<'PY8'
import sys, yaml
steps = yaml.safe_load(open(".github/workflows/cut-release.yml"))["jobs"]["publish"]["steps"]
runs = [str(s.get("run", "")) for s in steps]
def first(needle):
    return next((i for i, r in enumerate(runs) if needle in r), None)
problems = []
sums, image = first("policy/verify.sh sums"), first("policy/verify.sh image")
publish = first("gh release create")
if sums is None:
    problems.append("the publish job never runs policy/verify.sh sums")
if image is None:
    problems.append("the publish job never runs policy/verify.sh image")
if publish is None:
    problems.append("the publish job has no gh release create step")
elif any(v is not None and v > publish for v in (sums, image)):
    problems.append("policy/verify.sh runs after the release is created")
if not any("sigstore/cosign-installer" in str(s.get("uses", "")) for s in steps[: publish or 0]):
    problems.append("the publish job does not install cosign before it verifies")
if sums is not None and "sha256sum --strict -c" not in runs[sums]:
    problems.append("the checksum files are verified but the files they list are not checked")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: checksum files, the files they list and every image verified before publishing")
PY8
[ $? -eq 0 ] || fail=1

echo "[23] the release-signing environment admits exactly the refs sign-blob.yml signs from"
python3 - <<'PY9'
import re, sys
problems = []
blob = open(".github/workflows/sign-blob.yml").read()
refs = set(re.findall(r'"\$CALLER_REF" != "(refs/[^"]+)"', blob))
if refs != {"refs/heads/main"}:
    problems.append(f"sign-blob.yml no longer refuses every caller ref but refs/heads/main (found {sorted(refs)}); update the two pages below with it")
hardening = open("docs/REPO-HARDENING.md").read()
section = hardening.split("Create an Environment named `release-signing`", 1)[-1].split("\n## ", 1)[0]
rule = re.search(r"\*\*Deployment branches and tags\*\*: ([^.\n]*)", section)
if not rule or not rule.group(1).startswith("`main` only"):
    problems.append("docs/REPO-HARDENING.md does not restrict the release-signing environment to `main` only, yet sign-blob.yml signs from nothing else")
row = next((l for l in open("docs/RELEASES.md") if l.startswith("| `release-signing` | environment")), "")
if "from `main` only" not in row or re.search(r"\bv\*|tag", row.split("so a run from a tag", 1)[0]):
    problems.append("docs/RELEASES.md does not say the release-signing environment releases its keys from `main` only")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: release-signing is main only in both pages, as sign-blob.yml requires")
PY9
[ $? -eq 0 ] || fail=1

echo "[24] the content cutter, the offset builder and their refusals still work"
selftest="$(mktemp)"
if python3 scripts/cut-content-bundle.py --self-test > "$selftest" 2>&1; then
  ok "cut-content-bundle.py self-test"
else
  bad "cut-content-bundle.py self-test:"
  sed 's/^/    /' "$selftest"
fi
rm -f "$selftest"
if python3 scripts/cut-content-bundle.py --check > /dev/null 2>&1; then
  ok "the content tree is cuttable"
else
  bad "the content tree would not cut:"
  python3 scripts/cut-content-bundle.py --check 2>&1 | sed 's/^/    /'
fi
selftest="$(mktemp)"
if python3 scripts/build-tls-offsets.py --self-test > "$selftest" 2>&1; then
  ok "build-tls-offsets.py self-test"
else
  bad "build-tls-offsets.py self-test:"
  sed 's/^/    /' "$selftest"
fi
rm -f "$selftest"
if python3 scripts/build-tls-offsets.py --check > /dev/null 2>&1; then
  ok "the TLS offset image list is valid"
else
  bad "the TLS offset image list is refused:"
  python3 scripts/build-tls-offsets.py --check 2>&1 | sed 's/^/    /'
fi
if [ -f content/published/content-manifest.json ]; then
  if python3 -c "import json,sys; d=json.load(open('content/published/content-manifest.json')); sys.exit(0 if d.get('schema')=='ebpfsentinel.content/v1' and d.get('bundle_version',0)>0 else 1)"; then
    ok "the published manifest records a bundle"
  else
    bad "content/published/content-manifest.json is not a published manifest"
  fi
else
  echo "  SKIP: no bundle published yet"
fi

echo "[25] content is signed only on its own tag, in its own environment, and verified as a reader would"
# Both halves of a content bundle's signature are required, and "required" is
# only true if something fails when one is absent. The identity a reader pins
# is the publisher on the tag `content-v<N>` naming the bundle, so the
# publisher must refuse every other ref before a key is released, take its
# keys from `content-signing` and nowhere else, verify what it signed with the
# command policy/verify.sh gives a reader, and refuse to package a half
# missing. The environment's tag rule is written in two pages, both checked.
python3 - <<'PY10'
import re, sys, yaml
problems = []
path = ".github/workflows/publish-content.yml"
text = open(path).read()
jobs = (yaml.safe_load(text) or {}).get("jobs") or {}
keyed = [name for name, job in jobs.items() if "CONTENT_SIGNING_KEY" in yaml.safe_dump(job)]
for name in keyed:
    job = jobs[name]
    env = job.get("environment")
    env = env.get("name") if isinstance(env, dict) else env
    if env != "content-signing":
        problems.append(f"{path}::{name} reads the content pair outside the content-signing environment")
    steps = job.get("steps") or []
    first = (steps[0].get("run") or "") if steps else ""
    if '"$GITHUB_REF" != "refs/tags/content-v${VERSION}"' not in first:
        problems.append(f"{path}::{name} does not refuse, as its first step, every ref but refs/tags/content-v<bundle version>")
    runs = "\n".join(s.get("run") or "" for s in steps)
    if "./policy/verify.sh content bundle" not in runs:
        problems.append(f"{path}::{name} signs a keyless bundle and never verifies it with policy/verify.sh content")
    for half in ("content-manifest.sig", "content-manifest.cosign.bundle"):
        if half not in runs:
            problems.append(f"{path}::{name} packages without ever naming {half}")
if not keyed:
    problems.append(f"{path} no longer reads the content pair; update this check with it")
for other in ("issue-measurements.yml", "issue-revocations.yml", "sign-blob.yml", "sign-image.yml"):
    if "CONTENT_SIGNING_KEY" in open(f".github/workflows/{other}").read():
        problems.append(f"{other} reads the content pair, which signs content manifests and nothing else")
verify = open("policy/verify.sh").read()
if "publish-content.yml@refs/tags/content-v${version}" not in verify:
    problems.append("policy/verify.sh does not pin the publisher on the bundle's own content-v<N> tag")
hardening = open("docs/REPO-HARDENING.md").read()
section = hardening.split("Create an Environment named `content-signing`", 1)
rule = re.search(r"\*\*Deployment branches and tags\*\*: ([^.\n]*)", section[1].split("\n## ", 1)[0]) if len(section) > 1 else None
if not rule or not rule.group(1).startswith("tags matching `content-v*` only"):
    problems.append("docs/REPO-HARDENING.md does not restrict the content-signing environment to `content-v*` tags only")
row = next((l for l in open("docs/RELEASES.md") if l.startswith("| `content-signing` | environment")), "")
if "`content-v*` tags only" not in row:
    problems.append("docs/RELEASES.md does not say the content-signing environment releases its keys to `content-v*` tags only")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: the content pair is released only to a content-v<N> run that verifies both halves as a reader does")
PY10
[ $? -eq 0 ] || fail=1

echo "[26] every image customers run is built for amd64 and arm64"
# The agent is supported on x86_64 and aarch64 nodes, and an estate that runs
# it on arm64 runs the operator, the dashboard and the enterprise agent there
# too. An image built for one architecture leaves the other with a pod that
# never starts, so each job building one names both, through its matrix or
# its platforms, and a job assembling the index from per-architecture tags
# names both tags.
python3 - <<'PY11'
import sys, yaml
# workflow -> (jobs building the image, job assembling the multi-arch index or None)
EXPECTED = {
    "build-ebpfsentinel.yml": (("build-images",), "create-manifest"),
    "build-enterprise.yml": (("build-images",), "create-manifest"),
    "build-operator.yml": (("build-and-push",), "create-manifest"),
    "build-dashboard.yml": (("build-and-push",), None),
}
WANTED = {"linux/amd64", "linux/arm64"}
problems = []
for workflow, (builders, index) in EXPECTED.items():
    jobs = yaml.safe_load(open(f".github/workflows/{workflow}"))["jobs"]
    for name in builders:
        job = jobs.get(name)
        if not job:
            problems.append(f"{workflow} has no job {name}; update this check with it")
            continue
        matrix = (job.get("strategy") or {}).get("matrix") or {}
        from_matrix = set(matrix.get("platform") or []) | {
            i.get("platform") for i in matrix.get("include") or [] if i.get("platform")
        }
        named = set()
        for step in job.get("steps") or []:
            if "docker/build-push-action" not in str(step.get("uses", "")):
                continue
            platforms = str((step.get("with") or {}).get("platforms") or "")
            if "matrix.platform" in platforms:
                named |= from_matrix
            else:
                named |= {p.strip() for p in platforms.split(",") if p.strip()}
        missing = WANTED - named
        if missing:
            problems.append(f"{workflow} job {name} builds no image for {', '.join(sorted(missing))}")
    if index:
        runs = "\n".join(str(s.get("run", "")) for s in (jobs.get(index) or {}).get("steps") or [])
        if "imagetools create" not in runs:
            problems.append(f"{workflow} job {index} no longer assembles the multi-arch index; update this check with it")
        for arch in ("amd64", "arm64"):
            if f"}}-{arch}\"" not in runs:
                problems.append(f"{workflow} job {index} leaves the {arch} image out of the index")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: agent, enterprise, operator and dashboard images are built and indexed for amd64 and arm64")
PY11
[ $? -eq 0 ] || fail=1

echo "[27] each artefact kind is verified against the one workflow that signs it"
# An image or a chart is signed by sign-image.yml, a blob or a checksum file by
# sign-blob.yml. A verifier accepting either for both would let a signature made
# for one kind of artefact pass as the other, so every verifier here names one.
# Kyverno reads the per-rule failureAction from 1.13; a spec-level
# validationFailureAction is the deprecated form and is refused.
python3 - <<'PY12'
import re, sys, yaml
problems = []
for path in ("policy/verify.sh", "policy/acceptance-tamper-test.sh", "policy/cosign-public.md"):
    if re.search(r"sign-image\|sign-blob|sign-blob\|sign-image|\{sign-image,sign-blob\}", open(path).read()):
        problems.append(f"{path} accepts either signing workflow for an artefact")
verify = open("policy/verify.sh").read()
def branch(label):
    m = re.search(r"^  " + re.escape(label) + r"\)\n(.*?)^    ;;", verify, re.S | re.M)
    return m.group(1) if m else ""
for label, wanted in (("image", "signing_identity sign-image"), ("blob | sums", "signing_identity sign-blob")):
    body = branch(label)
    if not body:
        problems.append(f"policy/verify.sh has no `{label})` subcommand; update this check with it")
    elif wanted not in body:
        problems.append(f"policy/verify.sh `{label})` does not pin {wanted.split()[-1]}.yml")
for path in ("policy/kyverno-verify-images.yaml", "policy/kyverno-verify-attestations.yaml"):
    doc = yaml.safe_load(open(path))
    if "validationFailureAction" in (doc.get("spec") or {}):
        problems.append(f"{path} sets the deprecated spec-level validationFailureAction")
    for rule in doc["spec"]["rules"]:
        for entry in rule.get("verifyImages") or []:
            if entry.get("failureAction") != "Enforce":
                problems.append(f"{path} rule {rule['name']} does not enforce: failureAction is {entry.get('failureAction')!r}")
gen = open("policy/gen-revocation-policy.sh").read()
if "validationFailureAction" in gen or "failureAction: Enforce" not in gen:
    problems.append("policy/gen-revocation-policy.sh does not write a per-rule failureAction: Enforce")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print("  PASS: images verify against sign-image.yml, blobs against sign-blob.yml, every admission rule enforces")
PY12
[ $? -eq 0 ] || fail=1

echo "[28] the measurements asset table in docs/RELEASES.md names every file the release attaches"
# A reader of an air-gapped site decides what to carry across from that table.
# Every file the staging step copies into the signed set must have a row.
python3 - <<'PY13'
import fnmatch, re, sys, yaml
jobs = yaml.safe_load(open(".github/workflows/issue-measurements.yml"))["jobs"]
step = next((s for s in jobs["issue"]["steps"] if s.get("name") == "Bundle manifest for signing"), None)
problems = []
if step is None:
    print("  FAIL: issue-measurements.yml has no 'Bundle manifest for signing' step; update this check with it")
    sys.exit(1)
run = step["run"]
staged = set()
for line in run.replace("\\\n", " ").splitlines():
    line = line.strip()
    if line.startswith("cp ") and line.rstrip().endswith("out/"):
        for word in line.split()[1:-1]:
            staged.add(word.rsplit("/", 1)[-1].replace('"', "").replace("${REL}", "<version>"))
    if line.startswith("tar czf"):
        staged.add(line.split()[2].replace('"', "").rsplit("/", 1)[-1].replace("${REL}", "<version>"))
loop = re.search(r"for key in (.*?); do", run.replace("\\\n", " "), re.S)
if loop:
    staged |= set(loop.group(1).split())
staged.discard("$MANIFEST")
if "$MANIFEST" in run and 'out/release-${REL}.yaml' in run:
    staged.add("release-<version>.yaml")
doc = open("docs/RELEASES.md").read()
section = doc.split("5. **Issue the measurements.**", 1)
rows = re.findall(r"^   \| `([^`]+)` \|", section[1].split("\n6. ", 1)[0], re.M) if len(section) > 1 else []
if not rows:
    problems.append("docs/RELEASES.md step 5 has no asset table; update this check with it")
def expand(pattern):
    m = re.search(r"\{([^}]*)\}", pattern)
    if not m:
        return [pattern]
    return [x for alt in m.group(1).split(",") for x in expand(pattern[: m.start()] + alt + pattern[m.end():])]
globs = [g for r in rows for g in expand(r)]
for name in sorted(staged):
    if not name or name.startswith("$"):
        continue
    if not any(fnmatch.fnmatchcase(name, g) for g in globs):
        problems.append(f"issue-measurements attaches {name}, which the docs/RELEASES.md table does not name")
if len(staged) < 8:
    problems.append(f"read only {len(staged)} staged files from issue-measurements.yml; update this check with it")
if problems:
    for p in problems:
        print("  FAIL:", p)
    sys.exit(1)
print(f"  PASS: the {len(staged)} files the measurements release attaches are each named in docs/RELEASES.md")
PY13
[ $? -eq 0 ] || fail=1

echo
if [ "$fail" -eq 0 ]; then
  echo "guard: OK"
else
  echo "guard: FAILED"
fi
exit "$fail"
