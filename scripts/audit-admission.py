#!/usr/bin/env python3
"""Every image a release ships is claimed by every admission rule, by tag and by digest.

Surfaces: one per (image, reference form, rule). The images are read off the
release manifests (`releases/*.yaml`, TEMPLATE included), the rules off the
admission policies this repository publishes:

- every `verifyImages[]` entry of every Kyverno ClusterPolicy under policy/,
  matched the way Kyverno matches: against the reference rendered as
  `<repo>@<digest>` when a digest is present, `<repo>:<tag>` otherwise, a bare
  name taking `latest`, `*` standing for any run of characters;
- every `images[].glob` of the Sigstore ClusterImagePolicy, where `**` crosses
  a `/` and `*` does not.

A reference form a rule does not claim is a pod the policy lets through
unverified, while the cluster reports the policy as enforced. Customers are
told to deploy by digest, so the digest form is the one that matters most.

Manifest: policy/admission-coverage.toml, `gap_ceiling` plus one table per
surface the scan does not cover (`reason` or `gap`). A line for a covered or a
vanished surface is stale and fails.

Output: problems on stderr, one summary line last on stdout:
  release/admission: N surfaces, a by scan, 0 by suite, c by reason, d gaps (ceiling e)
"""

import glob
import pathlib
import re
import sys
import tomllib

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "policy" / "admission-coverage.toml"
FLOOR_IMAGES = 6
FLOOR_RULES = 4

DIGEST = "sha256:" + "0" * 64
FORMS = {
    "bare": lambda repo: f"{repo}:latest",
    "tag": lambda repo: f"{repo}:2026.6.1",
    "digest": lambda repo: f"{repo}@{DIGEST}",
    "tag+digest": lambda repo: f"{repo}@{DIGEST}",
}


def kyverno_match(reference, pattern):
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, reference) is not None


def sigstore_match(reference, pattern):
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.fullmatch("".join(out), reference) is not None


def self_test():
    """The matcher tells the digest hole from its fix, or the gate means nothing."""
    old = ["ghcr.io/x/a", "ghcr.io/x/a:*", "ghcr.io/x/a-*"]
    digest = FORMS["digest"]("ghcr.io/x/a")
    if any(kyverno_match(digest, p) for p in old):
        return "the Kyverno matcher claims a digest reference with tag-only patterns"
    if not kyverno_match(digest, "ghcr.io/x/a@*"):
        return "the Kyverno matcher misses a digest reference under `@*`"
    if not kyverno_match(FORMS["tag"]("ghcr.io/x/a-b"), "ghcr.io/x/a-*"):
        return "the Kyverno matcher misses a suffixed name under `-*`"
    if sigstore_match("ghcr.io/x/a/b:1", "ghcr.io/x/*:1") or not sigstore_match(
        digest, "ghcr.io/x/a**"
    ):
        return "the Sigstore glob matcher does not treat `*` and `**` apart"
    return None


def images():
    found = {}
    for path in sorted(glob.glob(str(ROOT / "releases" / "*.yaml"))):
        doc = yaml.safe_load(open(path)) or {}
        for component in doc.get("components") or []:
            image = (component or {}).get("image")
            for name in [image] if isinstance(image, str) else image or []:
                found.setdefault(str(name), pathlib.Path(path).name)
    return found


def rules():
    found = {}
    for path in sorted(glob.glob(str(ROOT / "policy" / "*.yaml"))):
        name = pathlib.Path(path).name
        for doc in yaml.safe_load_all(open(path)):
            if not doc:
                continue
            if doc.get("kind") == "ClusterPolicy":
                for rule in (doc.get("spec") or {}).get("rules") or []:
                    for i, verify in enumerate((rule or {}).get("verifyImages") or []):
                        refs = [str(r) for r in (verify or {}).get("imageReferences") or []]
                        found[f"{name}:{rule.get('name')}[{i}]"] = (kyverno_match, refs)
            elif doc.get("kind") == "ClusterImagePolicy":
                globs = [str(g.get("glob", "")) for g in (doc.get("spec") or {}).get("images") or []]
                found[f"{name}:{(doc.get('metadata') or {}).get('name')}"] = (sigstore_match, globs)
    return found


def main():
    problems = []
    broken = self_test()
    if broken:
        print(broken, file=sys.stderr)
        return 1

    shipped = images()
    policy = rules()
    if len(shipped) < FLOOR_IMAGES:
        problems.append(f"only {len(shipped)} images read from releases/: the scanner no longer matches")
    if len(policy) < FLOOR_RULES:
        problems.append(f"only {len(policy)} admission rules read from policy/: the scanner no longer matches")

    manifest = tomllib.loads(MANIFEST.read_text()) if MANIFEST.is_file() else {}
    ceiling = int(manifest.get("gap_ceiling", 0))
    lines = manifest.get("surfaces") or {}

    surfaces = {}
    for image in sorted(shipped):
        for form, render in FORMS.items():
            reference = render(image)
            for rule, (match, patterns) in sorted(policy.items()):
                surfaces[f"{image} {form} {rule}"] = any(match(reference, p) for p in patterns)

    by_scan = by_reason = gaps = 0
    for key, covered in surfaces.items():
        line = lines.get(key)
        if covered:
            by_scan += 1
            if line is not None:
                problems.append(f"stale line {key!r}: the rule already claims this reference")
            continue
        if line is None:
            problems.append(
                f"{key}: the rule does not claim this reference, so a pod naming it "
                "is admitted unverified"
            )
            continue
        kinds = [k for k in ("reason", "gap") if k in line]
        if len(kinds) != 1:
            problems.append(f"line {key!r} needs exactly one of reason, gap")
        elif kinds[0] == "reason":
            by_reason += 1
            print(f"reason {key}: {line['reason']}")
        else:
            gaps += 1
            print(f"gap {key}: {line['gap']}")
    for key in sorted(set(lines) - set(surfaces)):
        problems.append(f"stale line {key!r}: no such image, form or rule any more")
    if gaps != ceiling:
        problems.append(f"{gaps} gap lines, gap_ceiling is {ceiling}")

    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        return 1
    print(
        f"release/admission: {len(surfaces)} surfaces, {by_scan} by scan, 0 by suite, "
        f"{by_reason} by reason, {gaps} gaps (ceiling {ceiling})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
