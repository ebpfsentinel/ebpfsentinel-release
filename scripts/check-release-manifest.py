#!/usr/bin/env python3
"""Validate a release coordination manifest.

    check-release-manifest.py <releases/<version>.yaml> [...]
    check-release-manifest.py --images <manifest>     # emit image:tag refs, one per line
    check-release-manifest.py --binaries <manifest>   # emit repo<TAB>version<TAB>tarball<TAB>binary<TAB>arch<TAB>variant
    check-release-manifest.py --crates <manifest>     # emit crate<TAB>version
    check-release-manifest.py --components <manifest> # emit name<TAB>repo<TAB>version<TAB>ref

Five components ship as one product. Which versions belong together is a
fact that otherwise lives only in someone's head or in a chat message, and the
first time that matters is when a customer asks "which operator works with the
agent I have?" - or when a measurements manifest quietly omits a component
nobody remembered to add.

So the release is declared once, here, and the signing workflows read it. That
also means a component missing from a release is a validation error rather
than a silent omission from the signed inventory.

The changelogs live here too (`changelogs/<name>.md`), so this script also
checks that every component the manifest declares actually has release notes
for the version it declares. A release that ships without notes for one of its
components is a release a customer cannot read, and the failure is silent
otherwise: the aggregation would simply print an empty section.

Exit 0 = valid, 1 = invalid, 2 = usage/parse error.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

SCHEMA = "ebpfsentinel.release/v1"
STATUSES = {"rc", "stable", "yanked"}
ARCHES = {"amd64", "arm64"}
RELEASE_RE = re.compile(r"^\d{4}\.(?:[1-9]|1[0-2])\.\d+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
IMAGE_RE = re.compile(r"^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$")
CRATE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
# A binary built a second way from the same commit (the FIPS edition of the
# enterprise agent) names its variant, which the measurements append to the
# entry name so the two builds of one binary are two entries.
VARIANT_RE = re.compile(r"^[a-z0-9]+$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
# A full commit sha, and nothing looser. The release workflows build from this
# ref, so a branch name would mean the artifacts a release published cannot be
# rebuilt from the manifest that describes them, and a tag can be moved after
# the fact. Fill it with `git rev-parse origin/main` in the component checkout.
REF_RE = re.compile(r"^[0-9a-f]{40}$")
VERSION_RE = re.compile(r"^\d+(?:\.\d+)*$")

# The advisory identifiers a reader can look up without asking us: a CVE, a
# GitHub advisory, a RustSec advisory. Anything else is a name only its author
# can resolve, and a customer deciding whether to upgrade cannot.
ADVISORY_RE = (
    re.compile(r"^CVE-\d{4}-\d{4,}$"),
    re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$"),
    re.compile(r"^RUSTSEC-\d{4}-\d{4}$"),
)


def is_advisory(identifier: str) -> bool:
    """Whether the identifier is one of the three public forms, exactly."""
    return any(pattern.match(identifier) for pattern in ADVISORY_RE)


def version_key(version: str) -> tuple[int, ...]:
    """A component version compared as numbers, so 1.10.0 sorts after 1.9.3."""
    return tuple(int(part) for part in version.split("."))


def fixes_errors(component: dict, where: str) -> list[str]:
    """`fixes:` lists the advisories this version of the component fixes.

    Each entry names an advisory by its public identifier and, where the
    flaw did not always exist, `introduced`: the first version of this
    component that carried it. Without `introduced` every earlier version is
    stated to carry it. The version declared here is the first that does not,
    so `introduced` must be older than it.
    """
    fixes = component.get("fixes")
    if fixes is None:
        return []
    if not isinstance(fixes, list):
        return [f"{where}: fixes must be a list of advisories"]
    errs: list[str] = []
    version = str(component.get("version", ""))
    seen: set[str] = set()
    for i, fix in enumerate(fixes):
        at = f"{where}: fixes[{i}]"
        if not isinstance(fix, dict):
            errs.append(f"{at}: must be a mapping with an id")
            continue
        unknown = set(fix) - {"id", "introduced"}
        if unknown:
            errs.append(f"{at}: unknown keys {sorted(unknown)}")
        identifier = str(fix.get("id", ""))
        if not is_advisory(identifier):
            errs.append(
                f"{at}: id {identifier!r} is not a CVE-YYYY-NNNN, "
                "GHSA-xxxx-xxxx-xxxx or RUSTSEC-YYYY-NNNN identifier"
            )
        elif identifier in seen:
            errs.append(f"{at}: {identifier} is listed twice")
        else:
            seen.add(identifier)
        introduced = fix.get("introduced")
        if introduced is None:
            continue
        introduced = str(introduced)
        if not VERSION_RE.match(introduced):
            errs.append(f"{at}: introduced must be a version of numbers, got {introduced!r}")
        elif not VERSION_RE.match(version):
            errs.append(
                f"{at}: introduced cannot be compared with the component version {version!r}"
            )
        elif version_key(introduced) >= version_key(version):
            errs.append(
                f"{at}: introduced {introduced} is not older than {version}, "
                "the version that fixes it"
            )
    return errs


def images_of(component: dict) -> list[str]:
    """A component may publish several images (an agent and its warden broker).

    `image:` therefore accepts a string or a list; both spellings mean the same
    thing to every consumer, which reads this helper rather than the raw field.
    """
    image = component.get("image")
    if image is None:
        return []
    if isinstance(image, str):
        return [image]
    if isinstance(image, list):
        return [str(i) for i in image]
    return []


def changelog_errors(doc: dict, changelog_dir: Path) -> list[str]:
    """Every declared component must have release notes for its version.

    Checked here rather than in the aggregation step: at aggregation time the
    release is already being signed, and the only signal a missing section
    gives is an empty heading nobody reads.
    """
    errs: list[str] = []
    for c in doc.get("components") or []:
        if not isinstance(c, dict):
            continue
        name, version = c.get("name"), c.get("version")
        if not name or not version:
            continue  # already reported by validate()
        path = changelog_dir / f"{name}.md"
        if not path.is_file():
            errs.append(f"component {name}: no changelog at {path}")
            continue
        heading = re.compile(rf"^## \[{re.escape(str(version))}\]", re.MULTILINE)
        if not heading.search(path.read_text()):
            errs.append(
                f"component {name}: {path} has no '## [{version}]' section - "
                "rename [Unreleased] when declaring the release"
            )
    return errs


def validate(doc: dict, path: Path) -> list[str]:
    errs: list[str] = []

    if doc.get("schema") != SCHEMA:
        errs.append(f"schema must be {SCHEMA!r}, got {doc.get('schema')!r}")

    release = str(doc.get("release", ""))
    if not RELEASE_RE.match(release):
        errs.append(f"release must be YYYY.M.X, got {release!r}")
    elif path.stem != release:
        errs.append(f"filename {path.name} does not match release {release!r}")

    if not DATE_RE.match(str(doc.get("date", ""))):
        errs.append(f"date must be YYYY-MM-DD, got {doc.get('date')!r}")

    status = doc.get("status")
    if status not in STATUSES:
        errs.append(f"status must be one of {sorted(STATUSES)}, got {status!r}")
    if status == "yanked" and not doc.get("yanked_reason"):
        # A yanked release without a stated reason forces every reader to guess
        # whether it was a build mistake or a security problem.
        errs.append("status 'yanked' requires yanked_reason")

    components = doc.get("components")
    if not isinstance(components, list) or not components:
        return errs + ["components must be a non-empty list"]

    seen: set[str] = set()
    for i, c in enumerate(components):
        where = f"components[{i}]"
        if not isinstance(c, dict):
            errs.append(f"{where}: must be a mapping")
            continue

        name = c.get("name", "")
        if not name:
            errs.append(f"{where}: missing name")
        elif not NAME_RE.match(str(name)):
            # The name selects a changelog file and an SBOM filename, so keep
            # it to something that cannot escape a directory.
            errs.append(f"{where}: name must match {NAME_RE.pattern}, got {name!r}")
        elif name in seen:
            errs.append(f"{where}: duplicate component name {name!r}")
        else:
            seen.add(name)

        where = f"component {name or i}"
        if not REPO_RE.match(str(c.get("repo", ""))):
            errs.append(f"{where}: repo must be owner/name, got {c.get('repo')!r}")
        if not c.get("version"):
            errs.append(f"{where}: missing version")
        if not c.get("license"):
            errs.append(f"{where}: missing license - it is part of what we ship")

        ref = c.get("ref")
        if not ref:
            errs.append(f"{where}: missing ref, the commit this release is built from")
        elif not REF_RE.match(str(ref)):
            errs.append(
                f"{where}: ref must be a full 40-character commit sha, got {ref!r}. "
                "A branch moves and a tag can be moved, and the build reads this."
            )

        raw_image = c.get("image")
        if raw_image is not None and not isinstance(raw_image, (str, list)):
            errs.append(f"{where}: image must be a registry path or a list of them")
        for image in images_of(c):
            if not IMAGE_RE.match(image):
                errs.append(f"{where}: image must be a tagless registry path, got {image!r}")

        binaries = c.get("binaries", [])
        if not isinstance(binaries, list):
            errs.append(f"{where}: binaries must be a list")
            binaries = []

        # A component can also ship as crates.io packages and nothing else -
        # measured from the registry's own checksum for the published version.
        crates = c.get("crates", [])
        if not isinstance(crates, list):
            errs.append(f"{where}: crates must be a list of crate names")
            crates = []
        for crate in crates:
            if not CRATE_RE.match(str(crate)):
                errs.append(f"{where}: invalid crate name {crate!r}")

        errs.extend(fixes_errors(c, where))

        if not images_of(c) and not binaries and not crates:
            errs.append(
                f"{where}: declares neither an image, binaries nor crates - nothing to measure"
            )

        for b in binaries:
            if not isinstance(b, dict):
                errs.append(f"{where}: each binary must be a mapping")
                continue
            for field in ("name", "tarball"):
                if not b.get(field):
                    errs.append(f"{where}: binary missing {field!r}")
            tarball = str(b.get("tarball", ""))
            if tarball and ("{version}" not in tarball or "{arch}" not in tarball):
                errs.append(
                    f"{where}: binary tarball {tarball!r} must template both "
                    "{version} and {arch}"
                )
            bad = set(b.get("arches", [])) - ARCHES
            if bad:
                errs.append(f"{where}: unknown arches {sorted(bad)}")
            if not b.get("arches"):
                errs.append(f"{where}: binary {b.get('name')!r} lists no arches")
            if "variant" in b and not VARIANT_RE.match(str(b.get("variant") or "")):
                errs.append(
                    f"{where}: binary {b.get('name')!r} variant must be lowercase "
                    f"letters and digits, got {b.get('variant')!r}"
                )

        # One binary, one variant, one arch, one tarball: two rows alike would
        # be one measurement entry written twice from two files.
        seen: set[tuple[str, str, str]] = set()
        for b in binaries:
            if not isinstance(b, dict):
                continue
            for arch in b.get("arches") or []:
                key = (str(b.get("name")), str(b.get("variant") or ""), str(arch))
                if key in seen:
                    errs.append(
                        f"{where}: binary {key[0]!r} is declared twice for {arch}"
                        + (f" in variant {key[1]!r}" if key[1] else "")
                    )
                seen.add(key)

    # The operator compiles in the agent and enterprise versions it deploys
    # when an agent resource names no tag, read from this manifest; a release
    # naming it without both would fail at build time, after the review.
    names = {c.get("name") for c in components if isinstance(c, dict)}
    if "ebpfsentinel-operator" in names:
        for needed in ("ebpfsentinel", "ebpfsentinel-enterprise"):
            if needed not in names:
                errs.append(
                    f"component ebpfsentinel-operator needs {needed} in the same manifest: "
                    "its version is the tag an agent resource naming none runs"
                )

    compat = doc.get("compatibility")
    if not isinstance(compat, dict):
        errs.append("compatibility must be a mapping")
    else:
        # The kernel floor is the single most-asked deployment question and the
        # one that silently fails at load time when it is wrong.
        if not compat.get("kernel_min"):
            errs.append("compatibility.kernel_min is required")
        if not compat.get("kubernetes"):
            errs.append("compatibility.kubernetes is required")

    return errs


def load(path: Path) -> dict:
    try:
        doc = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        sys.exit(f"error: {path}: {exc}")
    if not isinstance(doc, dict):
        sys.exit(f"error: {path}: expected a mapping at the top level")
    return doc


def default_changelog_dir(manifest: Path) -> Path:
    # releases/<version>.yaml -> ../changelogs
    return manifest.resolve().parent.parent / "changelogs"


def main() -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("manifests", nargs="+", type=Path)
    ap.add_argument(
        "--changelog-dir",
        type=Path,
        default=None,
        help="where changelogs/<component>.md live (default: sibling of releases/)",
    )
    ap.add_argument(
        "--no-changelog-check",
        action="store_true",
        help="skip the per-component release-notes check",
    )
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--images", action="store_true", help="emit image:tag refs")
    group.add_argument("--binaries", action="store_true", help="emit binary download rows")
    group.add_argument("--crates", action="store_true", help="emit crate<TAB>version rows")
    group.add_argument(
        "--components", action="store_true", help="emit name<TAB>repo<TAB>version rows"
    )
    args = ap.parse_args()

    def check(path: Path, doc: dict) -> list[str]:
        errs = validate(doc, path)
        if not args.no_changelog_check:
            errs += changelog_errors(doc, args.changelog_dir or default_changelog_dir(path))
        return errs

    emitting = args.images or args.binaries or args.crates or args.components
    if emitting:
        if len(args.manifests) != 1:
            sys.exit("error: the emitting flags take exactly one manifest")
        manifest = args.manifests[0]
        doc = load(manifest)
        errs = check(manifest, doc)
        if errs:
            for e in errs:
                print(f"  - {e}", file=sys.stderr)
            return 1
        for c in doc["components"]:
            if args.components:
                print("\t".join([c["name"], c["repo"], str(c["version"]), str(c["ref"])]))
            if args.images:
                for image in images_of(c):
                    print(f"{image}:{c['version']}")
            if args.crates:
                for crate in c.get("crates", []):
                    print("\t".join([str(crate), str(c["version"])]))
            if args.binaries:
                for b in c.get("binaries", []):
                    for arch in b["arches"]:
                        tarball = b["tarball"].format(version=c["version"], arch=arch)
                        variant = str(b.get("variant") or "")
                        print("\t".join([c["repo"], str(c["version"]), tarball, b["name"], arch, variant]))
        return 0

    failed = False
    for path in args.manifests:
        doc = load(path)
        errs = check(path, doc)
        if errs:
            failed = True
            print(f"release-manifest: {path} is invalid")
            for e in errs:
                print(f"  - {e}")
        else:
            print(
                f"release-manifest: {path} valid "
                f"({doc['release']}, {len(doc['components'])} components, {doc['status']})"
            )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
