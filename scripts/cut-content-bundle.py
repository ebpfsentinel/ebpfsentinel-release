#!/usr/bin/env python3
"""Builds a content bundle and its manifest out of the content tree.

A bundle is the one artifact this repository produces that leaves the
organisation: the portal hands it to an entitled agent, and an enclave carries
it in on a stick. So the document is built here, from the tree, rather than
written by hand - every digest, every byte count and the bundle version itself
are read off what is actually being shipped.

The manifest is the contract in `ebpfsentinel-enterprise`
(`enterprise-domain/src/content/`), and the agent validates it again before it
applies anything. What this script adds is the half an agent cannot check: that
a set did not move backwards, and that a set whose files changed also moved its
own version forward. Both are answered against the last manifest published,
which is kept in `content/published/content-manifest.json`.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone

SCHEMA = "ebpfsentinel.content/v1"
CONTENT_ROOT = "content"
MANIFEST_FILE = "content-manifest.json"

# The nine kinds the agent knows. A tenth is skipped by an older agent rather
# than refused, but it is refused here: a set nothing can apply is a set nobody
# meant to publish.
KINDS = (
    "ids-rules",
    "dlp-patterns",
    "ja4-fingerprints",
    "ai-providers",
    "ml-models",
    "tls-offsets",
    "host-rules",
    "file-profiles",
    "mitigations",
)

SET_FILE = "set.json"
SET_FIELDS = {"version", "published_at", "minimum_agent_version", "entries", "provenance"}
PROVENANCE_FIELDS = {"origin", "licence", "revision", "note"}
PROVENANCE_REQUIRED = {"origin", "licence", "revision"}

AGENT_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class Refused(Exception):
    """A bundle this script will not cut."""


def digest_of(path):
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def read_set(directory, kind):
    path = os.path.join(directory, SET_FILE)
    if not os.path.isfile(path):
        raise Refused(f"{kind} has no {SET_FILE}")
    try:
        with open(path, encoding="utf-8") as handle:
            declared = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        raise Refused(f"{kind}/{SET_FILE} is not readable JSON: {error}") from error
    if not isinstance(declared, dict):
        raise Refused(f"{kind}/{SET_FILE} is not an object")

    unknown = sorted(set(declared) - SET_FIELDS)
    if unknown:
        raise Refused(f"{kind}/{SET_FILE} carries fields nothing reads: {', '.join(unknown)}")
    missing = sorted(SET_FIELDS - set(declared))
    if missing:
        raise Refused(f"{kind}/{SET_FILE} is missing: {', '.join(missing)}")

    version = declared["version"]
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise Refused(f"{kind} is at version {version!r}, which is not a published version")
    entries = declared["entries"]
    if not isinstance(entries, int) or isinstance(entries, bool) or entries < 1:
        raise Refused(f"{kind} declares {entries!r} entries, so there is nothing to apply")
    if not AGENT_VERSION.match(str(declared["minimum_agent_version"])):
        raise Refused(
            f"{kind} states a minimum agent version of "
            f"{declared['minimum_agent_version']!r}, which is not major.minor.patch"
        )
    try:
        datetime.fromisoformat(str(declared["published_at"]).replace("Z", "+00:00"))
    except ValueError as error:
        raise Refused(f"{kind} states a published_at that is not a timestamp: {error}") from error

    provenance = declared["provenance"]
    if not isinstance(provenance, dict):
        raise Refused(f"{kind} has no provenance object")
    unknown = sorted(set(provenance) - PROVENANCE_FIELDS)
    if unknown:
        raise Refused(f"{kind} provenance carries fields nothing reads: {', '.join(unknown)}")
    missing = sorted(PROVENANCE_REQUIRED - set(provenance))
    if missing:
        raise Refused(f"{kind} provenance is missing: {', '.join(missing)}")
    for field in sorted(PROVENANCE_REQUIRED):
        if not str(provenance[field]).strip():
            raise Refused(f"{kind} provenance leaves {field} empty")

    return declared


def set_files(directory, kind):
    """Every file of one set, in the path the manifest uses."""
    found = []
    for root, directories, names in os.walk(directory):
        directories.sort()
        for name in sorted(names):
            if name == SET_FILE and root == directory:
                continue
            path = os.path.join(root, name)
            if os.path.islink(path):
                raise Refused(f"{kind} carries a symbolic link: {name}")
            relative = os.path.relpath(path, directory).replace(os.sep, "/")
            for part in relative.split("/"):
                if not FILE_NAME.match(part):
                    raise Refused(f"{kind} carries a path nothing may write: {relative}")
            found.append(
                {
                    "path": f"{CONTENT_ROOT}/{kind}/{relative}",
                    "sha256": digest_of(path),
                    "bytes": os.path.getsize(path),
                    "source": path,
                }
            )
    if not found:
        raise Refused(f"{kind} holds no file beside its {SET_FILE}, so there is nothing to apply")
    return found


def read_previous(path):
    if not path or not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as handle:
        previous = json.load(handle)
    if previous.get("schema") != SCHEMA:
        raise Refused(f"{path} is not a {SCHEMA} manifest")
    return previous


def build(source, previous, published_at):
    kinds = sorted(
        name
        for name in os.listdir(source)
        if os.path.isdir(os.path.join(source, name))
    ) if os.path.isdir(source) else []
    unknown = [kind for kind in kinds if kind not in KINDS]
    if unknown:
        raise Refused(f"the tree holds a kind no agent can apply: {', '.join(unknown)}")
    if not kinds:
        raise Refused(f"{source} holds no set, so there is no bundle to cut")

    was = {}
    if previous:
        for declared in previous.get("sets", []):
            was[declared["kind"]] = declared

    sets = []
    for kind in sorted(kinds, key=KINDS.index):
        directory = os.path.join(source, kind)
        declared = read_set(directory, kind)
        files = set_files(directory, kind)

        before = was.get(kind)
        if before:
            if declared["version"] < before["version"]:
                raise Refused(
                    f"{kind} is at version {declared['version']} and version "
                    f"{before['version']} is already published, which is a set moving backwards"
                )
            changed = {(f["path"], f["sha256"]) for f in files} != {
                (f["path"], f["sha256"]) for f in before["files"]
            }
            if changed and declared["version"] == before["version"]:
                raise Refused(
                    f"{kind} changed and stayed at version {declared['version']}, so an agent "
                    "holding the old one would never take the new one"
                )

        sets.append(
            {
                "kind": kind,
                "version": declared["version"],
                "published_at": declared["published_at"],
                "minimum_agent_version": declared["minimum_agent_version"],
                "entries": declared["entries"],
                "provenance": {
                    field: declared["provenance"][field]
                    for field in ("origin", "licence", "revision", "note")
                    if declared["provenance"].get(field) is not None
                },
                "files": [
                    {"path": f["path"], "sha256": f["sha256"], "bytes": f["bytes"]} for f in files
                ],
                "_sources": files,
            }
        )

    for kind, before in was.items():
        if kind not in {declared["kind"] for declared in sets}:
            raise Refused(
                f"{kind} v{before['version']} is published and the tree no longer holds it; a "
                "bundle that drops a set is a bundle that cannot be applied"
            )

    bundle_version = (previous["bundle_version"] + 1) if previous else 1
    manifest = {
        "schema": SCHEMA,
        "bundle_version": bundle_version,
        "published_at": published_at,
        "sets": [{key: value for key, value in s.items() if key != "_sources"} for s in sets],
    }
    return manifest, sets


def write_bundle(manifest, sets, out):
    root = os.path.join(out, CONTENT_ROOT)
    if os.path.isdir(out) and os.listdir(out):
        raise Refused(f"{out} is not empty, and a bundle is only ever cut into an empty directory")
    os.makedirs(root, exist_ok=True)
    for declared in sets:
        for found in declared["_sources"]:
            target = os.path.join(out, found["path"])
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(found["source"], target)
    # Sorted keys and a trailing newline, so the bytes that get signed are the
    # bytes a reader regenerates from the same tree.
    with open(os.path.join(out, MANIFEST_FILE), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")


def self_test():
    """Cuts a bundle from a synthetic tree and proves each refusal fires."""
    with tempfile.TemporaryDirectory() as work:
        source = os.path.join(work, "sets", "ids-rules")
        os.makedirs(source)
        declared = {
            "version": 4,
            "published_at": "2026-10-19T00:00:00Z",
            "minimum_agent_version": "1.4.0",
            "entries": 12,
            "provenance": {
                "origin": "eBPFsentinel research",
                "licence": "LicenseRef-Proprietary",
                "revision": "0000000",
            },
        }
        with open(os.path.join(source, SET_FILE), "w", encoding="utf-8") as handle:
            json.dump(declared, handle)
        with open(os.path.join(source, "rules.json"), "w", encoding="utf-8") as handle:
            handle.write('{"rules": []}\n')

        sets_root = os.path.join(work, "sets")
        manifest, sets = build(sets_root, None, "2026-10-19T00:00:00Z")
        assert manifest["bundle_version"] == 1, manifest
        assert manifest["sets"][0]["files"][0]["path"] == "content/ids-rules/rules.json"
        write_bundle(manifest, sets, os.path.join(work, "out"))
        assert os.path.isfile(os.path.join(work, "out", MANIFEST_FILE))

        def refuses(what, mutate):
            copy = json.loads(json.dumps(declared))
            mutate(copy)
            with open(os.path.join(source, SET_FILE), "w", encoding="utf-8") as fh:
                json.dump(copy, fh)
            try:
                build(sets_root, manifest, "2026-10-19T00:00:00Z")
            except Refused:
                print(f"  refused: {what}")
                return
            raise AssertionError(f"not refused: {what}")

        refuses("a set moving backwards", lambda s: s.update(version=3))
        refuses("a version that was never published", lambda s: s.update(version=0))
        refuses("a minimum agent version that is not a version", lambda s: s.update(
            minimum_agent_version="1.4"))
        refuses("a set with no entries", lambda s: s.update(entries=0))
        refuses("provenance with no origin", lambda s: s["provenance"].update(origin=" "))
        refuses("a field nothing reads", lambda s: s.update(colour="red"))

        with open(os.path.join(source, SET_FILE), "w", encoding="utf-8") as handle:
            json.dump(declared, handle)
        with open(os.path.join(source, "rules.json"), "w", encoding="utf-8") as handle:
            handle.write('{"rules": [1]}\n')
        try:
            build(sets_root, manifest, "2026-10-19T00:00:00Z")
        except Refused:
            print("  refused: content that changed under a version that did not")
        else:
            raise AssertionError("not refused: content that changed under a version that did not")

        os.remove(os.path.join(source, "rules.json"))
        try:
            build(sets_root, manifest, "2026-10-19T00:00:00Z")
        except Refused:
            print("  refused: a set with nothing in it")
        else:
            raise AssertionError("not refused: a set with nothing in it")
    print("self-test: OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=os.path.join("content", "sets"),
                        help="the content tree, one directory per set")
    parser.add_argument("--previous", default=os.path.join("content", "published", MANIFEST_FILE),
                        help="the manifest of the last bundle published")
    parser.add_argument("--out", help="the empty directory to cut the bundle into")
    parser.add_argument("--check", action="store_true",
                        help="validate the tree and write nothing")
    parser.add_argument("--self-test", action="store_true",
                        help="prove the cutter and its refusals on a synthetic tree")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    if not args.check and not args.out:
        parser.error("either --check or --out is required")

    try:
        previous = read_previous(args.previous)
        if args.check and not os.path.isdir(args.source):
            print(f"no content tree at {args.source} yet, nothing to check")
            return 0
        published_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        manifest, sets = build(args.source, previous, published_at)
        if args.out:
            write_bundle(manifest, sets, args.out)
    except Refused as refusal:
        print(f"refused: {refusal}", file=sys.stderr)
        return 1

    where = args.out if args.out else "(checked, nothing written)"
    print(f"bundle {manifest['bundle_version']} -> {where}")
    for declared in manifest["sets"]:
        print(
            f"  {declared['kind']} v{declared['version']} "
            f"({declared['entries']} entries, {len(declared['files'])} files, "
            f"agent >= {declared['minimum_agent_version']})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
