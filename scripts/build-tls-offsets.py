#!/usr/bin/env python3
"""Builds the TLS offset catalogue out of the declared image list.

A stripped build with TLS linked in names no entry point, so an agent on a
customer node has nowhere to attach. The offsets are a property of the build,
not of the host, so they are resolved here, once, against a build of the same
sources that kept its symbols, and published as the `tls-offsets` content set.

Every image in `tls-offsets/images.json` is pulled by digest, every ELF file in
its filesystem is handed to `ebpfsentinel-license resolve-tls-offsets` - the
same code the agent reads the catalogue with - and what it answers is sorted
into three piles: builds the agent reads without an entry, builds resolved to
offsets, and builds that could not be resolved, each with the reason.

A resolved build is still not published. It becomes an entry only once a probe
at those exact offsets, attached to a container running that exact image, has
read cleartext this script put on the wire: a wrong offset is a probe that
reads garbage on every estate running that build, and nothing downstream could
tell. An image with no exercise to drive it is therefore a miss, however clean
its resolution looked.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone

IMAGES_SCHEMA = "ebpfsentinel.tls-offsets-images/v1"
CATALOGUE_SCHEMA = "ebpfsentinel.tls-offsets/v1"
CATALOGUE_FILE = "offsets.json"
SET_FILE = "set.json"

IMAGE_FIELDS = {"image", "digest", "platform", "reason", "symbols_from", "exercise"}
TWIN_FIELDS = {"image", "digest"}

IMAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*:[A-Za-z0-9._-]+$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
PLATFORM = re.compile(r"^linux/(amd64|arm64)$")
EXERCISE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
AGENT_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")

ELF_MAGIC = b"\x7fELF"

# How long the exercise drives traffic while the probe listens. Long enough for
# a handful of round trips through the loop, short enough that a run over the
# whole list stays in minutes.
VERIFY_SECONDS = 15
# The probe's own budget for attaching before the exercise starts.
ATTACH_SECONDS = 60


class Refused(Exception):
    """A list, a run or a set this script will not accept."""


def load_images(path):
    """The declared list, refused whole for one bad entry."""
    try:
        with open(path, encoding="utf-8") as handle:
            declared = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        raise Refused(f"{path} is not readable JSON: {error}") from error
    if not isinstance(declared, dict) or declared.get("schema") != IMAGES_SCHEMA:
        raise Refused(f"{path} is not a {IMAGES_SCHEMA} document")
    if set(declared) != {"schema", "images"} or not isinstance(declared["images"], list):
        raise Refused(f"{path} carries exactly a schema and a list of images")
    images = declared["images"]
    if not images:
        raise Refused(f"{path} declares no image, so there is nothing to resolve")

    seen = set()
    exercises = os.path.join(os.path.dirname(os.path.abspath(path)), "exercise")
    for index, image in enumerate(images):
        where = f"image {index}"
        if not isinstance(image, dict) or set(image) != IMAGE_FIELDS:
            raise Refused(f"{where} must carry exactly: {', '.join(sorted(IMAGE_FIELDS))}")
        where = image["image"] if isinstance(image["image"], str) else where
        if not isinstance(image["image"], str) or not IMAGE_NAME.match(image["image"]):
            raise Refused(f"{where} is not a registry/name:tag reference")
        if not isinstance(image["digest"], str) or not DIGEST.match(image["digest"]):
            raise Refused(f"{where} is not pinned to a sha256 digest")
        if not isinstance(image["platform"], str) or not PLATFORM.match(image["platform"]):
            raise Refused(f"{where} names no platform this agent ships for")
        if not isinstance(image["reason"], str) or len(image["reason"].strip()) < 20:
            raise Refused(f"{where} gives no reason to be on the list")
        twin = image["symbols_from"]
        if twin is not None:
            if not isinstance(twin, dict) or set(twin) != TWIN_FIELDS:
                raise Refused(f"{where} names a symbol source without an image and a digest")
            if not isinstance(twin["image"], str) or not IMAGE_NAME.match(twin["image"]):
                raise Refused(f"{where} names a symbol source that is not a reference")
            if not isinstance(twin["digest"], str) or not DIGEST.match(twin["digest"]):
                raise Refused(f"{where} names a symbol source not pinned to a digest")
        exercise = image["exercise"]
        if exercise is not None:
            if not isinstance(exercise, str) or not EXERCISE.match(exercise):
                raise Refused(f"{where} names an exercise that is not a directory name")
            for script in ("start.sh", "drive.sh"):
                if not os.path.isfile(os.path.join(exercises, exercise, script)):
                    raise Refused(f"{where} names the exercise {exercise}, which has no {script}")
        key = (image["image"], image["platform"])
        if key in seen:
            raise Refused(f"{where} is declared twice for {image['platform']}")
        seen.add(key)
    return images


def run(command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def export_elves(reference, platform, destination):
    """Every ELF file of an image, written under `destination` at its own path.

    Only regular files that start with the ELF magic are written, and only at
    a path that stays inside `destination`: the image is somebody else's tree.
    """
    run(["docker", "pull", "--quiet", "--platform", platform, reference],
        stdout=subprocess.DEVNULL)
    container = subprocess.run(
        ["docker", "create", "--platform", platform, reference, "none"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    found = []
    try:
        export = subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=export.stdout, mode="r|") as archive:
            for member in archive:
                if not member.isreg() or member.size < len(ELF_MAGIC):
                    continue
                name = os.path.normpath("/" + member.name)
                if ".." in name.split("/"):
                    continue
                handle = archive.extractfile(member)
                head = handle.read(len(ELF_MAGIC))
                if head != ELF_MAGIC:
                    continue
                target = os.path.join(destination, name.lstrip("/"))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as out:
                    out.write(head)
                    shutil.copyfileobj(handle, out)
                found.append(name)
        if export.wait() != 0:
            raise Refused(f"docker export of {reference} failed")
    finally:
        run(["docker", "rm", container], stdout=subprocess.DEVNULL)
    return sorted(found)


def resolve(resolver, binary, twin):
    command = [resolver, "resolve-tls-offsets", "--binary", binary]
    if twin is not None:
        command += ["--symbols-from", twin]
    answer = subprocess.run(command, capture_output=True, text=True)
    if answer.returncode != 0:
        return {"outcome": "missed", "build_id": None, "reason": "unreadable",
                "detail": answer.stderr.strip()[-400:]}
    return json.loads(answer.stdout)


def classify(image, path, answer, report, candidates):
    """Files one resolver answer into the report, or into the candidates."""
    outcome = answer.get("outcome")
    if outcome == "not_needed":
        report["not_needed"].append({
            "image": image["image"], "binary": path,
            "build_id": answer.get("build_id"), "means": answer["means"],
        })
    elif outcome == "resolved":
        candidates.append((image, path, answer))
    elif outcome == "missed":
        # A file with no TLS in it is not a miss: it is most of every image.
        if answer.get("reason") == "no_static_tls":
            return
        miss = {"image": image["image"], "binary": path,
                "build_id": answer.get("build_id"), "reason": answer["reason"]}
        if answer.get("detail"):
            miss["detail"] = answer["detail"]
        report["missed"].append(miss)
    else:
        raise Refused(f"the resolver answered an outcome nothing reads: {outcome!r}")


def probe_program(pid, binary, write_address, read_address):
    """The bpftrace program that proves a pair of offsets on a live process.

    Attached by virtual address, which bpftrace turns into the same file
    offset the agent attaches at. The send side holds its cleartext on entry,
    the receive side only once it returns, so the buffer is kept per thread
    between the two.
    """
    path = f"/proc/{pid}/root{binary}"
    return "\n".join([
        f"uprobe:{path}:{write_address:#x} /pid == {pid}/ {{",
        "  if ((int64)arg2 > 0) { printf(\"W %s\\n\", str(arg1, 64)); }",
        "}",
        f"uprobe:{path}:{read_address:#x} /pid == {pid}/ {{ @buf[tid] = arg1; }}",
        f"uretprobe:{path}:{read_address:#x} /pid == {pid} && @buf[tid] != 0/ {{",
        "  if ((int64)retval > 0) { printf(\"R %s\\n\", str(@buf[tid], 64)); }",
        "  delete(@buf[tid]);",
        "}",
        "",
    ])


def read_both_ways(output, marker):
    """Whether the probe saw the marker leave and arrive."""
    lines = output.splitlines()
    wrote = any(line.startswith("W ") and marker in line for line in lines)
    read = any(line.startswith("R ") and marker in line for line in lines)
    return wrote, read


def verify(image, binary, answer, exercises, work):
    """Runs the exact image, drives the marker through it and probes for it."""
    marker = "ebpfs" + secrets.token_hex(12)
    container = "tls-offsets-" + secrets.token_hex(4)
    scratch = tempfile.mkdtemp(dir=work)
    os.chmod(scratch, 0o755)
    environment = dict(os.environ, IMAGE_REF=f"{image['image']}@{image['digest']}",
                       CONTAINER=container, WORKDIR=scratch, MARKER=marker)
    directory = os.path.join(exercises, image["exercise"])
    tracer = ["bpftrace"] if os.geteuid() == 0 else ["sudo", "-n", "bpftrace"]
    probe = None
    driver = None
    try:
        run([os.path.join(directory, "start.sh")], env=environment)
        pid = int(subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Pid}}", container],
            check=True, capture_output=True, text=True,
        ).stdout.strip())
        program = probe_program(pid, binary, answer["write_address"], answer["read_address"])
        probe = subprocess.Popen(tracer + ["-e", program], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True)
        started = time.monotonic()
        attached = probe.stdout.readline()
        if "Attach" not in attached:
            raise Refused(f"the probe did not attach: {attached.strip() or 'no output'}")
        if time.monotonic() - started > ATTACH_SECONDS:
            raise Refused("the probe took longer to attach than the run allows")
        driver = subprocess.Popen([os.path.join(directory, "drive.sh")], env=environment)
        time.sleep(VERIFY_SECONDS)
        if driver.poll() is not None:
            raise Refused(f"the exercise stopped on its own with status {driver.returncode}")
    finally:
        if driver is not None and driver.poll() is None:
            driver.terminate()
            driver.wait()
        output = ""
        if probe is not None:
            probe.send_signal(signal.SIGINT)
            output = probe.communicate(timeout=30)[0]
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        shutil.rmtree(scratch, ignore_errors=True)
    return read_both_ways(output, marker)


def host_platform():
    """The platform a container started here runs as, natively."""
    machine = os.uname().machine
    return {"x86_64": "linux/amd64", "aarch64": "linux/arm64"}.get(machine, f"linux/{machine}")


def entry_for(image, binary, answer, verified_at):
    return {
        "build_id": answer["build_id"],
        "library": answer["library"],
        "write": answer["write"],
        "read": answer["read"],
        "image": image["image"],
        "digest": image["digest"],
        "binary": binary,
        "verified_at": verified_at,
    }


def catalogue_bytes(entries):
    """The document, sorted and stable, so the same entries are the same bytes."""
    by_build = {}
    for entry in entries:
        if entry["build_id"] in by_build and by_build[entry["build_id"]] != entry:
            raise Refused(f"two images carry build {entry['build_id']} at different offsets")
        by_build[entry["build_id"]] = entry
    document = {"schema": CATALOGUE_SCHEMA,
                "entries": [by_build[key] for key in sorted(by_build)]}
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8"), len(by_build)


def write_set(out, entries, minimum_agent_version, revision, published_at):
    """Writes the set, moving its version forward only when its bytes moved."""
    if not entries:
        raise Refused("no build was both resolved and proven, so there is no set to write")
    if not AGENT_VERSION.match(minimum_agent_version):
        raise Refused(f"{minimum_agent_version!r} is not major.minor.patch")
    payload, count = catalogue_bytes(entries)

    version = 1
    declared_path = os.path.join(out, SET_FILE)
    catalogue_path = os.path.join(out, CATALOGUE_FILE)
    if os.path.isfile(declared_path):
        with open(declared_path, encoding="utf-8") as handle:
            previous = json.load(handle)
        version = previous["version"]
        before = b""
        if os.path.isfile(catalogue_path):
            with open(catalogue_path, "rb") as handle:
                before = handle.read()
        if hashlib.sha256(before).digest() != hashlib.sha256(payload).digest():
            version += 1
        else:
            published_at = previous["published_at"]

    os.makedirs(out, exist_ok=True)
    with open(catalogue_path, "wb") as handle:
        handle.write(payload)
    declared = {
        "version": version,
        "published_at": published_at,
        "minimum_agent_version": minimum_agent_version,
        "entries": count,
        "provenance": {
            "origin": "eBPFsentinel, resolved from upstream images and proven on each",
            "licence": "LicenseRef-Proprietary",
            "revision": revision,
        },
    }
    with open(declared_path, "w", encoding="utf-8") as handle:
        json.dump(declared, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return version, count


def build(args):
    images = load_images(args.images)
    exercises = os.path.join(os.path.dirname(os.path.abspath(args.images)), "exercise")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = {"generated_at": now, "not_needed": [], "missed": [], "published": []}
    if args.resolve_only:
        report["resolved"] = []
    entries = []
    os.makedirs(args.work, exist_ok=True)
    host = host_platform()

    for image in images:
        print(f"{image['image']} ({image['platform']})", flush=True)
        root = tempfile.mkdtemp(dir=args.work)
        try:
            files = export_elves(f"{image['image']}@{image['digest']}", image["platform"],
                                 os.path.join(root, "image"))
            twin_root = None
            if image["symbols_from"] is not None:
                twin = image["symbols_from"]
                twin_root = os.path.join(root, "twin")
                export_elves(f"{twin['image']}@{twin['digest']}", image["platform"], twin_root)

            candidates = []
            for path in files:
                twin_path = None
                if twin_root is not None:
                    candidate = os.path.join(twin_root, path.lstrip("/"))
                    twin_path = candidate if os.path.isfile(candidate) else None
                answer = resolve(args.resolver, os.path.join(root, "image", path.lstrip("/")),
                                 twin_path)
                classify(image, path, answer, report, candidates)

            for _, path, answer in candidates:
                if args.resolve_only:
                    report["resolved"].append({
                        "image": image["image"], "binary": path, "build_id": answer["build_id"],
                        "write": answer["write"], "read": answer["read"],
                    })
                    continue
                if image["platform"] != host:
                    report["missed"].append({
                        "image": image["image"], "binary": path,
                        "build_id": answer["build_id"], "reason": "not_proven",
                        "detail": f"this run executes {host} and cannot start a "
                                  f"{image['platform']} container to prove it",
                    })
                    continue
                if image["exercise"] is None:
                    report["missed"].append({
                        "image": image["image"], "binary": path,
                        "build_id": answer["build_id"], "reason": "no_exercise",
                    })
                    continue
                wrote, read = verify(image, path, answer, exercises, args.work)
                if not (wrote and read):
                    side = "neither side" if not (wrote or read) else (
                        "the receive side" if wrote else "the send side")
                    report["missed"].append({
                        "image": image["image"], "binary": path,
                        "build_id": answer["build_id"], "reason": "not_proven",
                        "detail": f"the probe read the marker on {side} only"
                        if (wrote or read) else "the probe never read the marker",
                    })
                    continue
                entries.append(entry_for(image, path, answer, now))
                report["published"].append({"image": image["image"], "binary": path,
                                            "build_id": answer["build_id"]})
        finally:
            shutil.rmtree(root, ignore_errors=True)

    with open(args.report, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")

    if args.resolve_only:
        print(f"{len(report['resolved'])} resolved and not proven, by request")
    print(f"{len(report['published'])} proven, {len(report['missed'])} missed, "
          f"{len(report['not_needed'])} read without an entry")
    for miss in report["missed"]:
        print(f"  miss: {miss['image']} {miss['binary']} {miss['reason']}")
    if args.resolve_only:
        return 0
    version, count = write_set(args.out, entries, args.minimum_agent_version,
                               args.revision, now)
    print(f"tls-offsets v{version} ({count} entries) -> {args.out}")
    return 0


def self_test():
    """Proves the list's refusals, the sorting, the probe and the set's versioning."""
    with tempfile.TemporaryDirectory() as work:
        os.makedirs(os.path.join(work, "exercise", "loop"))
        for script in ("start.sh", "drive.sh"):
            open(os.path.join(work, "exercise", "loop", script), "w").close()
        good = {
            "image": "docker.io/envoyproxy/envoy:v1.36.2",
            "digest": "sha256:" + "a" * 64,
            "platform": "linux/amd64",
            "reason": "a proxy that ships stripped with BoringSSL inside it",
            "symbols_from": {"image": "docker.io/envoyproxy/envoy:debug-v1.36.2",
                             "digest": "sha256:" + "b" * 64},
            "exercise": "loop",
        }
        listing = os.path.join(work, "images.json")

        def write_list(images):
            with open(listing, "w", encoding="utf-8") as handle:
                json.dump({"schema": IMAGES_SCHEMA, "images": images}, handle)

        write_list([good])
        assert load_images(listing)[0]["image"] == good["image"]

        def refuses(what, images):
            write_list(images)
            try:
                load_images(listing)
            except Refused:
                print(f"  refused: {what}")
                return
            raise AssertionError(f"not refused: {what}")

        refuses("an empty list", [])
        refuses("an image pinned to a tag only", [dict(good, digest="v1.36.2")])
        refuses("an image with no reason", [dict(good, reason="")])
        refuses("a platform nothing ships for", [dict(good, platform="linux/s390x")])
        refuses("an exercise with no scripts", [dict(good, exercise="absent")])
        refuses("a symbol source not pinned", [dict(good, symbols_from={
            "image": good["symbols_from"]["image"], "digest": "latest"})])
        refuses("a field nothing reads", [dict(good, colour="red")])
        refuses("the same image twice", [good, good])

        report = {"not_needed": [], "missed": [], "published": []}
        candidates = []
        resolved = {"outcome": "resolved", "build_id": "dc" * 20,
                    "library": "boring_ssl_static",
                    "write": {"symbol": "SSL_write", "offset": 77142528},
                    "read": {"symbol": "SSL_read", "offset": 77141584},
                    "write_address": 77146624, "read_address": 77145680}
        classify(good, "/usr/local/bin/envoy", resolved, report, candidates)
        classify(good, "/bin/sh", {"outcome": "missed", "build_id": None,
                                   "reason": "no_static_tls"}, report, candidates)
        classify(good, "/usr/bin/node", {"outcome": "not_needed", "build_id": "ab" * 20,
                                         "means": "static_symbols"}, report, candidates)
        classify(good, "/usr/bin/x", {"outcome": "missed", "build_id": None,
                                      "reason": "no_build_id"}, report, candidates)
        assert len(candidates) == 1, candidates
        assert [m["reason"] for m in report["missed"]] == ["no_build_id"], report
        assert report["not_needed"][0]["means"] == "static_symbols", report
        try:
            classify(good, "/x", {"outcome": "guessed"}, report, candidates)
        except Refused:
            print("  refused: an outcome nothing reads")
        else:
            raise AssertionError("not refused: an outcome nothing reads")

        program = probe_program(4242, "/usr/local/bin/envoy", 77146624, 77145680)
        assert "uprobe:/proc/4242/root/usr/local/bin/envoy:0x4992a00 /pid == 4242/" in program
        assert "uretprobe:/proc/4242/root/usr/local/bin/envoy:0x4992650" in program
        assert read_both_ways("Attaching 3 probes...\nW GET /m1 HTTP/1.1\nR GET /m1\n", "m1") \
            == (True, True)
        assert read_both_ways("W GET /m1\nR GET /other\n", "m1") == (True, False)

        out = os.path.join(work, "set")
        entry = entry_for(good, "/usr/local/bin/envoy", resolved, "2026-10-23T00:00:00Z")
        assert write_set(out, [entry], "1.4.0", "abc1234", "2026-10-23T00:00:00Z") == (1, 1)
        assert write_set(out, [entry, dict(entry)], "1.4.0", "abc1234",
                         "2026-10-24T00:00:00Z") == (1, 1)
        with open(os.path.join(out, SET_FILE), encoding="utf-8") as handle:
            assert json.load(handle)["published_at"] == "2026-10-23T00:00:00Z"
        moved = dict(entry, verified_at="2026-10-25T00:00:00Z")
        assert write_set(out, [moved], "1.4.0", "abc1234", "2026-10-25T00:00:00Z") == (2, 1)
        with open(os.path.join(out, CATALOGUE_FILE), encoding="utf-8") as handle:
            document = json.load(handle)
        assert document["schema"] == CATALOGUE_SCHEMA and len(document["entries"]) == 1
        for what, call in (
            ("a set with no proven entry", lambda: write_set(out, [], "1.4.0", "r", "t")),
            ("a minimum agent version that is not one",
             lambda: write_set(out, [entry], "1.4", "r", "t")),
            ("one build at two offsets", lambda: write_set(out, [entry, dict(
                entry, write={"symbol": "SSL_write", "offset": 1})], "1.4.0", "r", "t")),
        ):
            try:
                call()
            except Refused:
                print(f"  refused: {what}")
            else:
                raise AssertionError(f"not refused: {what}")
    print("self-test: OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--images", default=os.path.join("tls-offsets", "images.json"),
                        help="the declared image list")
    parser.add_argument("--resolver", help="the ebpfsentinel-license binary")
    parser.add_argument("--out", default=os.path.join("content", "sets", "tls-offsets"),
                        help="the content set to write")
    parser.add_argument("--report", default="tls-offsets-report.json",
                        help="where every miss and every proven build is recorded")
    parser.add_argument("--work", default=os.path.join(tempfile.gettempdir(), "tls-offsets"),
                        help="scratch space for the exported images")
    parser.add_argument("--minimum-agent-version",
                        help="the oldest agent that reads this catalogue")
    parser.add_argument("--revision", help="the commit of this repository the run was cut at")
    parser.add_argument("--resolve-only", action="store_true",
                        help="resolve and report, and write no set")
    parser.add_argument("--check", action="store_true",
                        help="validate the image list and touch nothing else")
    parser.add_argument("--self-test", action="store_true",
                        help="prove the refusals and the set's versioning offline")
    args = parser.parse_args()

    try:
        if args.self_test:
            self_test()
            return 0
        if args.check:
            images = load_images(args.images)
            print(f"{len(images)} images declared, "
                  f"{sum(1 for i in images if i['exercise'])} with an exercise")
            return 0
        if not args.resolver:
            parser.error("--resolver is required")
        if not args.resolve_only and not (args.minimum_agent_version and args.revision):
            parser.error("--minimum-agent-version and --revision are required to write a set")
        return build(args)
    except Refused as refusal:
        print(f"refused: {refusal}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
