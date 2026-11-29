#!/usr/bin/env python3
"""Every input, secret and output of a reusable workflow here is passed, read and declared.

Surfaces: one per declared `workflow_call` input, secret and output of every
workflow under .github/workflows/. A caller is any job of this repository whose
`uses:` names one of them, by `./.github/workflows/<file>` or by
`ebpfsentinel/ebpfsentinel-release/.github/workflows/<file>@<ref>`, and any
job of a product repository checked out beside this one (SIBLINGS) whose
`uses:` names one by repository: those are the callers security-scan.yml is
written for. A sibling missing from the checkout is a problem, because its
calls would silently stop counting.

With `--interface-only` (guard.sh, which runs on this checkout alone) only the
callers here are read and only the problems are reported: no surface is
counted and the manifest is not read. The counted run is the surfaces workflow
and the meta runner, both of which check the siblings out.

An input or a secret is covered by scan when the callee reads it
(`inputs.<name>`, `secrets.<name>`) and a caller here passes it; an output when
the callee maps it to a job output and a caller reads
`needs.<job>.outputs.<name>`. Whatever the scan does not see is a manifest
line. A caller passing a name the callee does not declare, omitting a required
input that has no default, or reading an output the callee does not declare,
is a problem with no line to excuse it: GitHub refuses the first at run time,
and the other two run with an empty string where a value was meant.

Manifest: policy/workflow-inputs.toml, `gap_ceiling` plus one table per
surface the scan does not cover (`reason` or `gap`). A line for a covered or a
vanished surface is stale and fails.

Output: problems on stderr, one summary line last on stdout:
  release/workflow-inputs: N surfaces, a by scan, 0 by suite, c by reason, d gaps (ceiling e)
"""

import pathlib
import re
import sys
import tomllib

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
MANIFEST = ROOT / "policy" / "workflow-inputs.toml"
FLOOR = 40
SIBLINGS = (
    "ebpfsentinel",
    "ebpfsentinel-enterprise",
    "ebpfsentinel-operator",
    "ebpfsentinel-dashboard",
    "anomstream",
)
BY_REPOSITORY = re.compile(
    r"^ebpfsentinel/ebpfsentinel-release/\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)@\S+$"
)
CALLEE = re.compile(
    r"^(?:\./\.github/workflows/|ebpfsentinel/ebpfsentinel-release/\.github/workflows/)"
    r"([A-Za-z0-9_.-]+\.ya?ml)(?:@\S+)?$"
)


def trigger(doc):
    # PyYAML reads the bare key `on` as the boolean True.
    return doc.get("on", doc.get(True))


def reads(text, kind, name):
    escaped = re.escape(name)
    return re.search(
        rf"\b{kind}\.{escaped}(?![A-Za-z0-9_-])|\b{kind}\[\s*['\"]{escaped}['\"]\s*\]", text
    ) is not None


def interfaces():
    found = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        doc = yaml.safe_load(path.read_text()) or {}
        on = trigger(doc)
        if not isinstance(on, dict) or "workflow_call" not in on:
            continue
        call = on.get("workflow_call") or {}
        jobs = doc.get("jobs") or {}
        def mapped(spec):
            value = str((spec or {}).get("value", ""))
            refs = re.findall(r"jobs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)", value)
            return bool(refs) and all(
                key in ((jobs.get(job) or {}).get("outputs") or {}) for job, key in refs
            )

        found[path.name] = {
            "text": path.read_text(),
            "inputs": call.get("inputs") or {},
            "secrets": call.get("secrets") or {},
            "outputs": {name: mapped(spec) for name, spec in (call.get("outputs") or {}).items()},
        }
    return found


def workflow_files(siblings):
    """(label, path, pattern) for every workflow file whose jobs may call here."""
    files = [(path.name, path, CALLEE) for path in sorted(WORKFLOWS.glob("*.yml"))]
    missing = []
    if siblings:
        for repo in SIBLINGS:
            folder = ROOT.parent / repo / ".github" / "workflows"
            if not folder.is_dir():
                missing.append(repo)
                continue
            for path in sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")]):
                files.append((f"{repo}/{path.name}", path, BY_REPOSITORY))
    return files, missing


def calls(files):
    found = []
    for label, path, pattern in files:
        text = path.read_text()
        doc = yaml.safe_load(text) or {}
        for job_id, job in (doc.get("jobs") or {}).items():
            match = pattern.match(str((job or {}).get("uses", "")))
            if not match:
                continue
            secrets = job.get("secrets")
            found.append(
                {
                    "caller": f"{label}:{job_id}",
                    "callee": match.group(1),
                    "inputs": set((job.get("with") or {}).keys()),
                    "secrets": "inherit" if secrets == "inherit" else set((secrets or {}).keys()),
                    "outputs": set(
                        re.findall(rf"needs\.{re.escape(job_id)}\.outputs\.([A-Za-z0-9_-]+)", text)
                    ),
                }
            )
    return found


def self_test():
    """The reader tells `inputs.ref` from `inputs.ref-x` and finds the bracket form."""
    if reads("${{ inputs.oss-ref }}", "inputs", "ref"):
        return "the reader takes `inputs.oss-ref` for `inputs.ref`"
    if reads("${{ inputs.ref-name }}", "inputs", "ref"):
        return "the reader takes `inputs.ref-name` for `inputs.ref`"
    if not reads("${{ inputs['dry-run'] }}", "inputs", "dry-run"):
        return "the reader misses the bracket form"
    if not CALLEE.match("ebpfsentinel/ebpfsentinel-release/.github/workflows/sign-blob.yml@v1"):
        return "the caller pattern misses a call by repository"
    return None


def main():
    broken = self_test()
    if broken:
        print(broken, file=sys.stderr)
        return 1

    interface_only = "--interface-only" in sys.argv[1:]
    problems = []
    callees = interfaces()
    files, missing_siblings = workflow_files(siblings=not interface_only)
    for repo in missing_siblings:
        problems.append(
            f"{repo} is not checked out beside this repository: its calls to the workflows here cannot be read"
        )
    callers = calls(files)

    surfaces = {}
    for name, iface in sorted(callees.items()):
        mine = [c for c in callers if c["callee"] == name]
        for kind, plural in (("input", "inputs"), ("secret", "secrets")):
            for key, spec in iface[plural].items():
                spec = spec or {}
                read = reads(iface["text"], plural, key)
                passed = [
                    c for c in mine if c[plural] == "inherit" or key in c[plural]
                ]
                if spec.get("required") and "default" not in spec:
                    for c in mine:
                        if c[plural] != "inherit" and key not in c[plural]:
                            problems.append(
                                f"{c['caller']} calls {name} without the required {kind} {key}"
                            )
                missing = []
                if not read:
                    missing.append(f"{name} never reads {plural}.{key}")
                if not passed:
                    missing.append("no caller passes it")
                surfaces[f"{name} {kind} {key}"] = missing
        for key, mapped in iface["outputs"].items():
            missing = []
            if not mapped:
                missing.append(f"{name} maps output {key} to no job output")
            if not any(key in c["outputs"] for c in mine):
                missing.append("no caller reads it")
            surfaces[f"{name} output {key}"] = missing
        for c in mine:
            for kind, plural in (("input", "inputs"), ("secret", "secrets")):
                if c[plural] == "inherit":
                    continue
                for key in sorted(c[plural] - set(iface[plural])):
                    problems.append(f"{c['caller']} passes {kind} {key}, which {name} does not declare")
            for key in sorted(c["outputs"] - set(iface["outputs"])):
                problems.append(f"{c['caller']} reads output {key}, which {name} does not declare")
    for c in callers:
        if c["callee"] not in callees:
            problems.append(f"{c['caller']} calls {c['callee']}, which is not a reusable workflow here")

    if interface_only:
        if problems:
            for p in problems:
                print(p, file=sys.stderr)
            return 1
        print(f"release/workflow-inputs: {len(callers)} calls here agree with their callee")
        return 0

    if len(surfaces) < FLOOR:
        problems.append(f"only {len(surfaces)} workflow interface names read: the scanner no longer matches")

    manifest = tomllib.loads(MANIFEST.read_text()) if MANIFEST.is_file() else {}
    ceiling = int(manifest.get("gap_ceiling", 0))
    lines = manifest.get("surfaces") or {}

    by_scan = by_reason = gaps = 0
    for key, missing in surfaces.items():
        line = lines.get(key)
        if not missing:
            by_scan += 1
            if line is not None:
                problems.append(f"stale line {key!r}: it is declared, passed and read")
            continue
        if line is None:
            problems.append(f"{key}: {'; '.join(missing)}")
            continue
        kinds = [k for k in ("reason", "gap") if k in line]
        if len(kinds) != 1:
            problems.append(f"line {key!r} needs exactly one of reason, gap")
        elif kinds[0] == "reason":
            by_reason += 1
        else:
            gaps += 1
            print(f"gap {key}: {line['gap']}")
    for key in sorted(set(lines) - set(surfaces)):
        problems.append(f"stale line {key!r}: no such workflow interface name any more")
    if gaps != ceiling:
        problems.append(f"{gaps} gap lines, gap_ceiling is {ceiling}")

    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        return 1
    print(
        f"release/workflow-inputs: {len(surfaces)} surfaces, {by_scan} by scan, 0 by suite, "
        f"{by_reason} by reason, {gaps} gaps (ceiling {ceiling})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
