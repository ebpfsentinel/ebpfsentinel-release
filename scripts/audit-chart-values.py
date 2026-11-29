#!/usr/bin/env python3
"""Every value of every chart a release publishes is read by a template and named in the docs.

The four charts cut-release.yml packages are read from the sibling checkouts
beside this repository (`../ebpfsentinel`, `../ebpfsentinel-enterprise`,
`../ebpfsentinel-operator`, `../ebpfsentinel-dashboard`), the documentation
from `../ebpfsentinel-docs/docs`. CI checks them out in that layout.

Surfaces: one per leaf of each chart's values.yaml (a key whose value is not a
non-empty map). A leaf is covered by scan when

- a template reads it, or an ancestor of it (`.Values.a.b`, `$.Values.a.b`,
  `toYaml .Values.a`), and
- a docs page about the charts (one naming `helm` or `values.yaml`) names it,
  or an ancestor of it, in backticks or after `--set`.

Two directions carry no manifest line, because nothing excuses them:

- a template reads a value values.yaml does not set (it renders empty, or as
  the template's own default, with no line for a reader to find), unless a
  template computes it with `set .Values.<path>`;
- a docs page passes `--set <key>=` for a key no chart sets.

Manifest: policy/chart-values.toml, `gap_ceiling` plus one table per surface
the scan does not cover (`reason` or `gap`), keyed `"<chart> <key>"`. A line
for a covered or a vanished surface is stale and fails.

Output: problems on stderr, one summary line last on stdout:
  release/chart-values: N surfaces, a by scan, 0 by suite, c by reason, d gaps (ceiling e)
"""

import pathlib
import re
import sys
import tomllib

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
PARENT = ROOT.parent
CHARTS = {
    "ebpfsentinel": PARENT / "ebpfsentinel" / "charts" / "ebpfsentinel",
    "ebpfsentinel-enterprise": PARENT / "ebpfsentinel-enterprise" / "charts" / "ebpfsentinel-enterprise",
    "ebpfsentinel-operator": PARENT / "ebpfsentinel-operator" / "charts" / "ebpfsentinel-operator",
    "ebpfsentinel-dashboard": PARENT / "ebpfsentinel-dashboard" / "helm-charts" / "ebpfsentinel-dashboard",
}
DOCS = PARENT / "ebpfsentinel-docs" / "docs"
MANIFEST = ROOT / "policy" / "chart-values.toml"
FLOOR = 300

READ = re.compile(r"\$?\.Values((?:\.[A-Za-z_][A-Za-z0-9_]*)+)")
COMPUTED = re.compile(r"\bset\s+\$?\.Values((?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s+\"([A-Za-z_][A-Za-z0-9_]*)\"")
TICKED = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)(?:\s*[=:][^`]*)?`")
SET_FLAG = re.compile(r"--set(?:-string|-file|-json)?[ =]+([A-Za-z_][A-Za-z0-9_.]*)(?:\[\d+\])?[=.\[]")


def leaves(tree, prefix=""):
    for key, value in tree.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict) and value:
            yield from leaves(value, path + ".")
        else:
            yield path


def is_set(tree, path):
    node = tree
    for part in path.split("."):
        if not isinstance(node, dict):
            # Below a scalar or a list: the template walks into what the
            # operator wrote under a key values.yaml sets.
            return True
        if part not in node:
            return False
        node = node[part]
    return True


def under(path, names):
    """Whether `path` or one of its ancestors is in `names`."""
    parts = path.split(".")
    return any(".".join(parts[:i]) in names for i in range(1, len(parts) + 1))


def templates(chart):
    return "\n".join(
        f.read_text()
        for f in sorted((chart / "templates").rglob("*"))
        if f.is_file() and f.suffix in (".yaml", ".yml", ".tpl", ".txt")
    )


def docs_names():
    named, flags = set(), set()
    for page in sorted(DOCS.rglob("*.md")):
        text = page.read_text()
        flags.update((key, page.relative_to(DOCS).as_posix()) for key in SET_FLAG.findall(text))
        if not re.search(r"helm|values\.yaml", text, re.IGNORECASE):
            continue
        named.update(TICKED.findall(text))
        named.update(SET_FLAG.findall(text))
    return named, flags


def self_test():
    """The readers tell a read from a near miss, or the gate means nothing."""
    if [m for m in READ.findall("{{ .Values.a.b }} {{ $.Values.c }}")] != [".a.b", ".c"]:
        return "the template reader misses `.Values` or `$.Values`"
    if COMPUTED.findall('{{- $_ := set .Values.webhook "issued" (dict) -}}') != [(".webhook", "issued")]:
        return "the computed-value reader misses `set .Values.<path> \"<key>\"`"
    if not under("a.b.c", {"a.b"}) or under("a.bc", {"a.b"}):
        return "the ancestor test treats a sibling as an ancestor"
    if SET_FLAG.findall("--set daemonset.x.y=1 --set-string a.b[0]=c") != ["daemonset.x.y", "a.b"]:
        return "the --set reader misses a key"
    return None


def main():
    broken = self_test()
    if broken:
        print(broken, file=sys.stderr)
        return 1

    problems = []
    missing_trees = [str(p) for p in [*CHARTS.values(), DOCS] if not p.is_dir()]
    if missing_trees:
        for p in missing_trees:
            print(f"{p} is not checked out beside this repository", file=sys.stderr)
        return 1

    named, flags = docs_names()
    surfaces = {}
    all_set = []
    for chart, root in CHARTS.items():
        values = yaml.safe_load((root / "values.yaml").read_text()) or {}
        all_set.append(values)
        text = templates(root)
        reads = {m.lstrip(".") for m in READ.findall(text)}
        computed = {f"{p.lstrip('.')}.{k}".lstrip(".") for p, k in COMPUTED.findall(text)}
        for path in sorted(reads):
            if not is_set(values, path) and not under(path, computed):
                problems.append(
                    f"{chart}: a template reads .Values.{path}, which values.yaml does not set"
                )
        for leaf in leaves(values):
            missing = []
            if not (under(leaf, reads) or any(r.startswith(leaf + ".") for r in reads)):
                missing.append("no template reads it")
            if not under(leaf, named):
                missing.append("no docs page about the charts names it")
            surfaces[f"{chart} {leaf}"] = missing

    for key, page in sorted(flags):
        if not any(is_set(values, key) for values in all_set):
            problems.append(f"docs/{page} passes --set {key}, which no chart sets")

    if len(surfaces) < FLOOR:
        problems.append(f"only {len(surfaces)} chart values read: the scanner no longer matches")

    manifest = tomllib.loads(MANIFEST.read_text()) if MANIFEST.is_file() else {}
    ceiling = int(manifest.get("gap_ceiling", 0))
    lines = manifest.get("surfaces") or {}

    by_scan = by_reason = gaps = 0
    for key, missing in surfaces.items():
        line = lines.get(key)
        if not missing:
            by_scan += 1
            if line is not None:
                problems.append(f"stale line {key!r}: a template reads it and the docs name it")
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
    for key in sorted(set(lines) - set(surfaces)):
        problems.append(f"stale line {key!r}: no such chart value any more")
    if gaps != ceiling:
        problems.append(f"{gaps} gap lines, gap_ceiling is {ceiling}")

    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        return 1
    print(
        f"release/chart-values: {len(surfaces)} surfaces, {by_scan} by scan, 0 by suite, "
        f"{by_reason} by reason, {gaps} gaps (ceiling {ceiling})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
