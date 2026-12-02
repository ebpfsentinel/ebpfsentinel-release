# Centralized code security

Signing proves an artifact is the one we built. It says nothing about whether
what we built was safe to ship. That is this lane's job, and it is centralized
here for one reason: **a repository must not be able to lower its own bar.**

Every product repo could run `cargo audit` itself - they already do. What they
could also do is add an `ignore = ["RUSTSEC-…"]`, flip `unknown-git` to
`allow`, or delete the job, in a PR reviewed by whoever happened to be around.
With the policy here, each of those changes is a PR against the trust anchor,
gated by CODEOWNERS and the branch protection in
[`REPO-HARDENING.md`](REPO-HARDENING.md).

## What runs

Reusable workflow: [`.github/workflows/security-scan.yml`](../.github/workflows/security-scan.yml).

| Lane | Catches | Default |
|---|---|---|
| Dependency policy floor | a `deny.toml` weakened relative to central policy | always |
| `cargo audit --deny warnings` | known RUSTSEC advisories in the lockfile | always |
| `cargo deny check` | licenses, bans, sources, duplicate versions | always |
| Secret scan (gitleaks, full history) | credentials committed at any point, including ones later deleted | on |
| Dependency review | a PR *introducing* a high-severity dependency | on (PRs) |
| CodeQL | code-level vulnerability patterns | off |
| OpenSSF Scorecard | repository-posture regressions | off |

CodeQL is off by default: its Rust support is recent, and the dependency lanes
plus the repo's own `clippy -D warnings` carry more weight per minute of CI.
Turn it on per repo when you want the Security-tab findings.

Scorecard is off because it only works on public repositories, and
`scorecard-publish` is *separately* off because publishing makes the repo's
posture readable by anyone - a reasonable default for an OSS project, not one
to enable silently on a repo that just became public.

## Adopting it

Each product repository (ebpfsentinel, -enterprise, -operator, -dashboard,
anomstream) calls it from `.github/workflows/security-policy-central.yml`, every
input written out; the two public ones turn CodeQL and Scorecard on, none
publishes. `scripts/audit-workflow-inputs.py`, run by `surfaces.yml` against
their main branches, fails when an input stops being passed.

GitHub resolves a reusable workflow before any job runs, so a call at a tag that
does not exist fails the whole run with a workflow file issue, whatever the
code. The call therefore sits in a dispatch-only file, and
`.github/workflows/security-policy.yml` starts it: it asks for the tag `v1` of
this repository first, passes with a notice while the tag is absent, and
otherwise dispatches the central file on the same ref. The shape:

```yaml
# .github/workflows/security-policy-central.yml
name: security-policy-central
on:
  workflow_dispatch:

permissions: {}

jobs:
  central:
    permissions:
      contents: read
      security-events: write
      pull-requests: read
    uses: ebpfsentinel/ebpfsentinel-release/.github/workflows/security-scan.yml@v1
    with:
      workspace: .
```

```yaml
# .github/workflows/security-policy.yml
name: security-policy
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "23 6 * * 1"   # advisories appear without anyone pushing
  workflow_dispatch:

jobs:
  anchor:
    permissions:
      actions: write
    steps:
      - run: |
          gh api repos/ebpfsentinel/ebpfsentinel-release/git/ref/tags/v1 --silent || {
            echo "::notice::no tag v1 yet"; exit 0; }
          gh workflow run security-policy-central.yml --ref "$REF"
```

The weekly schedule matters more than it looks: a lockfile that was clean on
merge is not clean forever, and nothing about a quiet repository makes it safe.

## The dependency policy floor

[`configs/deny-baseline.toml`](../configs/deny-baseline.toml) defines the part
of a `deny.toml` that may not differ between workspaces, and
[`scripts/check-deny-policy.py`](../scripts/check-deny-policy.py) enforces it:

- `[graph] all-features = true` - an advisory reachable only through an
  optional feature is still an advisory.
- `[advisories] ignore` empty, unless granted below.
- `[sources] unknown-registry`/`unknown-git` = `deny`, `allow-git` empty.
- `[bans] wildcards = deny`.
- `[licenses] allow` ⊆ the approved superset.

Everything else stays per-workspace, because the license sets legitimately
differ: AGPL for OSS, `LicenseRef-Proprietary` for Enterprise, the operator
and the dashboard, Apache-2.0 for anomstream.

Run it locally exactly as CI does:

```bash
./scripts/check-deny-policy.py ../ebpfsentinel/deny.toml --workspace ebpfsentinel
```

## Exceptions

An advisory that genuinely does not apply, or an unmaintained transitive crate
waiting on an upstream bump, is granted in `[[require.exceptions]]` - in *this*
repo, with a `reason` and a mandatory `expires`:

None is granted today. The shape, for when one is needed:

```toml
[[require.exceptions]]
workspace = "ebpfsentinel-operator"
rule = "advisories_ignore"
value = "RUSTSEC-2025-0012"
reason = "backoff unmaintained, transitive via the kube 0.98 ecosystem; resolves on the next kube major bump"
expires = "2027-04-30"
```

Three properties are deliberate. **A grant the workspace no longer uses fails** -
it reads as an exception still in force and would quietly cover the same
advisory if it came back, so it is removed rather than left to expire.
**Expiry is enforced** - past the date the grant
stops applying and the workspace fails again, so a temporary waiver cannot
become permanent by inattention. And **granted exceptions are printed on every
successful run**, because a green check that hides what it waived is how an
exception survives for three years without anyone deciding it should.

Requesting one is a PR here. Rejecting one is a normal outcome: the alternative
to a waiver is usually a dependency bump, and that is the outcome we want.
