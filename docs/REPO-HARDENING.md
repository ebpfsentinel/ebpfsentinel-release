# Hardening the trust anchor

Every guarantee this repo makes reduces to one assumption: **what is on the
`v*` tags is what we put there**. Nothing in Sigstore, Kyverno or the dual
signatures protects against an attacker who can push to this repository - they
would simply sign their artifact with our identity, legitimately.

So the controls below are not hygiene. They are the actual root of trust, and
they live in GitHub settings, not in code. This document exists so they can be
*audited*: each one states what it prevents and how to check it.

`scripts/guard.sh` (run by [`guard.yml`](../.github/workflows/guard.yml) on
every PR) enforces the invariants that *are* expressible in the repo. The rest
of this page is what only a repo admin can set.

---

## 1. Branch protection on `main`

| Setting | Value | Prevents |
|---|---|---|
| Require a pull request before merging | on | direct push of a malicious workflow |
| Required approvals | ≥ 1 (2 once there is a second maintainer) | a single compromised account shipping a change |
| Require review from Code Owners | on | a change to `.github/workflows/` or `policy/` merged without the owner |
| Dismiss stale approvals on new commits | on | approve-then-swap |
| Require status checks: `guard` | on | merging with a drifted invariant |
| Require branches up to date before merging | on | a merge that silently reverts a fix |
| Require signed commits | on | commits attributed to a maintainer who did not write them |
| Require linear history | on | a merge commit smuggling unreviewed content |
| Block force pushes / deletions | on | rewriting the reviewed history |
| Include administrators | **on** | the whole table above being bypassable by the one account most worth stealing |

`Include administrators` is the one people turn off. Leave it on: an admin who
needs an exception can disable the rule deliberately, and that action is
logged.

## 2. Tag protection on `v*`

Consumers pin `…/sign-image.yml@v1`. That tag is a **mutable pointer** -
whoever can move it controls what runs inside every product repo's signing job.

Create a **ruleset** targeting tags matching `v*`:

- Restrict creations to the release owners.
- Block updates (a `v1` bump is deliberate: delete + recreate, reviewed).
- Block deletions.
- Require signed commits on the target.

Create a second one, the same four rules, targeting tags matching
`content-v*`. A content tag is the identity a content bundle is verified
against and the only ref the `content-signing` environment releases its keys
to, so whoever can create one can ask for a signature over a rule set. It is a
separate namespace on purpose: `v*` is followed by every caller of the
reusable signing workflows, and a content tag must never be mistaken for one.

```bash
gh api repos/ebpfsentinel/ebpfsentinel-release/rulesets --jq '.[] | {name, target, enforcement}'
```

The `@v1` design is a trade-off we accept: consumers get security fixes without
a PR in eight repos, at the cost of a pointer we must guard. Anyone wanting the
stricter posture can pin `@<sha>` in their own repo instead - the caller
allowlist still applies, only the published Kyverno identity regexp expects a
tag, so a SHA-pinned caller must adjust their own verification.

## 3. Environment approval on every `id-token: write` job

An OIDC token minted by this repo *is* the signing identity. Any job that can
mint one can sign anything.

Create an Environment named `release-signing`:

- **Required reviewers**: the release owners, with *Prevent self-review* on
  as soon as there is more than one of them.
- **Wait timer**: 10 minutes. Long enough to cancel a run somebody did not
  mean to start, short enough not to matter for one that was meant.
- **Deployment branches and tags**: `main` only. `issue-measurements` and
  `issue-revocations` sign through `sign-blob.yml`, which refuses any caller
  ref but `refs/heads/main`, so releasing the keys to a `v*` tag would hand
  them to a run that cannot complete.
- Hold the `RELEASE_SIGNING_KEY_*` secrets at the *environment* level, not the
  repository level, so a workflow run from an unapproved ref cannot read them.
  `SIBLING_READER_PRIVATE_KEY` is deliberately not held there: the build
  workflows run on every release and cannot be reviewer-gated per run, so the
  same value has to be readable at repository level anyway, and an environment
  copy of it would gate nothing while suggesting it did.

Then reference it from the operational workflows:

```yaml
jobs:
  issue:
    environment: release-signing
```

> Note the asymmetry: the two reusable signing workflows
> (`sign-image.yml`, `sign-blob.yml`) deliberately do **not** use an
> environment: they are called once per artifact by `cut-release.yml`, and a
> human approval on each of the dozen signatures in one release run would be
> unworkable. Their control is the `ALLOWED_CALLERS` gate, a caller-ref gate
> refusing any run not dispatched on `refs/heads/main`, plus
> verification-time repository pinning. The
> operational workflows (`issue-measurements`, `issue-revocations`) are
> low-frequency and human-triggered, so they take the approval.

### The content-signing environment

Content is cut far more often than a release is, so its pair lives apart from
the release one and is released by a different rule.

Create an Environment named `content-signing`:

- **Required reviewers**: the release owners, as for `release-signing`.
- **Wait timer**: 10 minutes.
- **Deployment branches and tags**: tags matching `content-v*` only, never a
  branch. `publish-content` signs only on `refs/tags/content-v<N>`, N being the
  bundle it cuts, and refuses any other ref before it asks for a key; the
  keyless identity a reader pins is that tag.
- Hold `CONTENT_SIGNING_KEY_ED25519` and `CONTENT_SIGNING_KEY_MLDSA` here and
  nowhere else: never at repository level and never in `release-signing`, and
  no release key in this one. A key used every week must not be the key that
  says what a binary is.

Only the `sign` job of `publish-content` names it. The `cut` job before it
builds the signer and the bundle with no secret and no OIDC token, so a dry run
from a branch is possible and is handed nothing.

### Immutable releases stay off, deliberately

GitHub's *immutable releases* setting is repository-wide, and two releases here
are replaced on purpose: `revocations/current` is the pointer consumers poll,
and a measurements reissue moves the previous release to
`measurements/v<version>-superseded-<stamp>` before publishing the new one.
Turning the setting on would make revocation impossible, which is the one
control that stops an artifact already in the field. What it would have
guaranteed is held elsewhere: a product release (`v<version>`) is never
replaced once published (`cut-release.yml` refuses), the digests it shipped
are recorded in its `images-<version>.lock` asset and signed into the
measurements, and every signature is in Rekor whatever happens to a release.

## 4. Actions configuration

| Setting | Value | Prevents |
|---|---|---|
| Actions permissions | *Allow select actions*: this org + the SHA-pinned third parties | a typosquatted action entering via a PR |
| Fork pull request workflows | *Require approval for all outside collaborators* | a drive-by PR running code with repo context |
| Send write tokens to workflows from fork PRs | off | a fork PR obtaining a write token |
| Default `GITHUB_TOKEN` permissions | **read-only** | a workflow that forgot its `permissions:` block getting write |
| Allow GitHub Actions to create/approve PRs | off | a workflow self-approving |
| Self-hosted runners | **none** | a persistent runner retaining secrets between jobs |

Every workflow here also declares `permissions: {}` at the top level and grants
the minimum per job. Keep it that way - it is the difference between a bug in
one job and a repo-wide write.

## 5. Secrets

- Every secret, variable and environment a workflow here reads is listed once,
  with the workflows that read it, what it is for and who sets it, in the
  prerequisites table of [`RELEASES.md`](RELEASES.md#one-time-prerequisites);
  `scripts/guard.sh` fails when a workflow and that table disagree. Image and
  blob signing is keyless and needs **no** stored secret.
- The private siblings are read through the organisation's GitHub App,
  installed with `contents: read` and nothing else: its private key is the
  secret `SIBLING_READER_PRIVATE_KEY`, its client ID the variable
  `SIBLING_READER_CLIENT_ID`. Each job that checks out another repository
  mints its own token from the key, scoped to the repositories that job reads,
  revoked when the job ends and expired after an hour in any case; the job
  sees it as `SIBLING_READ_TOKEN`. The App replaced a fine-grained personal
  token on 2026-12-11: that token belonged to a person, expired on a date
  someone had to remember, and read every sibling from every job for as long
  as it lived. The same App, under the same two names, serves every repository
  that reads a private sibling, so there is one key to rotate. In this
  repository it checks out the component repositories and downloads the
  license tool. Those were two secrets until the second one's scope turned out
  to be a subset of the first's: both needed `contents: read` on
  `ebpfsentinel-enterprise`, and the wider of the two already sat ungated at
  repository level, so the narrower one behind the environment gate was
  protecting nothing that was not already reachable.
- License signing keys are **never** stored here or in any CI system - see
  [`KEY-MANAGEMENT.md`](KEY-MANAGEMENT.md).
- Enable **secret scanning** and **push protection** on the repo.

```bash
gh api repos/ebpfsentinel/ebpfsentinel-release --jq '.security_and_analysis'
```

## 6. Accounts and organization

- 2FA required org-wide, hardware keys or passkeys for anyone with write here.
- The release owners are the smallest set that can operate the release; review
  it whenever someone changes role.
- Org-level: block PATs with write access to this repo where possible, and
  require approval for OAuth/GitHub App installations.
- No outside collaborators. No bot with write access except Dependabot
  (which opens PRs; it does not merge them).

## 7. Dependabot

[`dependabot.yml`](../.github/dependabot.yml) opens weekly `github-actions`
PRs. SHA pinning without it means pinning to a version that stops receiving
security fixes - the pin is only safe because something proposes the moves.
Dependabot PRs go through the same review as any other; `guard.sh` re-checks
that the new pin is a SHA.

## 8. Audit

Quarterly, and after any personnel change:

```bash
# Invariants that live in the repo
./scripts/guard.sh

# Who can write, and how the branch is protected
gh api repos/ebpfsentinel/ebpfsentinel-release/collaborators --jq '.[] | {login, permissions}'
gh api repos/ebpfsentinel/ebpfsentinel-release/branches/main/protection

# What the v* tags point at, and whether anything moved
git ls-remote --tags origin 'v*'

# Signing events: every OIDC certificate we ever minted is in Rekor
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/ebpfsentinel/ebpfsentinel-release/' \
  ghcr.io/ebpfsentinel/<component>:<tag>
```

The last one is the property worth internalizing: the transparency log means a
signature minted with a stolen identity **cannot be hidden**. Detection is
possible even when prevention failed - but only if someone looks.

## 9. If the identity is compromised

1. Revoke the affected digests - [`REVOCATION.md`](REVOCATION.md). This is the
   only control that stops artifacts already in the field.
2. Rotate the release signing keys - [`KEY-MANAGEMENT.md`](KEY-MANAGEMENT.md).
3. Delete and recreate `v1` from a reviewed commit; audit every workflow file
   in the range.
4. Search Rekor for signatures under our identity that do not correspond to a
   release we made, and revoke each one.
5. Publish an advisory. Customers pinning digests are unaffected by anything
   published after their pin - say so explicitly, it is the question they
   will ask.

## 10. If Sigstore is down

Fulcio issues the certificate and Rekor records it, so a release cannot be
signed while either is unavailable. That is the intended failure: there is no
fallback to a long-lived key, because a key kept for emergencies is a key
that can sign on any other day as well.

- **Signing**: `cut-release.yml` fails in its signing jobs and publishes
  nothing, since the publish job needs them. Re-run the failed jobs once
  <https://status.sigstore.dev> is green; the release is still a draft, so the
  rerun replaces its assets.
- **Verification**: every signature and attestation carries its Rekor
  inclusion bundle, and `cosign verify` and the admission policies check it
  offline, so an outage does not stop a customer admitting an image signed
  before it.
- **Re-scan**: a missed `rescan-images.yml` run costs a week of margin on the
  30-day scan-age rule. Dispatch it by hand once Sigstore is back.
