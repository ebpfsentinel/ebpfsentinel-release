# Cutting a release

Several repositories ship as one product, and **this is the only one that
builds it**. Component repositories hold source and run their own CI; they do
not produce anything a customer can install. Every tarball, every image, every
crate version and every signature comes out of one `cut-release` run here.

That is deliberate. A customer who has to visit five repositories to assemble
one deployment has no way to tell which combination we actually tested, and a
component that publishes on its own is a component that can quietly miss the
signed inventory because nobody remembered to add it to a list. When the only
thing that can publish a component of the product is a release run, the signed
inventory is complete by construction rather than by discipline.

So each release is declared once, in `releases/<version>.yaml`, and every
workflow reads it. The manifest is not documentation that can drift from
reality: if a component is not in it, it does not get built, does not get
measured, does not get signed and does not appear in the changelog.

Components carry their own versions - they ship on their own cadence, and a
single train version would force a bump on four repositories because one of
them changed. The manifest is what states which versions belong together, and
`ref` is what states which commit of each one was built.

## Steps

1. **Write the release notes.** Each component's notes live in
   `changelogs/<component>.md`. Rename its `## [Unreleased]` section to the
   version that component is about to ship. The product repositories carry no
   `CHANGELOG.md`; this is the source of truth.

2. **Declare the release.** Copy the template, fill it in, validate:

   ```bash
   cp releases/TEMPLATE.yaml releases/2026.6.1.yaml
   $EDITOR releases/2026.6.1.yaml
   ./scripts/check-release-manifest.py releases/2026.6.1.yaml
   ```

   Each component needs a `ref`: the full 40-character commit sha to build.
   Take it from the checkout you tested, not from a branch name, which moves:

   ```bash
   git -C ../ebpfsentinel rev-parse origin/main
   ```

   A component whose version fixes a published advisory lists it under
   `fixes:`, by its public identifier (`CVE-YYYY-NNNN`, `GHSA-xxxx-xxxx-xxxx`
   or `RUSTSEC-YYYY-NNNN`) and, where the flaw did not always exist, the first
   version of the component that carried it as `introduced`. Left out, every
   earlier version is stated to carry it, so write `introduced` whenever it is
   known: a console reading the index tells the operator of an older host to
   act on it.

   ```yaml
   fixes:
     - id: GHSA-2c3v-xm4p-9f8w
       introduced: "2026.4.0"
   ```

   The check fails if a declared component has no notes for the version it
   declares, if a `ref` is missing or is not a full sha, or if a `fixes`
   entry names an identifier in none of those three forms, lists one twice,
   or gives an `introduced` that is not older than the version. Open it as a PR:
   this is the moment the release becomes real, and the review is a review of
   the whole product, not of one repo's diff.

3. **Cut it.** Run `cut-release` with the version. It reads the manifest, then
   calls one build workflow per component - `build-ebpfsentinel`,
   `build-enterprise`, `build-operator`, `build-dashboard`, `build-anomstream`.
   Each checks its component out at the pinned `ref`, compiles it, pushes and
   signs its images, and uploads its tarballs as run artifacts. The final
   `publish` job checks that every binary and every image the manifest declares
   actually exists, then creates ONE draft release `v<version>` here with the
   aggregated notes.

   Before either edition's build, `cut-release` runs `build-ebpf` once: it
   builds the kernel programs, signs their loaders with a key made in that job
   and shredded at its end, and uploads the objects with the certificate as
   the run artifact `ebpfsentinel-ebpf-programs`. `build-ebpfsentinel` and
   `build-enterprise` both download it, so both editions ship the same objects
   and the same certificate, whose digest the measurements record
   ([KEY-MANAGEMENT.md](KEY-MANAGEMENT.md#the-kernel-program-loaders-key)).

   `build-enterprise` cuts the enterprise agent twice from the one pinned
   commit: the standard build and the FIPS edition, whose TLS and signatures
   go through the AWS-LC FIPS module (the `fips` cargo feature, which turns on
   `aws-lc-rs/fips`; Go and CMake are in the builder image for it). The FIPS
   edition is its own tarball, `ebpfsentinel-enterprise-fips-<version>-linux-<arch>.tar.gz`,
   and its own image, `ghcr.io/ebpfsentinel/ebpfsentinel-enterprise-fips`,
   signed by the same workflows, listed in `enterprise-SHA256SUMS`, compared
   executable by executable against its tarball before signing, and declared
   in the manifest as binaries with `variant: fips`, which the measurements
   record as `<binary>-fips-<arch>`. The module and its certificate are named
   once, in the workflow's `FIPS_MODULE` and `FIPS_CERTIFICATE`, and from
   there in the tarball's `FIPS-MODULE.txt` and the image labels. Both were
   checked against the `aws-lc-fips-sys` version in `FIPS_SYS_CRATE`, and the
   build refuses an enterprise lock file pinning another one: a bump is read
   against the NIST CMVP listing, and the three lines change together.

   `build-ebpfsentinel` also packages the demo lab from the same pinned commit,
   as `ebpfsentinel-demo.tar.gz`, and puts it in the blob bundle with the
   tarballs so it is signed and listed in `ebpfsentinel-SHA256SUMS` like them. Everything a
   reader runs is retrieved here, the lab included, and it is the one asset
   whose name carries no version: it is fetched before anybody has chosen a
   release, so `releases/latest/download/` has to resolve, and the version it
   came from travels inside it as an `.env` pinning `EBPFSENTINEL_TAG`. It
   carries the agent's seccomp profile as a file rather than the link the
   checkout holds, and the job fails if anything in it points outside the
   directory. It is not in the measurements manifest, which inventories
   binaries.

   The Docker deployment ships the same way, as two standalone files in that
   bundle: `compose.yaml`, which runs the published agent and warden images,
   and `ebpfsentinel-agent.json`, the agent's seccomp profile, which the agent
   cannot run without since it holds no capability. Both names carry no
   version, so a reader saves them side by side exactly as the compose file
   names them; the source names the images at `0.0.0-dev` and the build stamps
   the release version over it, so a file from release N runs release N.
   `scripts/check-container-assets.sh` fails the build if the profile is not
   the agent repository's `dist/seccomp` copy byte for byte, or if the compose
   file names a build context, a path outside its directory, the placeholder
   tag or an image outside this release. The systemd tarball does not carry
   the profile: it applies to containers only.

   `build-enterprise` puts the same pair inside each enterprise tarball,
   `compose.yaml` naming the enterprise images and the profile, beside the
   configuration they mount, so an unpacked tarball runs as it is. The
   enterprise profile is checked against the agent repository's at the
   commit the enterprise image builds on, with the same script, and the build
   fails if either file is missing. They stay inside the tarball rather than
   beside it, because the agent's two asset names are already taken in the
   release.

   It also builds the native packages from that same commit, a `.deb` and an
   `.rpm` per architecture, and they ride the same bundle, so they are
   checksummed and signed with the tarballs rather than beside them. A host
   that installs with `apt` or `dnf` gets a file it can verify exactly as the
   tarball is verified.

   `build-operator` packages the operator's samples, one resource per kind
   from its `config/samples` at the pinned commit, as
   `ebpfsentinel-operator-samples.tar.gz`, in a bundle of its own signed and
   published as `operator-SHA256SUMS`. The operator documentation installs
   agents and policies from it, so a reader never needs the operator
   repository. Like the lab, the name carries no version and the job fails
   if anything in it is a link or not a resource.

   `build-operator` builds the operator image once per architecture, amd64
   and arm64 each on a runner of its own, and assembles one index under the
   operator version; the signature, the SBOM and the provenance name that
   index. It compiles in the agent and enterprise versions the manifest
   declares, the tag an agent, warden or PKCS#11 bridge image runs when its
   resource names none, so it refuses a manifest that lacks either of those
   two components.

   The build workflows are *called*, not dispatched, so everything happens in a
   single run: artifacts are already in scope, there is nothing to poll for and
   no token with write access to this repository sitting in another repo's
   secrets.

   `dry-run` compiles everything and pushes none of it - no image, no crate, no
   release. Use it to prove a manifest builds before the version numbers become
   permanent.

   Before it creates or publishes the release, the publish job verifies what
   it is about to publish with the command a customer runs: `policy/verify.sh
   sums` on every `<bundle>-SHA256SUMS` against its `.sig` and `.crt`, then
   `sha256sum --strict -c` on the files each lists, a check that every tarball
   the manifest declares is in a signed checksum file, and `policy/verify.sh
   image` on every image at the digest `images-<version>.lock` records. A
   wrong signing subject, a renamed file or a missing signature fails the run
   there, before the release exists, rather than once it is `latest`.
   `scripts/guard.sh` fails if that step moves after `gh release create`.

4. **Review the draft and publish it** as the latest release:
   `gh release edit v<version> --draft=false --latest`. The product release
   is the only one ever marked latest, because `releases/latest/download/`
   serves its demo lab and compose file: `cut-release` run with `draft`
   unchecked publishes with `--latest`, and the measurements and revocation
   releases are created with `--latest=false`, so issuing them afterwards
   never moves the pointer. `scripts/guard.sh` fails on any `gh release
   create` in a workflow or script that does not say `--latest` one way or
   the other.

5. **Issue the measurements.** Run `issue-measurements` with the same version.
   It reads the manifest and produces one signed release containing:

   | Asset | What it is |
   |---|---|
   | `measurements.json` | the same inventory, unsigned, as it was before signing |
   | `measurements.signed` | dual-signed inventory of every binary sha256, every kernel program object sha256 (`ebpf/<file>-<arch>`), image digest and crate checksum |
   | `release-<version>.yaml` | the manifest itself - the compatibility matrix |
   | `CHANGELOG-<version>.md` | every component's release notes, aggregated |
   | `sboms-<version>.tar.gz` | each image's SBOM, verified against the signing identity |
   | `SHA256SUMS{,.sig,.crt,.bundle}` | keyless signature covering every file in this table |
   | `<file>{.sig,.crt,.bundle}` | each file's own keyless signature, the `.bundle` for offline checks |
   | `release-signing-*.pub` | the public keys, so air-gapped verification needs no network |
   | `license-signing*.pub` | the pair that says a customer `.lic` is ours |
   | `content-signing-*.pub` | the pair that says a content bundle is ours |
   | `verify.sh` | the command that checks every signature above against its signing identity |
   | `cosign-public.md` | the signing identities and the raw cosign commands, for a reader who writes their own check |

   `scripts/guard.sh` fails when the step that stages these files copies one
   the table does not name.

   `measurements.signed` is also what the enterprise agent of this release
   checks itself against before it runs an enterprise feature: a release
   build carries the release signing keys, and without the manifest it runs
   the open source feature set, licence or not. It cannot sit in the tarball
   or the image, which it measures, so the operator downloads it from
   `measurements/v<version>` and hands it over where the installation names
   it: `--set-file measurements.signed=...` on the chart,
   `./measurements.signed` beside the Compose file, the unpacked tarball
   directory for `install.sh` (which puts it at
   `/etc/ebpfsentinel/measurements.signed`, where the systemd unit points).

   The product release `v<version>` itself carries one checksum file per
   signed bundle, `<bundle>-SHA256SUMS{,.sig,.crt}`, because each bundle is
   signed separately and one shared name would keep only the last. It also
   carries `images-<version>.lock`, the digest every declared image tag
   resolved to at cut time; `issue-measurements` refuses a tag that has moved
   since.

6. **Publish the package repositories.** Run `publish-package-repository`
   with the same version. It takes the `.deb` and `.rpm` assets of the
   published release, checks them against the signed `SHA256SUMS`, and
   rebuilds the apt and dnf indexes over the whole pool, so previous versions
   stay installable. It is a separate run because an index covers every
   version ever published rather than this one. Runbook:
   [`PACKAGE-REPOSITORY.md`](PACKAGE-REPOSITORY.md).

7. **Flip `status` to `stable`** when the release has soaked, in a second PR.
   The same PR commits `releases/<version>.sums`, every `<bundle>-SHA256SUMS`
   of the published release concatenated after its signature has been
   checked. The bundles are the ones that ship tarballs (`ebpfsentinel`,
   `enterprise`, `operator`; the dashboard ships images only and anomstream a
   crate), and the list is read off the release so a release that leaves a
   component out still verifies:

   ```bash
   bundles="$(gh release view "v$REL" --json assets \
     -q '.assets[].name | select(endswith("-SHA256SUMS")) | rtrimstr("-SHA256SUMS")')"
   for f in $bundles; do
     gh release download "v$REL" -p "$f-SHA256SUMS*"
     cosign verify-blob --certificate "$f-SHA256SUMS.crt" \
       --signature "$f-SHA256SUMS.sig" \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com \
       --certificate-identity-regexp '^https://github[.]com/ebpfsentinel/ebpfsentinel-release/[.]github/workflows/sign-blob[.]yml@refs/tags/v.*$' \
       --certificate-github-workflow-repository ebpfsentinel/ebpfsentinel-release \
       "$f-SHA256SUMS"
   done
   for f in $bundles; do cat "$f-SHA256SUMS"; done > "releases/$REL.sums"
   ./scripts/emit-release-index.py > /dev/null
   ```

   `scripts/emit-release-index.py` turns the manifests and those files into
   the index the customer portal vendors: each listed release, the name of
   every asset and the checksum it carries. The portal reproduces them beside
   a link to the asset here and hosts no copy, so a release without its
   `.sums` file is still shown, with each checksum left to the signed file.
   A yanked manifest drops out of the index. Each component also carries the
   notes of its version from `changelogs/<name>.md`, sorted into security,
   features and fixes, and the release carries its `breaking_changes` as
   upgrade notes: the portal shows a customer the span between the version
   their agents report and the recommended release, so a breaking change left
   out of the manifest is one nobody upgrading is told about. A changelog
   heading the index has no group for fails `guard.sh` on the pull request
   that adds it. Each component carries its `fixes` too, every advisory with
   its `introduced` version or null: the dashboard compares them with the
   version each host reports and says which host runs a version a newer
   release fixes, naming the advisory and the release.

8. **Freeze the documentation for it.** Once the manifest is `stable`, run
   `npm run version:cut -- <version>` in `ebpfsentinel-docs`, with the
   product trees checked out at the manifest's refs, and commit
   `versions.json`, `versioned_docs/` and `versioned_sidebars/`. Its CI
   (`check:doc-versions`) fails while a stable manifest has no snapshot. The
   docs deploy to `docs.ebpfsentinel.io` lands before the website's next
   deploy: the website refuses to publish while a docs page it links does not
   answer.

9. **Pack the documentation for estates without internet.** Run
   `publish-docs-bundle.yml` with the same version once the snapshot of step 8
   is on the docs main branch. It builds the site the snapshot serves at its
   root, packs it as `ebpfsentinel-docs-<version>.tar.gz`, signs it through
   `sign-blob.yml` and attaches it to the release with
   `ebpfsentinel-docs-SHA256SUMS`. Every error the agent prints names
   `https://docs.ebpfsentinel.io/errors/<code>`; an estate that cannot reach
   it reads the same page from the bundle, served by any static file server.
   The run refuses a manifest that is not `stable` and a docs tree whose
   `versions.json` does not name the release first.

If one component fails to build, fix it, update its `ref` in the manifest, and
re-run `cut-release` with `only: <component>` rather than rebuilding the whole
set.

## One-time prerequisites

This table names every secret, variable and environment a workflow here
reads, and nothing else. `scripts/guard.sh` fails when a workflow reads one
the table does not list, when the table lists one no workflow reads, or when
the *Read by* column disagrees with the workflows. `GITHUB_TOKEN` is not in
it: GitHub mints it for every run. The two settings at the bottom are not
read by name, but a release fails without them.

| Name | Kind | Read by | What for | Who sets it |
|---|---|---|---|---|
| `SIBLING_READER_PRIVATE_KEY` | secret | `build-anomstream.yml`, `build-dashboard.yml`, `build-ebpf.yml`, `build-ebpfsentinel.yml`, `build-enterprise.yml`, `build-operator.yml`, `build-tls-offsets.yml`, `cut-release.yml`, `publish-content.yml`, `publish-docs-bundle.yml`, `surfaces.yml` | the private key of the organisation's GitHub App that reads the private siblings. Each job that checks out another repository mints from it, through `actions/create-github-app-token`, a token scoped to `contents: read` on the repositories that job reads, exported to the job as `SIBLING_READ_TOKEN`; GitHub revokes it when the job ends and it lapses after an hour anyway. With it the builds check out the component repositories at the pinned commits, `surfaces.yml` checks out the four chart repositories and the docs at their main branch to hold every chart value read and documented, and the two content workflows check out the enterprise tree the signer and the offset resolver are built from: `GITHUB_TOKEN` cannot read another repository, and enterprise and dashboard are private. The same App, under the same two names, is used by every other repository that reads a private sibling; it belongs to the organisation, so no person's account stands behind a build. `cut-release.yml` only passes it to the build workflows it calls. Repository level, not in an environment ([`REPO-HARDENING.md`](REPO-HARDENING.md#3-environment-approval-on-every-id-token-write-job)). | release owner, repository settings |
| `SIBLING_READER_CLIENT_ID` | variable | `build-anomstream.yml`, `build-dashboard.yml`, `build-ebpf.yml`, `build-ebpfsentinel.yml`, `build-enterprise.yml`, `build-operator.yml`, `build-tls-offsets.yml`, `publish-content.yml`, `publish-docs-bundle.yml`, `surfaces.yml` | the client ID of that GitHub App, which names the App the private key above signs for. Not a secret. | release owner, repository settings |
| `release-signing` | environment | `issue-measurements.yml`, `issue-revocations.yml` | releases the release signing keys only to a run a release owner approved, from `main` only, after the wait timer: both workflows sign through `sign-blob.yml`, which refuses any caller ref but `refs/heads/main`, so a run from a tag would receive the keys and could never finish. Settings in [`REPO-HARDENING.md`](REPO-HARDENING.md#3-environment-approval-on-every-id-token-write-job). | release owner, repository environments |
| `RELEASE_SIGNING_KEY_ED25519` | environment secret (`release-signing`) | `issue-measurements.yml`, `issue-revocations.yml` | the Ed25519 half of the release signing pair, file content: dual-signs `measurements.signed` and the revocation list. Never at repository level. | release owner, after the key ceremony ([`KEY-MANAGEMENT.md`](KEY-MANAGEMENT.md#generating-the-release-signing-pair)) |
| `RELEASE_SIGNING_KEY_MLDSA` | environment secret (`release-signing`) | `issue-measurements.yml`, `issue-revocations.yml` | the ML-DSA-65 half of the same pair, file content. | release owner, after the key ceremony |
| `content-signing` | environment | `publish-content.yml` | releases the content pair only to a run a release owner approved, on `content-v*` tags only, never a branch: `publish-content` signs only on `refs/tags/content-v<N>` for the bundle N it cuts, and that tag is the identity a reader pins. Settings in [`REPO-HARDENING.md`](REPO-HARDENING.md#the-content-signing-environment). | release owner, repository environments |
| `CONTENT_SIGNING_KEY_ED25519` | environment secret (`content-signing`) | `publish-content.yml` | the Ed25519 half of the content signing pair, file content: dual-signs a content bundle's manifest and nothing else. Never at repository level, never in `release-signing`. | release owner, after the key ceremony ([`KEY-MANAGEMENT.md`](KEY-MANAGEMENT.md#generating-the-content-signing-pair)) |
| `CONTENT_SIGNING_KEY_MLDSA` | environment secret (`content-signing`) | `publish-content.yml` | the ML-DSA-65 half of the same pair, file content. | release owner, after the key ceremony |
| `crates-io` | environment | `build-anomstream.yml` | gates the anomstream publish, and is where a required-reviewer gate goes if you want one. A publish cannot be undone, only yanked. | release owner, repository environments |
| `CARGO_REGISTRY_TOKEN` | environment secret (`crates-io`) | `build-anomstream.yml`, `cut-release.yml` | the crates.io token the anomstream publish uses. `cut-release` passes the repository copy through when one exists; the environment's copy takes precedence. | release owner, from a crates.io account owning the crate |
| `REPOSITORY_SIGNING_KEY` | secret | `publish-package-repository.yml` | the OpenPGP key that signs the apt and dnf indexes. apt and dnf cannot read a cosign bundle, so an index needs this and nothing else does ([`KEY-MANAGEMENT.md`](KEY-MANAGEMENT.md)). | release owner, after the key ceremony |
| `REPOSITORY_SIGNING_PASSPHRASE` | secret | `publish-package-repository.yml` | the passphrase of that key. | release owner, after the key ceremony |
| `REPOSITORY_SIGNING_FINGERPRINT` | variable | `publish-package-repository.yml` | the fingerprint the imported key is asserted against, so a swapped secret fails the run instead of publishing an index every installed host refuses. | release owner, after the key ceremony |
| `TELEMETRY_ENDPOINT` | variable | `build-ebpfsentinel.yml`, `build-enterprise.yml`, `cut-release.yml` | where the agent's anonymous heartbeat goes. Reaches `cargo` as `EBPFSENTINEL_TELEMETRY_ENDPOINT` in the binaries job and as the `TELEMETRY_ENDPOINT` build argument for the two agent images. `cut-release` refuses any run but a dry run while it is empty. | release owner, once the heartbeat collector answers |
| GHCR package access | package setting | every build pushing an image or chart | add `ebpfsentinel-release` under *Manage Actions access* with the **Write** role, for every image and chart. That is what lets this repository's `GITHUB_TOKEN` push them and their signatures. | organisation owner, each package's settings |
| GitHub Pages on `gh-pages` | repository setting | `publish-package-repository.yml` | serves the apt and dnf trees. The branch is created by the first `publish-package-repository` run; Pages has to be pointed at it once, or the indexes exist and nothing can fetch them. | release owner, this repository's Pages settings |

`TELEMETRY_ENDPOINT` is a variable rather than a secret, deliberately. It is
compiled into the agent with `option_env!`, so it is a string in a shipped
binary and `strings` will show it to anyone who asks; masking it in a workflow
log would be confidence nobody has earned. What the build-time injection buys
is that the sources name no host, so a fork or a community build reports
nowhere.

Outside a release the value is empty and that is safe: an empty endpoint is
refused at boot, and the agent says so once at `debug` and starts nothing. A
release is the one place it must not be empty, so `cut-release` refuses to
start anything but a dry run without it. Only the two agent images take it -
the warden brokers eBPF loads and sends no heartbeat, so its Dockerfile
declares no such argument. A component repository's own `docker.yml` never
sets it either, which is why a pull-request image is inert.

## Scheduled lanes checked before a cut

A pull request in a component repository answers in minutes: formatting,
lints, unit and in-process tests, surface gates. What takes a VM, a cluster,
a kernel matrix or an hour of mutants runs on a schedule and on demand, and
nobody watches a scheduled run. So each one reports to an issue: a failing run
opens the issue titled `Scheduled lane failing: <lane>` in its repository, or
comments on it when it is already open, and the next green run closes it.

Before step 2, take the `ref` of each component from a commit its lanes below
ran green on, and check that no `Scheduled lane failing` issue is open in a
repository the manifest declares. A lane marked *watch* is read, not required: a slower
benchmark or a surviving mutant is a finding to look at, not a reason to hold
the release.

```bash
for r in ebpfsentinel ebpfsentinel-enterprise ebpfsentinel-operator \
         ebpfsentinel-dashboard anomstream ebpfsentinel-docs ebpfsentinel-release; do
  gh issue list -R "ebpfsentinel/$r" --state open --search '"Scheduled lane failing" in:title'
done
```

| Repository | Workflow | When | Before a cut |
|---|---|---|---|
| `ebpfsentinel` | `integration.yml` | weekly | required |
| `ebpfsentinel` | `kernel-matrix.yml` | weekly | required |
| `ebpfsentinel` | `security.yml` | weekly | required |
| `ebpfsentinel` | `security-policy.yml` | weekly | required |
| `ebpfsentinel` | `benchmarks.yml` | weekly | watch |
| `ebpfsentinel` | `mutation.yml` | weekly | watch |
| `ebpfsentinel-enterprise` | `integration.yml` | weekly | required |
| `ebpfsentinel-enterprise` | `nightly.yml` | weekly | required |
| `ebpfsentinel-enterprise` | `fuzz-build.yml` | weekly | required |
| `ebpfsentinel-enterprise` | `sibling-pin-age.yml` | weekly | required |
| `ebpfsentinel-enterprise` | `multi-node.yml` | weekly | required |
| `ebpfsentinel-enterprise` | `security.yml` | weekly | required |
| `ebpfsentinel-enterprise` | `security-policy.yml` | weekly | required |
| `ebpfsentinel-enterprise` | `benchmarks.yml` | monthly | watch |
| `ebpfsentinel-enterprise` | `mutation.yml` | monthly | watch |
| `ebpfsentinel-operator` | `lanes.yaml` | weekly | required |
| `ebpfsentinel-operator` | `security-policy.yml` | weekly | required |
| `ebpfsentinel-dashboard` | `e2e.yml` | weekly | required |
| `ebpfsentinel-dashboard` | `real-agent.yml` | weekly | required |
| `ebpfsentinel-dashboard` | `security-policy.yml` | weekly | required |
| `ebpfsentinel-dashboard` | `perf-budget.yml` | monthly | watch |
| `anomstream` | `ci.yml` | weekly | required |
| `ebpfsentinel-docs` | `links.yml` | weekly | required |
| `ebpfsentinel-release` | `surfaces.yml` | weekly | required |
| `ebpfsentinel-release` | `rescan-images.yml` | weekly | after the cut: rescans what is already published |

A lane added to a component repository is added here in the same change, or
a release goes out without anybody having looked at it.

## What a component repository still owns

Source, tests and CI. `ci.yml` runs the gates on every change; `docker.yml`
builds the images with `push: false` so a broken Dockerfile fails in the pull
request that broke it. Neither publishes anything, and neither knows what
version it is: versions live in the manifest, and the release run stamps them
into the tree it checked out.

Everything shipped is Linux: the agent only runs there, and the console is
reached through a browser. There is no desktop client: the Tauri shell that
once wrapped the dashboard has been deleted, so there is no installer to
build, sign or measure.

## Status

`rc` -> `stable` -> possibly `yanked`.

Marking a release `yanked` makes `issue-measurements` refuse to run for it: a
signed statement of "here is what we shipped" is exactly what you do not want
to publish for something you have withdrawn.

Yanking a manifest is **not** the same as revoking the artifacts. The manifest
governs our publishing; a customer already running the images is unaffected by
it. Stopping those requires the revocation list - [`REVOCATION.md`](REVOCATION.md).
Do both, in that order.

## Compatibility

`kernel_min` and `kubernetes` are required because they are the two questions
every deployment asks and the two failures that surface late - a kernel too old
fails at eBPF load time, in production, on the node.

Record `breaking_changes` even when the list feels obvious. It is what a
customer reads to decide whether the upgrade is safe, and "we assumed they'd
know" is not a plan.

## Why it all lives here

The build steps could live in each component repository, and they used to. They
moved because a release is a statement about a set of artifacts, and that
statement is only worth something if nothing outside it can add to the set.
With the build here, the pinned `ref` in the manifest is the only input, the
signing identity has exactly one authorized caller, and the changelog, the SBOM
aggregation and the measurements manifest all describe the same run that
produced the artifacts.
