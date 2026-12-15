# ebpfsentinel-release

Where eBPFsentinel is released, and the single trust anchor for its
supply-chain integrity. Every published image and binary is signed here,
digest-pinned, and unusable if modified.

The product repositories hold source and run CI; **this is the only one that
builds and publishes**. One release, one changelog, one compatibility matrix: a
customer should not have to visit five repositories to work out which versions
belong together, and every image and binary a customer runs is published by a
release run here.

- **Cutting a release**: [`docs/RELEASES.md`](docs/RELEASES.md)
- **Release notes, per component**: [`changelogs/`](changelogs/README.md)
- **Content bundles (rules, patterns, models, TLS offsets)**: [`docs/CONTENT.md`](docs/CONTENT.md), sets in [`content/`](content/README.md)
- **apt and dnf repositories**: [`docs/PACKAGE-REPOSITORY.md`](docs/PACKAGE-REPOSITORY.md)
- **Consumer enforcement runbook**: [`docs/CONSUMER-ENFORCEMENT.md`](docs/CONSUMER-ENFORCEMENT.md)
- **Consumer verification**: [`policy/cosign-public.md`](policy/cosign-public.md)
- **Reporting a vulnerability**: [`SECURITY.md`](SECURITY.md)
- **How this repo itself is protected**: [`docs/REPO-HARDENING.md`](docs/REPO-HARDENING.md)

## Reusable workflows

| Workflow | Purpose |
|---|---|
| [`.github/workflows/build-*.yml`](.github/workflows/) | check a component out at the commit the manifest pins, compile it, push and sign its images |
| [`.github/workflows/sign-image.yml`](.github/workflows/sign-image.yml) | cosign-keyless sign a pushed container image + attest SPDX SBOM |
| [`.github/workflows/sign-blob.yml`](.github/workflows/sign-blob.yml) | cosign-keyless sign release binaries/tarballs + signed `SHA256SUMS` + build provenance |
| [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml) | advisories, licenses, dependency policy floor, secret scan ([`docs/CODE-SECURITY.md`](docs/CODE-SECURITY.md)) |

Operational workflows run from here, not from product repos:

| Workflow | Purpose |
|---|---|
| [`.github/workflows/cut-release.yml`](.github/workflows/cut-release.yml) | build every component at the versions [`releases/<version>.yaml`](releases/TEMPLATE.yaml) declares, then publish the one release |
| [`.github/workflows/issue-measurements.yml`](.github/workflows/issue-measurements.yml) | dual-sign the release measurements manifest, aggregate changelog + SBOMs, driven by the same manifest |
| [`.github/workflows/issue-revocations.yml`](.github/workflows/issue-revocations.yml) | publish the dual-signed revocation list |
| [`.github/workflows/publish-package-repository.yml`](.github/workflows/publish-package-repository.yml) | rebuild and publish the signed apt and dnf repositories over the release's packages ([`docs/PACKAGE-REPOSITORY.md`](docs/PACKAGE-REPOSITORY.md)) |
| [`.github/workflows/publish-docs-bundle.yml`](.github/workflows/publish-docs-bundle.yml) | pack the frozen documentation of a stable release as a signed asset, for estates that cannot reach the docs host ([`docs/RELEASES.md`](docs/RELEASES.md), step 9) |
| [`.github/workflows/publish-content.yml`](.github/workflows/publish-content.yml) | cut a content bundle from [`content/`](content/README.md), dual-sign its manifest with the content pair and attach a keyless bundle, only on the bundle's own `content-v<N>` tag ([`docs/CONTENT.md`](docs/CONTENT.md)) |
| [`.github/workflows/build-tls-offsets.yml`](.github/workflows/build-tls-offsets.yml) | resolve and prove the TLS offset catalogue over the images in [`tls-offsets/`](tls-offsets/README.md); signs nothing |
| [`.github/workflows/acceptance.yml`](.github/workflows/acceptance.yml) | prove tamper is rejected at every layer |
| [`.github/workflows/guard.yml`](.github/workflows/guard.yml) | fail the PR when a repo invariant drifts ([`scripts/guard.sh`](scripts/guard.sh)) |
| [`.github/workflows/surfaces.yml`](.github/workflows/surfaces.yml) | fail when a value of a published chart is read by no template, set by no values.yaml or named by no docs page ([`scripts/audit-chart-values.py`](scripts/audit-chart-values.py), judgements in [`policy/chart-values.toml`](policy/chart-values.toml)) |

The signing workflows have exactly one authorized caller, this repository, and
are called by the build workflows above. They keep their full remote form even
from here:

```yaml
  sign:
    needs: build-and-push
    permissions:
      id-token: write
      packages: write
    uses: ebpfsentinel/ebpfsentinel-release/.github/workflows/sign-image.yml@v1
    with:
      image: ghcr.io/ebpfsentinel/ebpfsentinel-dashboard
      digest: ${{ needs.build-and-push.outputs.digest }}
```

A local `./.github/workflows/sign-image.yml` would work and would be wrong:
Sigstore records the *called* ref as the certificate subject, so it would sign
as `@refs/heads/main` and every published policy pins `@refs/tags/v*`.

## Verification

- Kubernetes: apply [`policy/kyverno-verify-images.yaml`](policy/kyverno-verify-images.yaml), or the cosign-native [`policy/policy-controller-clusterimagepolicy.yaml`](policy/policy-controller-clusterimagepolicy.yaml) (pick one).
- Attestations (SBOM + recent vulnerability scan + [VEX](vex/README.md)): [`policy/kyverno-verify-attestations.yaml`](policy/kyverno-verify-attestations.yaml).
- Bare metal: [`policy/verify.sh`](policy/verify.sh) (also shipped with each `measurements/v*` release; `OFFLINE=1` for air-gapped sites).
- License delivery (per-customer Secret): [`policy/license-external-secret.yaml`](policy/license-external-secret.yaml).
- Full runbook (admission + GitOps digest-pin + license + air-gap): [`docs/CONSUMER-ENFORCEMENT.md`](docs/CONSUMER-ENFORCEMENT.md).
- Revocation (a valid signature is not a promise the artifact is still fit to run): [`policy/check-revocation.sh`](policy/check-revocation.sh), [`policy/gen-revocation-policy.sh`](policy/gen-revocation-policy.sh), [`docs/REVOCATION.md`](docs/REVOCATION.md).
- Signing keys and rotation: [`docs/KEY-MANAGEMENT.md`](docs/KEY-MANAGEMENT.md).
- Acceptance (tamper is inert at every layer): [`policy/acceptance-tamper-test.sh`](policy/acceptance-tamper-test.sh) / [`.github/workflows/acceptance.yml`](.github/workflows/acceptance.yml).

Trust anchor: cosign keyless, issuer `token.actions.githubusercontent.com`,
identity = this repo's signing workflows on a `v*` tag, **plus** the calling
repository recorded in the certificate, which is this repository. No public key to distribute; image/blob
signing needs no stored secret.

Because the signing workflows are reusable, the certificate subject names the
*called* workflow, not the caller - so both are enforced: an allowlist of
caller repositories at signing time, and `githubWorkflowRepository` pinning at
verification time. Verify with the subject alone and any repository calling
these public workflows would pass.
