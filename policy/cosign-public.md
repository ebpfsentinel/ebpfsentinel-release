# Verifying eBPFsentinel artifacts

Every eBPFsentinel container image and release binary is signed with
[cosign](https://docs.sigstore.dev/) **keyless** - there is no public key
to distribute. Trust is anchored on the identity of the release signing
workflow plus the Sigstore transparency log (Rekor).

## Trust anchor

| Field | Value |
|---|---|
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Image and chart identity | `https://github.com/ebpfsentinel/ebpfsentinel-release/.github/workflows/sign-image.yml@refs/tags/v*` |
| Blob and checksum file identity | `https://github.com/ebpfsentinel/ebpfsentinel-release/.github/workflows/sign-blob.yml@refs/tags/v*` |
| Source repository | `ebpfsentinel/ebpfsentinel-release` |
| Images | `ghcr.io/ebpfsentinel/ebpfsentinel*`, the FIPS edition `ghcr.io/ebpfsentinel/ebpfsentinel-enterprise-fips` included |
| Transparency log | `https://rekor.sigstore.dev` |
| Content bundle identity | `https://github.com/ebpfsentinel/ebpfsentinel-release/.github/workflows/publish-content.yml@refs/tags/content-v<N>`, N being the manifest's `bundle_version`, source repository `ebpfsentinel/ebpfsentinel-release`; `verify.sh content <bundle directory>` pins it ([`../docs/CONTENT.md`](../docs/CONTENT.md)) |

Any modification to an image or binary changes its digest; no signature
exists for the new digest under this identity, so verification fails.

**Always check the source repository as well as the identity.** Our signing
workflows are *reusable* workflows, so Sigstore records the called workflow as
the certificate subject - the subject alone does not say which repository
requested the signature. `verify.sh` pins both; if you write your own
verification, pass `--certificate-github-workflow-repository`.

## Kubernetes (recommended)

Install the Kyverno policy - the cluster then refuses any unsigned or
tampered eBPFsentinel image at admission, and pins running pods to the
verified digest:

```bash
kubectl apply -f kyverno-verify-images.yaml   # requires Kyverno installed
```

## Bare metal / manual

Use the helper:

```bash
# Image (by digest):
./verify.sh image ghcr.io/ebpfsentinel/ebpfsentinel-dashboard@sha256:<digest>

# Release tarball:
./verify.sh blob ebpfsentinel-agent-amd64.tar.gz \
  ebpfsentinel-agent-amd64.tar.gz.sig ebpfsentinel-agent-amd64.tar.gz.crt

# One checksum file per signed bundle on a product release, named after the
# bundle (ebpfsentinel-SHA256SUMS, ebpfsentinel-enterprise-SHA256SUMS); the
# measurements release carries a plain SHA256SUMS. Verify it, then the files:
./verify.sh sums ebpfsentinel-SHA256SUMS ebpfsentinel-SHA256SUMS.sig ebpfsentinel-SHA256SUMS.crt
sha256sum -c --ignore-missing ebpfsentinel-SHA256SUMS
```

**Air-gapped?** Set `OFFLINE=1` to verify without reaching Rekor - images
verify from the inclusion proof embedded in the signature, blobs from the
`*.bundle` shipped alongside `*.sig`/`*.crt`:

```bash
OFFLINE=1 ./verify.sh image ghcr.io/ebpfsentinel/ebpfsentinel@sha256:<digest>
```

Or the raw cosign command:

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/ebpfsentinel/ebpfsentinel-release/.github/workflows/sign-image\.yml@refs/tags/v.*$' \
  --certificate-github-workflow-repository ebpfsentinel/ebpfsentinel-release \
  ghcr.io/ebpfsentinel/ebpfsentinel@sha256:<digest>
```

An image or a chart is signed by `sign-image.yml` and nothing else, a tarball
or a checksum file by `sign-blob.yml`; pin the one that matches the artefact,
as `verify.sh` does, rather than accepting either.

`--certificate-github-workflow-repository` is the repository that asked for the
signature, and it is `ebpfsentinel/ebpfsentinel-release` for everything: one
release run builds and signs every component, whichever repository the source
came from. `verify.sh` does this for you - with `SOURCE_REPO=<owner>/<repo>`
to pin one exact origin, or unset for the same default.

GitHub build-provenance attestations (on release binaries) can also be
checked with the GitHub CLI:

```bash
gh attestation verify ebpfsentinel-agent-amd64.tar.gz --owner ebpfsentinel
```
