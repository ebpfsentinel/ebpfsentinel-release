# Publishing a content bundle

A content bundle is what the subscription delivers - rules, patterns,
fingerprints, provider definitions, models and the TLS offset catalogue, each
set with its own version - and an entitled agent fetches it through the portal
or an operator carries it into an enclave. It runs on customer nodes, so it is
signed here with everything else a customer runs. It is not a release: it is
cut far more often, from [`../content/`](../content/README.md), and it is
signed by a pair of its own.

The workflow is
[`publish-content.yml`](../.github/workflows/publish-content.yml), dispatched
by hand on the bundle's own tag:

```bash
# Read the version the cutter will give the next bundle: the published one plus one.
python3 scripts/cut-content-bundle.py --out /tmp/bundle
next="$(jq -r .bundle_version /tmp/bundle/content-manifest.json)"

# Tag the commit on main that carries the sets, then run on that tag.
git tag -s "content-v${next}" -m "content bundle ${next}" && git push origin "content-v${next}"
gh workflow run publish-content.yml --ref "content-v${next}" \
  -f enterprise-ref=<tag of ebpfsentinel-enterprise to build the signer from>
```

A dry run (`-f dry-run=true`) cuts and validates from any ref, signs nothing
and is handed no key.

What it does, in order. The `cut` job validates the tree, builds
`ebpfsentinel-license` from the enterprise sources, rebuilds the base model and
compares the mitigations set with their sources, cuts the bundle and its
manifest, and refuses any ref but `refs/tags/content-v<N>`, N being the
`bundle_version` it just computed. The `sign` job, in the `content-signing`
environment, refuses the same, dual-signs the manifest with the content pair,
verifies the result against the public halves in
[`../policy/keys`](../policy/keys/README.md) the way an agent does, attaches a
keyless cosign bundle over the same manifest bytes, verifies that bundle with
`policy/verify.sh content`, checks both halves are present and uploads the
archive.

## Why a tag, and why its own namespace

The keyless half is checked against an identity, and the identity is this
workflow on the ref it ran from. A branch is a ref anybody with push moves, so
a signature from `main` names no bundle in particular. A tag `content-v<N>`
names exactly one: `policy/verify.sh content` reads N from the manifest and
pins the identity to that tag, so a bundle signed under another bundle's tag is
refused, and a tag cut before the last bundle's manifest was committed computes
the same number again and is refused by the run before a key is asked for.

The namespace is not `v*`. Those tags are the pointers every caller of the
reusable signing workflows follows, and they are protected for that reason; a
content tag is protected by a ruleset of its own
([`REPO-HARDENING.md`](REPO-HARDENING.md#2-tag-protection-on-v)).

## Why two signatures over one document

- The **content pair** (Ed25519 + ML-DSA-65) is what the agent checks. It is
  compiled into the agent from the published `policy/keys` files, so an enclave
  with no Fulcio to ask, no transparency log to read and no clock it trusts can
  still refuse a bundle nobody signed. The private halves are secrets of the
  `content-signing` environment (`CONTENT_SIGNING_KEY_ED25519`,
  `CONTENT_SIGNING_KEY_MLDSA`), released only to a reviewed run on a
  `content-v*` tag, and are in no other environment.
- The **keyless bundle** is what a person checks by hand, and it is the
  allow-list: the certificate names this workflow in this repository on the
  bundle's own tag and nothing else can claim that identity.
  `policy/verify.sh content <directory>` is the command.

Both are required, and nothing downstream treats either as an extra. A signed
run refuses to package a bundle missing one of them, the portal refuses to serve
a shelf that holds a manifest without its keyless half, an agent refuses a
bundle whose keyless half is absent or unreadable, and the air-gap import
refuses the same. The reason is that a key proves a signature while an identity
proves who asked for it, and content a reader cannot trace back to this workflow
is content nobody can audit after the fact. The agent does not verify the
keyless half itself - a Fulcio chain, an SCT and a Rekor entry are not things an
enclave can check - so it keeps the manifest and the bundle on disk under
`<content directory>/attestation/`, where a person runs cosign against what is
actually in force:

```bash
# Who published it: the keyless half, an identity rather than a key.
./policy/verify.sh content ./bundle

# What an agent checks: both signatures against the published public halves, the
# manifest against its own schema, and the files against the manifest.
ebpfsentinel-license verify-content \
  --bundle         ./bundle \
  --public-key     policy/keys/content-signing-ed25519.pub \
  --pq-public-key  policy/keys/content-signing-mldsa.pub
```

## The rules

- **The manifest is generated, never written.** Every digest, every byte count
  and the bundle version are read off what is being shipped.
  `bundle_version` is the published one plus one, so nobody picks it and two
  bundles cannot share it - which is also why the workflow takes a concurrency
  lock of one.
- **A set never moves backwards, and a set that changed moves forward.** Both
  are refused at cutting time against `content/published/content-manifest.json`,
  and the agent refuses a regression again on its own side. A replayed bundle
  carries a perfectly valid signature; the version is the only thing that says
  it is last week's.
- **The signature covers the manifest, and the manifest covers the files.**
  There is no second signature over the archive: the manifest names every file
  with its digest and its length, and the agent checks both directions - a file
  listed and missing, and a file present and unsigned.
- **The portal signs nothing.** It stores the archive and serves it to entitled
  subscriptions. It has no private key.
- **A bundle leaves with both halves or does not leave.** The run verifies the
  keyless bundle it just made with the very command a reader is given, and the
  packaging step fails on an absent or empty half. `scripts/guard.sh` asserts
  that these still hold, because the day the verification step is dropped
  nothing else would notice.
- **The content pair is released to one job, on one kind of ref.** Only the
  `sign` job names `content-signing`, the environment admits `content-v*` tags
  only, and no release key is held there. A key in weekly use must not be the
  key that says what a binary is.

## After the run

1. Commit the manifest as `content/published/content-manifest.json`. It is what
   refuses the next bundle if a set moves backwards, and the next run reads its
   `bundle_version` to know what this one was.
2. Upload the archive to the portal's content store.
3. Note the version and what changed in
   [`../changelogs/content.md`](../changelogs/content.md).

## Building the TLS offset catalogue

One set is not written by hand: `tls-offsets`, the offsets of `SSL_write` and
`SSL_read` inside stripped builds, keyed by GNU build id. It is built by
[`build-tls-offsets.yml`](../.github/workflows/build-tls-offsets.yml), run by
hand before a `publish-content` run that should carry it:

```
Actions -> build-tls-offsets -> Run workflow
  enterprise-ref:          <tag or sha the resolver is built from>
  minimum-agent-version:   <the oldest agent that reads the catalogue>
```

It pulls every image in [`../tls-offsets/images.json`](../tls-offsets/README.md)
by digest, resolves every ELF file in it with `ebpfsentinel-license
resolve-tls-offsets` - the library the agent reads the catalogue with - and
proves each resolved build by starting that exact image, sending a marker
through it and reading the marker back with a uprobe at the resolved offsets.
Only a proven build becomes an entry. The run signs nothing and holds no key:
it executes third-party images, and the run that does that is not the run that
holds the content pair.

### After the run

1. Read the miss list in the run summary. Every image on the list that produced
   no entry is there with its reason, and that list is what to work on next.
2. Commit `content/sets/tls-offsets/` from the artifact. Its `version` only
   moves when the entries did, so a run that proved the same builds again
   leaves agents nothing to download.
3. Run `publish-content`.
