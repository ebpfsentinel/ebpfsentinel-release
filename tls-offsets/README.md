# The TLS offset catalogue

Where `SSL_write` and `SSL_read` sit inside builds that do not say so
themselves. A stripped binary with TLS linked in - Envoy, istio-proxy and most
of the large proxies - keeps the code and drops the names, so an agent on a
customer node has nowhere to attach its uprobe and reports the workload as
uncovered. The offsets are a property of the build, not of the host, so they
are resolved once, here, and published as the `tls-offsets` content set, keyed
by GNU build id.

An entry names one build. An image rebuilt from the same sources by somebody
else carries another build id and is never covered by an entry resolved
against the upstream one; that is by construction, not a gap to close.

## `images.json`

The list of images the catalogue is built from. Each entry carries:

| Field | What it says |
|---|---|
| `image` | the image, as `registry/name:tag` |
| `digest` | the digest it is pulled by; the tag is a label, the digest is what is resolved |
| `platform` | `linux/amd64` or `linux/arm64`; a build is only proven on a runner of its own platform |
| `reason` | why the image is on the list, in a sentence somebody can disagree with |
| `symbols_from` | the build of the same sources that kept its symbols, by image and digest, or `null` |
| `exercise` | the directory under `exercise/` that makes the image speak TLS, or `null` |

An image is on the list because it is common on the nodes a customer runs and
because its TLS is out of reach without an entry - or, as with the Cilium agent
and Node, to keep proving that it needs none. The list is refused whole for one
bad entry (`python3 ../scripts/build-tls-offsets.py --check`).

## What a run produces

Every ELF file of every image lands in one of three places:

- **read without an entry**: it links TLS dynamically, it is a Go build the
  agent reads from its own runtime, or it kept its symbols;
- **published**: it was resolved against its symbol source and a probe at those
  offsets read the marker in both directions out of a container running that
  exact image;
- **missed**, with a reason: no build id, no symbol source, a symbol source that
  is another build or holds other code at the entry points, no exercise to
  prove it with, or a probe that did not read the marker.

A file with no TLS in it appears nowhere: that is most of every image.

## `exercise/`

One directory per way of making an image speak TLS. Each holds `start.sh`,
which starts the image under test as the container `$CONTAINER` from
`$IMAGE_REF` with whatever it needs in `$WORKDIR`, and `drive.sh`, which sends
`$MARKER` through it until it is stopped. The marker has to cross the TLS layer
in both directions inside the process being probed, because an entry is only
written when both entry points have been seen carrying it.

`envoy/` runs Envoy against itself: a plain listener forwards each request over
TLS to a second listener in the same process, so one request is written and
read through BoringSSL on both sides.
