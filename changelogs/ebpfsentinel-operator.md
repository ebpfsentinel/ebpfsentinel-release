# Changelog - ebpfsentinel-operator

All notable changes to the Kubernetes operator are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Versioning follows **CalVer**: `YYYY.M.RELEASE` (year, month without leading zero, release index within that month).

## [Unreleased]

First public release of the Kubernetes operator.

### Added

#### Custom resources

- **37 CRDs** covering the agent and its feature surface, with license-gated enterprise controllers
- **`EbpfSentinelAgent`**: `AttachMode` and container-awareness settings
- **`TLSIntelligenceConfig`**: seven sub-capabilities, aligned with the JA4 engine
- **`ConnectionTrackingConfig`**: matches the kernel netfilter conntrack architecture
- **`JA4Config`**: JA4 fingerprint cache and session tracking
- **`DLPPolicy`**: `DlpMode`, `ExtendedTlsConfig` and `TlsProxyConfig` with certificate checking
- **Load balancer CRDs** aligned with the agent LB API (Maglev hashing, L2 DSR, VIP announcement)
- **`EbpfSentinelAgent.signedConfig`**: a configuration document signed outside the cluster, applied verbatim with its signature and the public keys it is verified with (licence feature `signed-config`); the operator never signs and renders nothing beside it
- **`EbpfSentinelAgent.tpmAttestation`**: `pcr` and `deviceResource` turn on TPM evidence, requesting the TPM from a device plugin for the warden container alone; the agent container never receives it

- **`EbpfSentinelAgent.spec.config.egress`**: `allowPrivate` and `proxy`, rendered into the agent's `egress` section
- **`AlertPolicy` routes by edition**: `email` and `webhook` routes reach only an enterprise agent whose licence carries `alert-notifications`; an open source agent is handed its `log` and `otlp` routes alone, the policy reads `Ready=False` with reason `EditionMismatch`, and admission warns when the policy is applied

- **`L7FirewallPolicy.status.l7Rules`**: per enabled rule, where it is enforced (`enforcedAt`), the agents asked and answering, and how many refuse it before the server; `before_server` only when every answering agent says so

- **`QoSPolicy`** carries `untrustedDscpInterfaces`, `installFq`, a pipe's `mode` and `horizonMs`, and a classifier's `setDscp`; **`RoutingPolicy`** carries `policies`, each naming exactly one of `gateway` and `table` and at least one selector, refused at admission otherwise

#### Deployment

- **Helm chart** shipping the CRDs, agent defaults and enterprise feature configuration
- **Agent configuration rendered into a Secret** rather than a ConfigMap, since the agent reads credentials inline, with `operator_managed` forced so a hand edit on the cluster cannot silently diverge from the CR
- **Distroless operator image**

#### Removal

- **Deleting an `EbpfSentinelAgent` takes the agent's hooks off every node.** With `config.bpfToken.pinLinksOnNode`, the finalizer runs a cleanup DaemonSet, `<agent>-uninstall`, that runs `ebpfsentinel-agent uninstall` on each node, waits up to 240 seconds, and files `HooksLeft` for a node that did not finish
- **An agent bound to loopback in plain HTTP is probed through its own command** (`health --probe live|ready`), which the kubelet's HTTP probes could not reach

#### Supply chain

- **The operator image and its Helm chart are cosign-signed keyless** by the `ebpfsentinel-release` signing workflow, with an SPDX SBOM and a dated vulnerability scan attested on the image, so a cluster admission policy can refuse an operator it cannot trace to a release

### Security

- `spec.tls.pqMode` states the posture it reconciles: the default, `prefer`, offers the hybrid `X25519MLKEM768` key exchange ahead of the classical groups on the agent it renders, and `require` offers the hybrid group alone, so a client that cannot negotiate it fails the handshake rather than falling back. The field, its default and the agents it renders are unchanged; what changed is that the custom resource says which key exchange the reconciled agent will offer
- `quinn-proto` bumped to 0.11.16 and `anyhow` to 1.0.103, clearing RUSTSEC-2026-0185 and RUSTSEC-2026-0190
