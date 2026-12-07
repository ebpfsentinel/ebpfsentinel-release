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

- **`L7FirewallPolicy.status.l7Rules`**: per enabled rule, where it is enforced (`enforcedAt`), the agents asked and answering, and how many refuse it before the server; `before_server` only when every answering agent says so

#### Deployment

- **Helm chart** shipping the CRDs, agent defaults and enterprise feature configuration
- **Agent configuration rendered into a Secret** rather than a ConfigMap, since the agent reads credentials inline, with `operator_managed` forced so a hand edit on the cluster cannot silently diverge from the CR
- **Distroless operator image**

#### Supply chain

- **The operator image and its Helm chart are cosign-signed keyless** by the `ebpfsentinel-release` signing workflow, with an SPDX SBOM and a dated vulnerability scan attested on the image, so a cluster admission policy can refuse an operator it cannot trace to a release

### Security

- `spec.tls.pqMode` states the posture it reconciles: the default, `prefer`, offers the hybrid `X25519MLKEM768` key exchange ahead of the classical groups on the agent it renders, and `require` offers the hybrid group alone, so a client that cannot negotiate it fails the handshake rather than falling back. The field, its default and the agents it renders are unchanged; what changed is that the custom resource says which key exchange the reconciled agent will offer
- `quinn-proto` bumped to 0.11.16 and `anyhow` to 1.0.103, clearing RUSTSEC-2026-0185 and RUSTSEC-2026-0190
