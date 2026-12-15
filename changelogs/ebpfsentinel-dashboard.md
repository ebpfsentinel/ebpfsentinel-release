# Changelog - ebpfsentinel-dashboard

All notable changes to the web console and control plane are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Versioning follows **CalVer**: `YYYY.M.RELEASE` (year, month without leading zero, release index within that month).

Within each release, entries are grouped **Added → Changed → Fixed → Security**.

## [Unreleased]

First public release of the dashboard. Entries describe the product as shipped; the front end was rebuilt on Angular during development and only the final surface is listed.

### Added

#### Alerting and outbound reach

- **Alert routes the licence does not cover are named**: an `email` or `webhook` route with no `alert-notifications` on the licence is listed above the alerting table and marked on its row, since no agent sends it
- **Outbound reach screen** (`/egress`) under agent settings, editing `egress.allow_private` and `egress.proxy`; the alerting editor seeds `log` and `otlp` routes

#### Control plane

- **Axum server** with a typed configuration, validation, and hot reload over `notify` + `ArcSwap` + `SIGHUP`
- **In-process rustls TLS** with certificate hot reload
- **Unified route surface**: health, static assets, metrics, CORS and CSP
- **Nonce-based CSP middleware** and security headers, with `connect-src` scoped to self plus the OIDC issuer
- **Bearer auth required on `/metrics`**
- **Helm chart** with security hardening, and a distroless image
- **Shared state in PostgreSQL**: sessions, revoked tokens, rollouts, seals and operator data live in one store; one replica holds a lease to ingest, seal and schedule while the others serve reads and take over when it lapses, and the chart refuses several replicas without a store
- **Every console write recorded under its actor** in a trail a tenant can read

#### Identity and access

- **OIDC authorization-code flow with PKCE**, end to end on the server
- **JWKS rotation** and a per-tenant agent JWT minter
- **`TenantScoped<T>` extractor** with a route audit, so a handler cannot forget the tenant boundary
- **Per-tenant whoami identity** driving the front-end session
- **Time-boxed auditor view tokens** with issue, redeem and revoke
- **Tenant admin self-service UI** with role guards and quota gauges, side-sheet detail, warning banners and auto-disable at the limit

#### Agent connectivity

- **Licence-gated agent pool** with TLS pinning and per-tenant fan-out under a scope ACL
- **Agent licence attestation cryptographically verified** rather than trusted from a self-report
- **Agent admission gated on the signed binary-measurement manifest**
- **SSE upstream subscription** with broadcast, an ingest actor and client endpoints, events wrapped in an `agent_id` envelope
- **gRPC alert fan-in** alongside SSE
- **Per-tenant broadcast capacity** with queue metrics, malformed-event counter, and no raw payload echo
- **Reverse proxy and SSE handlers** with a typed generated client
- **Agents are reached with the credential named by `api_token_env`**, which agents now require by default; a pool probe refused with 401 or 403 leaves the agent out and says whether a key was presented at all, rather than reporting the host as silent

#### History and search

- **`HistoryStore` trait with a ClickHouse implementation**: batched insert and retention purge
- **ClickHouse-optional mode as a first-class deployment**, not a degraded path
- **Retro-IOC search** over ClickHouse with a rate limiter

#### Console

- **Angular 22 SPA** with an app shell, i18n (EN/FR/DE), RBAC and the full route table
- **Overview wallboard**: stat tiles with delta chips, severity donut, MITRE rows, top regions, compliance cards and a 24h incidents chart
- **Alert queue and detail**: filters, virtual table, grouping, bulk actions, severity badges, `j`/`k` navigation, forensic timeline, block-IP action, live SSE
- **Fleet inventory** with an agent detail sheet and configuration push dry-run
- **L7 rules**: an "Enforced" column per rule, merged across hosts to the weakest place, and a "Refuses" badge on a deny refused before the server
- **Network topology** on the agent flow graph, with a selection pane
- **Flow analytics** on the per-record flow query with cross-filtering, directional asymmetry from connection tracking, and metric drift from cached trend reports
- **Feature screens on the agents' real endpoints**: firewall, DDoS, QoS, load balancer, policy routing, NAT, rate limit, IDS, IPS, DLP, L7 deep inspection, DNS intelligence, TLS intelligence, post-quantum TLS, JA4 fingerprints, threat intel, connection tracking, security zones, GeoIP, container awareness, ML detection, automated response, packet capture, forensics, SIEM export, compliance, analytics, aliases, interface groups and VLANs
- **Every dashboard split from its editor**, and each configuration screen linked back to the dashboard it configures
- **Spec-driven configuration forms** bound to a YAML document, with reorderable list editors, named list rows, map-valued settings through key=value fields, and provenance ("where this document came from") with a remove action
- **Rule editors**: IDS regex, L7 patterns, DLP signatures, per-rule MITRE mapping with typeahead, IPS threshold tuning with replay preview
- **Rule lifecycle**: version history, diff and rollback, staged rules with an approve/promote flow, replay against the last 24h with ClickHouse and agent fallback
- **GeoIP world map** with a country drill sheet, and a **MITRE ATT&CK heatmap** with SVG export and a drill sheet
- **Compliance UI** with a framework matrix, per-framework standings, score deltas, findings panel, and server-side PDF generation Ed25519-signed with an iframe preview
- **Audit log and licence screens** with CSV/JSON export
- **SOAR webhook CRUD** with licence gating
- **Notification pipeline** for licence, quota and fleet events, with a bell, inbox, toasts and SMTP email
- **Custom dashboard widget builder**: five widget types on a grid layout
- **Multi-cluster and federation screens**: clusters on one table, the federation hub read and changed per host
- **Command palette** that runs actions as well as navigating, plus a search palette over every screen
- **Charter design tokens** with density modes, a three-tier sidebar and a contextual topbar
- **One chart component** with severity tones, reference lines, stacked bars and a table twin holding the same figures
- **Accessibility**: WCAG 2.2 AA pass, focus trap, spoken state on status chips
- **Responsive below 1000px** with a nav drawer and folding tables
- **Loading and empty states** given their own treatment rather than a grey sentence
- **Per-route error boundaries** with a client panic uplink
- **TPM attestation verifier** (licence feature `tpm-attestation`): enrols each node's attestation key behind a credential only its TPM releases, checks the endorsement certificate against the manufacturer roots a tenant administrator uploads, reads a quote every 15 minutes and on demand, and judges it: signature, nonce, PCR replay, boot chain against the acknowledged reference, every program digest against the release measurements, IMA for the agent and the warden. The `/tpm-attestation` screen lists untrusted nodes first with their reasons, and the overview counts them

- **Rail grouped by job** with tabs under each page heading, a tenant switcher that searches name and id, an account menu, light and dark themes kept with the operator's account
- **YAML configuration editor** checked by the agent as it is typed, each fault on its line, the write diffed before it is confirmed and reported section by section; a section the agent applies only after a restart is said so and halts a canary rollout
- **Agent upgrades** rolled out through canary and watch, with release advisories per host
- **Cases**: alerts grouped into cases with a timeline, time to acknowledge and to resolve, evidence packs on the 24h and 72h marks exported as PDF and JSON
- **Entity pages and incident graph**: everything about one entity as a timeline, process trees with connections as leaves, forensic freezes drawn as a graph, executable prevalence across the tenant's estate
- **Threat hunting**: tenant-bound queries, saved and scheduled hunts
- **Vulnerability findings** per estate from Trivy or Grype scanner reports, and the provider's rollup across tenants
- **Service map** with round-trip p50 and p99 per edge, exposure diff per node, packet trace through one host's programs, SBOM reachability
- **Response approval queue**, false-positive suppression until expiry, MITRE techniques nothing covers
- **Governance**: NIS2 and DORA drafts, proven controls, attested nodes and a sealed audit record per tenant, each seal copied write-once to an S3 bucket under Object Lock
- **Signed agent stop**: a protected agent is stopped only on a second administrator's approval; an agent gone silent with no signed stop heard is raised as critical
- **MSSP views**: cross-tenant queue, policy templates and multi-cluster reports
- **Screens gated as the price table gates**, a locked screen naming the licence feature it needs, agent quota checked against the highest licence
- **Routing policies on the routing screen**: every policy of every host in scope, in the order the kernel tries them, with what it selects, where it sends and whether it is in force or withdrawn; a host whose kernel does not hold the rules its policies compile into is named above the table. The configuration editor writes `routing.policies`, `qos.install_fq`, `qos.untrusted_dscp_interfaces`, a pipe's `mode` and `horizon_ms`, and a classifier's `set_dscp`

#### Tooling

- **Dual code generation**: `xtask emit-server-openapi` plus progenitor clients for the agent and the server, with `utoipa` annotations across the route surface
- **Docker development loop** with hot reload

#### Error codes
- **A refusal the agent answers shows its sentence and its code, linked to the page that explains it**, read off the problem document the agent answers. The console's own refusals answer the same problem document, with the same codes

### Changed

- Agent configuration is served by section and its editors are read-only, so the operator-managed document stays authoritative

### Security

- Every agent token is cosigned with an ML-DSA-65 key published in the JWKS beside its Ed25519 one, and a token without its post-quantum half is refused
- CSP `connect-src` scoped to self plus the OIDC issuer
- `/metrics` requires bearer authentication
- SSE malformed events are counted, never echoed back with their payload
- The in-process TLS listener runs on aws-lc-rs and offers the `X25519MLKEM768` hybrid key exchange by default, matching the agent. `server.tls.pq_mode` takes `prefer`, `require` or `disable`; `require` offers the hybrid group alone and closes TLS 1.2 with it, while outbound calls to agents, the identity provider and ClickHouse keep a classical fallback. A certificate hot reload rebuilds the listener under the same policy
