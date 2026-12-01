# Architecture, Trust Boundaries, and Defensive Scope

Designing a honeypot platform that sits close to production infrastructure requires balancing observability against blast radius. This essay explores the architectural trade-offs behind `artexpot-rs`: why the system maintains a strict defensive boundary, why the HTTP deception engine isolates edge traffic from internal control paths, and how cross-protocol correlation works without introducing synchronous runtime coupling.

## Defensive Scope as an Architectural Constraint

Deception services often operate on internet-facing networks near sensitive production workloads. Blending defensive telemetry with offensive tooling such as remote shell execution, interactive reverse-shell relays, or exploit generators changes the security profile of the entire deployment. It expands legal exposure, complicates supply-chain audits, and turns any compromise of the honeypot itself into a launchpad for lateral movement.

`artexpot-rs` treats defensive scope as a hard boundary rather than a configuration option. The workspace covers passive callback capture, authenticated telemetry sessions, read-only decoy object storage, passive TLS tarpitting, active HTTP web deception, and operator management, while deliberately omitting offensive primitives. Rebuilding the core from upstream `NebuSec/ArtexPot` in Rust also created room to address six foundational reliability and concurrency failure classes through formal modeling, eliminating races in persistence, task queuing, session lifecycle management, and replay protection.

## Separating Untrusted Edge Traffic From Control Planes

![Shield Trust Boundary](../walkthrough/cards/shield-trust-boundary.png)

An HTTP deception daemon faces two fundamentally different audiences. Untrusted internet clients arrive through reverse proxies or content delivery networks, while operators, metric scrapers, and sibling services interact with administrative status and escalation paths. Serving both audiences on a single listener makes deployment fragile: a single permissive routing rule at the reverse proxy can accidentally expose operational state or control endpoints to external scanners.

Splitting the service into a dedicated edge listener and a private internal listener resolves that tension structurally. Because administrative status, telemetry export, and internal escalation routes do not exist on the edge listener at all, reverse-proxy misconfigurations cannot leak them. On the edge itself, forwarded client identity and bot-verification assertions are treated as untrusted unless the network peer is an explicitly trusted proxy, and optional cryptographic signatures with single-use nonces prevent untrusted intermediaries from forging or replaying edge decisions.

The reverse proxy enforces the complementary half of the boundary by stripping real user cookies, authorization tokens, and API keys before requests reach the deception layer. Keeping authentic credentials out of deception logs ensures the honeypot never accumulates sensitive user secrets.

## Compartmenting Cryptographic State Across Services

Sharing a single writable directory across independent daemons collapses isolation: a parsing bug in one internet-facing service could expose or corrupt keys belonging to another. `artexpot-rs` separates cryptographic signing and key-exchange state from web deception policy and session storage so each service can only reach the material required for its role.

Where two services must cooperate cryptographically, the shared secret is narrowed to a single purpose and restricted by filesystem permissions. Giving the decoy object store read-only access to the dedicated canary signing key allows it to verify minted decoy credentials locally without gaining any ability to modify deception policy, clear active blocks, or alter edge configuration.

## Stateless Cross-Protocol Canary Correlation

![S3 Decoy Store and Guard](../walkthrough/cards/s3-decoy-store.png)

Scanners frequently harvest synthetic credentials from HTTP decoy probes and replay them against object storage endpoints long after the initial web request finishes. A conventional design would correlate those events by writing every issued decoy key to a shared database or performing a synchronous lookup across services on every storage authentication attempt, coupling availability and latency across two distinct protocols.

`artexpot-rs` instead uses stateless cryptographic binding. When HTTP deception serves a decoy credential, it embeds a visitor identifier and a truncated message authentication tag derived from the shared canary key directly inside the credential string. When the decoy object store later receives an authentication attempt, it verifies the embedded tag locally in constant time with zero network calls on the hot path. Only a cryptographically authentic canary triggers a signed internal escalation notice back to the deception engine.

For exact component details, port assignments, and schemas, see [Workspace Crates, Binaries, Ports, and Environment Variables](../reference/workspace-and-binaries.md) and [Shield HTTP Endpoints, Metrics, and Configuration Schemas](../reference/shield-http-and-config.md).
