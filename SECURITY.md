# Security

## Supported baseline

This extension targets Keycloak 26.8.1. Its private SPI use requires explicit qualification of host upgrades. The repository's HTTP endpoints, passwords and private-network exceptions for browser fixtures are synthetic local test configuration.

## Reporting

Report vulnerabilities privately to the repository maintainers. Include the affected revision, attacker permissions, configuration prerequisites, reproduction steps and impact. Do not put live invitation URLs, tokens, client secrets, signing keys or customer data in issues or screenshots.

## Host dependency advisories

The qualified Keycloak 26.8.1 image contains these dependencies, checked on November 1, 2026. They are provided by the host and are not bundled into this extension JAR.

| Dependency | Advisory and condition | Action |
| --- | --- | --- |
| OpenTelemetry API 1.62.0 | [CVE-2026-118259](https://github.com/advisories/GHSA-ccrj-gw8r-854m): crafted `tracestate` parsing can consume excessive CPU when trace-context extraction is enabled. | Keep tracing disabled on this baseline, or qualify a host release containing OpenTelemetry 1.67.0 or later. |
| Guava 33.6.0-jre | [CVE-2026-102554](https://github.com/advisories/GHSA-xxph-c9ww-hj94): native Java deserialization of affected collections can allocate excessive memory. No extension path deserializes Java objects from recipient input. | Qualify a host release containing Guava 33.7.2 or later; do not accept untrusted Java-serialized objects. |

Keep host libraries under Keycloak's dependency management. Replacing them through the extension JAR can create incompatible classpaths. Baseline test results do not certify every host feature or deployment configuration.

## Security boundaries

- Native Keycloak permissions bound an issuer to authorized realms, organizations and existing connections. Shared-connection updates require authority over every association.
- Invitation URLs are temporary bearer capabilities. The recipient receives setup authority for that invitation, not general administrator access. Revocation, expiry and target/configuration drift must fail closed.
- Setup sessions, CSRF validation and proof freshness protect state changes. Required two-test confirmation cannot be bypassed by acknowledging an untested risk.
- Setup sessions have a renewable idle timeout, capped by invitation expiry. The original invitation can restart an inactive, unfinished setup; restart rotates session secrets and discards its hidden draft and test proofs. It cannot replace an active session in another browser or reopen a terminal invitation.
- Sign-in probes compare provider identities without creating or linking application user accounts. Ordinary application login remains a separate operation governed by Keycloak and the application.
- Provider metadata, endpoints, protocol responses and claim values are untrusted. Network address validation/pinning, TLS verification, bounded parsing and protocol trust checks must hold across import, draft correction and activation.
- Client credentials and notification signing material must not appear in recipient readbacks, diagnostic events or public screenshots. Completion links are explicit user-clicked destinations, not protocol callbacks.

## Scope

Review the extension, its administrator/recipient UIs, build and test fixtures, and optional notification delivery. Native Keycloak authentication and authorization are trusted dependencies, but their integration and configuration are part of the review boundary. Advanced native organization/routing administration belongs to Keycloak.

The retained migration identifiers and inert legacy policy fields preserve existing storage compatibility. They do not expose domain-ownership or routing features. Old invitations requiring a removed domain operation must be replaced rather than silently weakened.
