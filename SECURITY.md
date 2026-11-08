# Security

## Supported baseline

This extension targets Keycloak 26.8.2. Its private SPI use requires explicit qualification of host upgrades. The repository's HTTP endpoints, passwords and private-network exceptions for browser fixtures are synthetic local test configuration.

## Reporting

Report vulnerabilities privately to the repository maintainers. Include the affected revision, attacker permissions, configuration prerequisites, reproduction steps and impact. Do not put live invitation URLs, tokens, client secrets, signing keys or customer data in issues or screenshots.

## Host dependency advisories

Use Keycloak 26.8.2 for its organization-login and SAML-brokering security fixes. Replacing only this extension JAR does not patch an older Keycloak server.

The Keycloak 26.8.2 image contains these dependencies, checked on November 5, 2026. They are provided by the host and are not bundled into this extension JAR.

| Dependency | Advisory and condition | Action |
| --- | --- | --- |
| OpenTelemetry API 1.62.0 | [CVE-2026-118259](https://github.com/advisories/GHSA-ccrj-gw8r-854m): crafted `tracestate` parsing can consume excessive CPU when trace-context extraction is enabled. | Keep tracing disabled on this baseline, or qualify a host release containing OpenTelemetry 1.67.0 or later. |
| Guava 33.6.0-jre | [CVE-2026-102554](https://github.com/advisories/GHSA-xxph-c9ww-hj94): native Java deserialization of affected collections can allocate excessive memory. No extension path deserializes Java objects from recipient input. | Qualify a host release containing Guava 33.7.2 or later; do not accept untrusted Java-serialized objects. |

Keep host libraries under Keycloak's dependency management. Replacing them through the extension JAR can create incompatible classpaths. Baseline test results do not certify every host feature or deployment configuration.

## Security boundaries

- Native Keycloak permissions bound an issuer to authorized realms, organizations and existing connections. Shared-connection updates require authority over every association.
- Organization authority lets an issuer invite new connections. Changing an existing connection's trust material or organization associations also requires native `manage-identity-providers`, unless a setup link created that connection (`kc.setup.delegated-updates=true`). The extension must never let an issuer change a native connection they could not change natively.
- Invitation URLs are temporary bearer capabilities. The recipient receives setup authority for that invitation, not general administrator access. Revocation, expiry and target/configuration drift must fail closed. An update invitation's holder chooses the trust anchor for every user already linked to that connection, so treat it as administrator access to that connection.
- Setup sessions, CSRF validation and proof freshness protect state changes. Required two-test confirmation cannot be bypassed by acknowledging an untested risk, and update links never accept that acknowledgement.
- New customer-controlled connections inherit the realm's default first broker login flow. Creation and activation are refused while that flow links existing accounts without verification (`idp-auto-link`). Organization connections are hidden from the login page until their organization is known, and recipient-chosen button names reject control and invisible formatting characters.
- Draft admission and backchannel pinning depend on this extension's replacements for the native `oidc` and `saml` broker factories. If another provider outranks them, draft creation and activation fail closed.
- Outbound calls to customer-controlled endpoints have per-connection and per-invitation concurrency limits inside a finite JVM-wide budget. A single connection cannot consume more than its limit; aggregate load can exhaust the shared budget.
- Setup sessions have a renewable idle timeout, capped by invitation expiry. The original invitation can restart an inactive, unfinished setup; restart rotates session secrets and discards its hidden draft and test proofs. It cannot replace an active session in another browser or reopen a terminal invitation.
- Sign-ins through invitation-owned draft providers compare identities without creating or linking application user accounts. The dedicated public test client uses PKCE and a redirect-only default browser flow; other native authentication routes remain governed by Keycloak's realm policies.
- Returned-claim previews are bounded, redacted invitation-session readbacks of native verified material. Each run's preview expires after 900 seconds and is removed with its proof on reset or completion. Previews are separate from equality proofs, activity records and notifications, and cannot affect authentication or activation decisions.
- Provider metadata, endpoints, protocol responses and claim values are untrusted. Network address validation/pinning, TLS verification, bounded parsing and protocol trust checks must hold across import, draft correction and activation.
- Client credentials and notification signing material must not appear in recipient readbacks, diagnostic events or public screenshots. Completion links are explicit user-clicked destinations, not protocol callbacks.

## Scope

Review the extension, its administrator/recipient UIs, build and test fixtures, and optional notification delivery. Native Keycloak authentication and authorization are trusted dependencies, but their integration and configuration are part of the review boundary. Advanced native organization/routing administration belongs to Keycloak.

The retained migration identifiers and inert legacy policy fields preserve existing storage compatibility. They do not expose domain-ownership or routing features. Old invitations requiring a removed domain operation must be replaced rather than silently weakened.

Update invitations issued before the native/delegated authority checks use an unversioned target fingerprint and are rejected after upgrade. Reissue them under the current authority rules; existing live connections and CREATE invitations are unaffected.
