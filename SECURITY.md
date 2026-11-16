# Security

## Supported baseline

The extension is qualified on Keycloak **26.8.2**. It uses private Keycloak SPIs, so qualify the intended host build and deployment topology before upgrading. Follow the [installation requirements](docs/installation.md) for HTTPS, trusted proxy headers, shared rate-limit keys and the realm's first broker login flow. Keep development mode off outside local testing.

Apply host security fixes through your Keycloak distribution and follow [Keycloak's security advisories](https://github.com/keycloak/keycloak/security/advisories) for the version and features you deploy.

## Reporting

Report suspected vulnerabilities privately to the repository maintainers. Include the extension revision, Keycloak version, relevant configuration, permissions required, and impact. Use synthetic data in reproduction steps. Keep live invitation URLs, bearer tokens, client secrets, signing keys and customer data out of issues and screenshots.

## Security boundaries

- **Issuers.** The admin API and panel use Keycloak authentication and authorization. Delegated issuers need the `manage-idp-setup-links` realm role and native management permission for the organizations they manage. Realm-wide links require platform authority and deployment policy to permit them.
- **Live connections.** Changing trust material or adding organization associations needs native identity-provider management authority or the connection's `kc.setup.delegated-updates=true` marker. Setup-created connections receive this marker. Realm owners can explicitly opt connections in or out. Shared-connection changes require authority over every existing and requested organization association.
- **Recipients.** Invitations are temporary bearer credentials that grant the authority needed for their purpose. Treat update invitations as control over the live connection's trust material, with consequences for accounts already linked to it. Revocation, expiry and relevant connection or configuration changes must stop further mutations.
- **Sessions and activation.** Session cookies, CSRF validation and proof freshness protect mutations. The idle timeout is renewable within the invitation lifetime. Reopening a still-valid invitation after an unfinished session times out rotates session secrets and discards its draft and test proofs. It cannot replace another browser's active session or restart a terminal invitation. When configured, two sign-ins must confirm the same identity. Credential updates require a successful test even when two-test confirmation is off.
- **Broker and account linking.** New setup-managed connections use the realm's default first broker login flow. Draft creation and activation refuse an enabled automatic existing-user linking step (`idp-auto-link`). The extension's replacement OIDC and SAML broker factories guard drafts and pin setup-managed backchannels. Draft creation and activation fail closed if those factories are outranked. Organization-scoped login buttons are hidden until Keycloak knows the organization. Issuer-supplied button names reject control and invisible formatting characters.
- **Test sign-ins.** Draft-provider tests compare verified identities without creating or linking application accounts. The dedicated client uses PKCE and a redirect-only default browser flow. Bounded, redacted claim previews expire after 15 minutes and are cleared on reset or completion. They are informational and separate from activation proofs.
- **Provider inputs.** Treat customer-controlled metadata, endpoints, protocol responses and claims as untrusted. Server-side metadata fetches and setup-managed OIDC backchannels require address validation and pinning, TLS verification and bounded responses. Outbound calls have per-connection or per-invitation limits and a finite per-JVM budget. Protocol trust checks must hold in tests and live sign-ins.
- **Secrets and destinations.** Client credentials and notification signing material must stay out of recipient readbacks and diagnostics. Notification delivery requires an approved origin. Completion links are destinations the recipient explicitly clicks.

## Optional SCIM

Provisioning is off by default. Offering it through a setup link requires native realm, identity-provider and user management authority. It is available for realm-wide and single-organization connections. Issuance rechecks the link and the active provider binding under lock. Each identity provider can have one provisioning connection reserving it at a time. An issuer can withdraw a pending provisioning offer after SSO activation while leaving SSO active.

The wizard shows the bearer token once. Credentials are scoped to the connection and permitted operations. Account adoption requires a matching subject already linked to the same identity provider. SCIM can disable an exclusively owned account. A Keycloak administrator must re-enable a disabled account before a directory retry can restore its provisioning access. Disabling the provisioning connection retires its credentials and removes only the access it granted. See [connection provisioning](docs/connection-provisioning.md).

## Review scope

Review the extension's administrator and recipient surfaces, broker and native permission integrations, optional provisioning and notifications, and shipped artifacts and fixtures. Report boundary failures with the actor's permissions, reachable operation and affected realm, organization or connection. Native authentication, authorization, organization routing and deployment settings remain Keycloak responsibilities. Assess how the extension integrates with them.

The development snapshot is qualified with a fresh extension schema. Earlier local snapshot schemas are outside the supported upgrade path.
