# Installation

## Supported host

Build and qualify against Keycloak **26.8.2**, using JDK 21 or later. The provider uses Keycloak's existing database connection and adds its own metadata tables through Liquibase. It does not need a separate database service in production.

Install the JAR before Keycloak augmentation:

```dockerfile
FROM quay.io/keycloak/keycloak:26.8.2
COPY keycloak-self-service-sso-wizard-1.0.0-SNAPSHOT.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
```

Supply your normal Keycloak database, hostname, TLS and proxy configuration. Use an approved image digest in your deployment. Changing the provider or build-time Keycloak features requires a new `kc.sh build`.

## Required configuration

- Serve the panel, invitation and broker callbacks at the intended public HTTPS origin. Configure `KC_HOSTNAME` and trusted proxy headers for your topology.
- Set `KC_IDP_SETUP_RATE_LIMIT_HMAC_KEY` to a shared secret of at least 32 random bytes, identical on every node, for example the output of `openssl rand -base64 32`. Keep it stable across restarts. Startup rejects short or low-variety values; it cannot verify that a key was generated randomly.
- Keep native outgoing HTTP redirects disabled (`connectionsHttpClient` / `default` / `allow-redirects=false`, the native default).
- Keep `KC_IDP_SETUP_DEVELOPMENT_MODE` disabled. The repository's loopback HTTP settings and synthetic credentials belong only to local tests.
- Keep account linking verified in each realm's default first broker login flow. Connections created through setup links are controlled by their recipients and use that flow, so creating and activating them is refused while the flow contains an enabled **Automatically set existing user** (`idp-auto-link`) step. Keycloak's default flow, which confirms links by email or re-authentication, is supported.
- Install no other provider that replaces Keycloak's `oidc` or `saml` identity-provider factories. This extension replaces both (order 100) to guard drafts and pin setup-managed backchannels; if another provider outranks it, draft creation and activation fail closed with `broker_guard_inactive`.

Setup-managed OIDC backchannels use direct connections and Keycloak's truststore. The extension revalidates and pins DNS, disables redirects, and limits responses to 1 MiB and requests to ten seconds, including token refresh. Outbound calls share a finite JVM budget with a per-connection or per-invitation limit. A single slow provider cannot consume more than its limit; aggregate load can still exhaust the shared budget:

| Variable | Default | Meaning |
| --- | --- | --- |
| `KC_IDP_SETUP_OUTBOUND_MAX_CONCURRENCY` | 64 | Concurrent outbound calls per JVM (1–1024). |
| `KC_IDP_SETUP_OUTBOUND_MAX_PER_CONNECTION` | 4 | Concurrent calls for one connection or invitation. |
| `KC_IDP_SETUP_OUTBOUND_ACQUIRE_WAIT_MILLIS` | 1000 | How long a call waits for capacity before failing (0–10000). |

Qualify peak sign-in load and any outbound-proxy or client-certificate requirements before production rollout.

Recipient setup requests are limited per setup session (`KC_IDP_SETUP_SESSION_RATE_LIMIT`, default 60 per minute) and in aggregate per source address (`KC_IDP_SETUP_SESSION_ADDRESS_RATE_LIMIT`, default 600 per minute), so several customers behind one office NAT do not exhaust each other's budget.

Open `/realms/master/idp-setup/admin` with an existing instance administrator account. Realm administrators use `/realms/{realm}/idp-setup/admin`. The panel uses native Keycloak permissions; it does not create a separate administrator account. The first visit registers the panel URL as a host-relative redirect URI on the realm's `security-admin-console` client. To disable the panel for a realm, remove those redirect URIs in the native console; the extension records its registration and never restores removed URIs.

## Organizations

Organizations are optional. Enable Keycloak's Organization feature before issuing organization-scoped links, and create the organizations in Keycloak first. Realm connections without organizations are enabled by default for native platform administrators. Set `KC_IDP_SETUP_ALLOW_REALM_WIDE_LINKS=false` to require organization scope instead.

Delegated issuers need the `manage-idp-setup-links` realm role and native permissions for their organizations. That is enough to invite new connections. Update links (`ROTATE_CREDENTIALS`, `MAINTAIN`) and adding organizations to an existing connection change a live connection's trust, so they additionally require native `manage-identity-providers` unless the connection was itself created through a setup link. Such connections carry the `kc.setup.delegated-updates=true` configuration value; realm owners can add or remove it natively to opt a connection in or out of delegated updates. The extension rechecks this authority and every association of a shared target before allowing updates. Configure advanced native organization and login behavior in Keycloak.

Connections created for organizations are listed on the login page only once their organization is known (Keycloak's `kc.org.broker.login.hide-when-org-unknown`), so one customer's button never appears to every tenant.

Normal organization sign-in can require Keycloak's email verification. Configure the realm's SMTP settings before onboarding users who need that verification. Setup-link tests stop before account creation and do not send verification emails.

## Optional notifications

Notifications can be left unconfigured. To enable them, set the shared `KC_IDP_SETUP_WEBHOOK_ENCRYPTION_KEY` (32-byte base64 key) and explicitly approve destination origins with `KC_IDP_SETUP_WEBHOOK_ORIGINS`. Then save the realm's notification URL in Settings. Save its shown-once signing secret and verify signatures at the receiver. Activity records setup events and delivery outcomes.

Each delivery carries `X-Idp-Setup-Timestamp` (Unix seconds) and `X-Idp-Setup-Signature-V2: sha256=<hex HMAC-SHA256 of "timestamp.eventId.body">`. Verify V2 and reject timestamps outside a short tolerance (for example five minutes) to limit the replay window. Process each event ID only once, so retries or replays within that window do not repeat an action. The original `X-Idp-Setup-Signature` (HMAC of `eventId.body`) is still sent for existing receivers.

Keep encryption and rate-limit keys in your deployment's secret store. Retain them with database recovery material; rotating or losing keys requires a coordinated recovery procedure.

## Existing installations

Reissue existing update invitations after upgrading: older target fingerprints predate the native/delegated authority checks and are rejected. This does not change live connections or CREATE invitations. Older connections without the delegation marker need native identity-provider authority or an explicit owner opt-in before a delegated issuer can invite updates.

`KC_IDP_SETUP_SESSION_TTL_SECONDS` controls the session inactivity window: 1,800 seconds by default, between 60 and 3,600. User interaction renews the session within the invitation's expiry; background polling does not. Reopening an inactive, unfinished invitation starts setup again with a fresh draft and tests.

Previously consumed invitations from the old fixed-session behavior need one replacement link after their session expires: the old build discarded their ticket hash. Unopened invitations and still-valid browser sessions continue to work.

The API path and persistence identifiers stay stable. The initial schema is retained for compatibility, including inert legacy domain metadata. DNS ownership and routing operations are not part of this distribution. Existing native Keycloak settings remain native state; reconcile any previously configured routes in Keycloak before retiring an older installation.

Back up the database and configuration before replacing a provider. Install only one extension JAR, qualify the replacement in staging, and verify existing invitations, profiles and application account reuse. Earlier experimental schemas are not a supported upgrade baseline.
