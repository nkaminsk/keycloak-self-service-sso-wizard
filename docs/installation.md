# Installation

## Supported host

Build and qualify against Keycloak **26.8.1**, using JDK 21 or later. The provider uses Keycloak's existing database connection and adds its own metadata tables through Liquibase. It does not need a separate database service in production.

Install the JAR before Keycloak augmentation:

```dockerfile
FROM quay.io/keycloak/keycloak:26.8.1
COPY keycloak-self-service-sso-wizard-1.0.0-SNAPSHOT.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
```

Supply your normal Keycloak database, hostname, TLS and proxy configuration. Use an approved image digest in your deployment. Changing the provider or build-time Keycloak features requires a new `kc.sh build`.

## Required configuration

- Serve the panel, invitation and broker callbacks at the intended public HTTPS origin. Configure `KC_HOSTNAME` and trusted proxy headers for your topology.
- Set `KC_IDP_SETUP_RATE_LIMIT_HMAC_KEY` to a shared secret of at least 32 random bytes, identical on every node. Keep it stable across restarts.
- Keep native outgoing HTTP redirects disabled (`connectionsHttpClient` / `default` / `allow-redirects=false`, the native default).
- Keep `KC_IDP_SETUP_DEVELOPMENT_MODE` disabled. The repository's loopback HTTP settings and synthetic credentials belong only to local tests.

Setup-managed OIDC backchannels use direct connections and Keycloak's truststore. The extension revalidates and pins DNS, disables redirects, and limits responses to 1 MiB and requests to ten seconds. The shared budget is four concurrent requests per JVM. Qualify peak sign-in load and any outbound-proxy or client-certificate requirements before production rollout.

Open `/realms/master/idp-setup/admin` with an existing instance administrator account. Realm administrators use `/realms/{realm}/idp-setup/admin`. The panel uses native Keycloak permissions; it does not create a separate administrator account.

## Organizations

Organizations are optional. Enable Keycloak's Organization feature before issuing organization-scoped links, and create the organizations in Keycloak first. Realm connections without organizations are enabled by default for native platform administrators. Set `KC_IDP_SETUP_ALLOW_REALM_WIDE_LINKS=false` to require organization scope instead.

Delegated issuers need native permissions for their organizations. The extension rechecks that authority and checks every association of a shared target before allowing updates. Configure advanced native organization and login behavior in Keycloak.

## Optional notifications

Notifications can be left unconfigured. To enable them, set the shared `KC_IDP_SETUP_WEBHOOK_ENCRYPTION_KEY` (32-byte base64 key) and explicitly approve destination origins with `KC_IDP_SETUP_WEBHOOK_ORIGINS`. Then save the realm's notification URL in Settings. Save its shown-once signing secret and verify signatures at the receiver. Activity records setup events and delivery outcomes.

Keep encryption and rate-limit keys in your deployment's secret store. Retain them with database recovery material; rotating or losing keys requires a coordinated recovery procedure.

## Existing installations

`KC_IDP_SETUP_SESSION_TTL_SECONDS` controls the session inactivity window: 1,800 seconds by default, between 60 and 3,600. User interaction renews the session within the invitation's expiry; background polling does not. Reopening an inactive, unfinished invitation starts setup again with a fresh draft and tests.

Previously consumed invitations from the old fixed-session behavior need one replacement link after their session expires: the old build discarded their ticket hash. Unopened invitations and still-valid browser sessions continue to work.

The API path and persistence identifiers stay stable. The initial schema is retained for compatibility, including inert legacy domain metadata. DNS ownership and routing operations are not part of this distribution. Existing native Keycloak settings remain native state; reconcile any previously configured routes in Keycloak before retiring an older installation.

Back up the database and configuration before replacing a provider. Install only one extension JAR, qualify the replacement in staging, and verify existing invitations, profiles and application account reuse. Earlier experimental schemas are not a supported upgrade baseline.
