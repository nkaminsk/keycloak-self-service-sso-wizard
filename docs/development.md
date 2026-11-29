# Development and verification

Use JDK 21+, Node.js 22+, npm and Docker with Compose v2. The pinned Keycloak baseline is 26.8.2.

The wizard (`us.illimite.keycloak.idpsetup`) and the SCIM add-on (`us.illimite.keycloak.scim`) organize Java packages by role. Start in `controllers/` for a route, `actions/` for shared request preparation, and `services/` for the workflow. Domain values live in `models/`, HTTP payloads in `models/api/`, and entity mappings in `models/db/`. Look under `repositories/` for persistence and queries, for example `repositories/audit/` in the wizard.

`config/` reads deployment settings. `security/` decides access and enforces security policy. Keycloak entry points live under `providers/`, scheduled work under `jobs/`, and outbound HTTP code under `clients/`. Both modules keep failures shared across layers in `errors/`. Each module registers its providers and Liquibase changelog under `src/main/resources/META-INF/`.

## Local checks

```sh
npm --prefix ui ci
npm --prefix admin-ui ci
npm --prefix addons/scim/admin-ui ci
npm --prefix browser-tests ci
npm --prefix ui run verify
npm --prefix admin-ui run verify
npm --prefix addons/scim/admin-ui run verify
./mvnw clean package
node --test scripts/*.test.mjs
node scripts/check-layer-boundaries.mjs
```

Use `mvnw.cmd` on Windows. `npm run verify` runs tests, TypeScript, ESLint and the frontend build. Rebuild and commit each hosted bundle when its source changes. Dependency notices are generated with the bundles. Java unit tests run during packaging. Use clean packaging so removed classes and assets cannot remain in the JAR; keep evidence and backups outside the disposable `target/` directory.

Check the packaged inventory before distributing it:

```sh
node scripts/check-distribution.mjs target/keycloak-self-service-sso-wizard-1.0.0.jar
```

## Local server

```sh
docker compose up --build -d
```

After packaging, this starts Keycloak at `http://localhost:8088` with synthetic `admin` / `admin` credentials. Use it only for local development. `docker compose down` preserves its database.

## Native sign-in checks

Follow the [browser-test guide](../browser-tests/README.md) for disposable OIDC/SAML fixtures, focused runs and deployment options. These tests exercise real sign-ins without using the persistent local demo database.

`./mvnw clean verify -Pe2e` runs the Java HTTP/container checks. The [release-test guide](../browser-tests/release-tests/README.md) covers optional cluster, notification and recovery qualification.

For independent SCIM packaging and the standalone/bundled native matrix, see the [provisioning qualification instructions](../addons/scim/README.md#qualification).

## Changing the supported host

The provider relies on private Keycloak APIs. A version update needs compilation, unit/UI checks, native OIDC and SAML sign-ins, update/account-reuse checks, schema validation and deployment-path qualification. Local synthetic providers do not certify an external customer's provider configuration.

Keep generated reports, credentials, database backups and screenshots containing invitation tokens out of commits. The current user-guide images contain synthetic examples with credentials masked.
