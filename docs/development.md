# Development and verification

Use JDK 21+, Node.js 22+, npm and Docker with Compose v2. The pinned Keycloak baseline is 26.8.1.

## Local checks

```sh
npm --prefix ui ci
npm --prefix admin-ui ci
npm --prefix browser-tests ci
npm --prefix ui run verify
npm --prefix admin-ui run verify
./mvnw package
node --test scripts/*.test.mjs
node scripts/check-layer-boundaries.mjs
```

Use `mvnw.cmd` on Windows. `npm run verify` runs tests, TypeScript, ESLint and the frontend build. Rebuild and commit both hosted bundles when their sources change. Dependency notices are generated with the bundles. Java unit tests run during packaging.

## Native sign-in checks

```sh
cd browser-tests
npx playwright install chromium firefox
npm test -- --project=chromium --project=firefox
```

The build helper packages the current source first. Tests start an isolated optimized Keycloak/PostgreSQL stack on a loopback port, create synthetic realms and identity providers, exercise real sign-ins, and remove their own stack afterward. They do not use the persistent local demo database.

For a focused run after building, use `npx playwright test specs/flows.spec.js specs/failures.spec.js specs/recipient-journey.spec.js --project=chromium --project=firefox`. This covers both protocols, failed/cancelled tests, matching identity proofs, metadata imports and application account reuse.

The harness can test a deployment prefix with `IDP_BROWSER_RELATIVE_PATH=/auth`, and local TLS with `IDP_BROWSER_TLS=1`. Certificate exceptions and private HTTP endpoints in these fixtures are test-only. The URL-import fixture uses an explicit public hostname and dynamic backchannel so host browsers and container token exchanges reach the same synthetic provider.

`./mvnw verify -Pe2e` runs the Java HTTP/container checks. The optional release harness has separate cluster/recovery tests under `browser-tests/release-tests`; consult its commands before running expensive qualification.

## Changing the supported host

The provider relies on private Keycloak APIs. A version update needs compilation, unit/UI checks, native OIDC and SAML sign-ins, update/account-reuse checks, schema validation and deployment-path qualification. Local synthetic providers do not certify an external customer's provider configuration.

Keep generated reports, credentials, database backups and screenshots containing invitation tokens out of commits. The current user-guide images contain synthetic examples with credentials masked.
