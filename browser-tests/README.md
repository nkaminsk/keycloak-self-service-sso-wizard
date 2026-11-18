# Native browser tests

These tests run the packaged extension on optimized Keycloak 26.8.2 with disposable PostgreSQL, synthetic identity providers and real OIDC/SAML sign-ins.

```sh
npm ci
npm --prefix ../ui ci
npm --prefix ../admin-ui ci
npm --prefix ../addons/scim/admin-ui ci
npx playwright install chromium firefox
npm test -- --project=chromium --project=firefox
```

`npm test` rebuilds the recipient, setup administration and SCIM administration bundles, runs Java unit tests and packages the provider before starting browsers. Each worker owns a random loopback-bound Compose project and removes its fixtures afterward.

A disposable internal mailbox completes Keycloak's native email verification during organization sign-in. Its ports are not published, and the fixtures keep account-linking and email-verification checks enabled.

For a focused run after packaging:

```sh
npx playwright test specs/flows.spec.js specs/failures.spec.js specs/recipient-journey.spec.js --project=chromium --project=firefox
```

Coverage includes realm/organization authorization, shared connections, invitation lifecycle and session isolation, actual metadata import, claims, same-account proofs, failed/cancelled sign-ins, target-preserving updates, account reuse, profiles, completion links and activity.

`specs/connection-provisioning.spec.js` builds a separate optimized image with SCIM enabled. It checks that a recipient can turn provisioning on after activating SSO, that a provisioned user signs in to the same account, and that deactivation blocks subsequent sign-in.

The default project list also includes WebKit. Native Windows WebKit has known automation differences; `npm run test:webkit:linux` provides an isolated Linux browser when qualifying that engine. Chromium/Firefox are the routine CI targets. Browser results do not establish real Safari or external-provider certification.

Server-only cases carry the `@server` tag and run once per applicable deployment or database, alongside Chromium. Tests that interact with a browser also run in the other configured engines.

The default reporter requires every selected test to pass on its first run. Skips, expected failures and retries fail verification. To check archived JSON reports together, run `node support/summarize-results.mjs <report1.json> <report2.json>` from this directory.

For a whole-suite deadline, pass Playwright's `--global-timeout` in milliseconds to `npm run test:webkit:linux --`. Playwright enforces the deadline and runs fixture teardown.

## Fixture options

- `IDP_BROWSER_PREBUILT_IMAGE`: reuse a specifically built image. The running provider JAR hash is logged.
- `IDP_BROWSER_RELATIVE_PATH=/auth`: bake and exercise a deployment prefix.
- `IDP_BROWSER_TLS=1`: exercise the local TLS proxy with its generated test certificate.
- `IDP_BROWSER_DB=mysql`: optional MySQL fixture qualification.

The URL-import suite opts into an explicit public hostname with a dynamic backchannel. This lets host browsers reach authorization while Keycloak reaches the synthetic token/JWKS endpoints internally. Production network validation is unchanged.

Use separate report/output directories for concurrent runs. Full traces and screenshots may contain synthetic credentials or invitation capabilities; keep generated results out of commits.

Optional cluster, notification and recovery tests use `npm run test:release` and the separate configuration under `release-tests/`.
