# Optional deployment qualification

This separate harness exercises notification delivery, recovery, clustering, database variants and telemetry boundaries against the current packaged extension. It is not needed for ordinary frontend or Java unit development.

```sh
npm run test:release -- --project=chromium
```

The build step packages the current source and records artifact identity under `target/release-validation`. The harness creates its own disposable services; do not point it at a retained database. Inspect the relevant spec and Compose configuration before selecting a database or recovery scenario.

Run the ordinary native sign-in suite first. Deployment qualification supplements those checks; it does not certify a different Keycloak version, external identity provider or production topology.

Generated reports, database snapshots, credentials, keys and raw event payloads belong in ignored test output. Keep release evidence with the exact source commit, Keycloak image and JAR checksum.
