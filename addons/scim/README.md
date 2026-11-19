# Keycloak SCIM provisioning add-on

An independent provider for Keycloak 26.8.2. It is also compiled into the main SSO extension JAR. In both cases every provider here is compiled in only when `KC_IDP_SETUP_PROVISIONING_ENABLED=true` during `kc.sh build`, and answers only while it is still true at run time; see [connection provisioning](../../docs/connection-provisioning.md). Native Organizations are needed for organization connections; realm-wide connections (pinned to an identity provider outside every organization) work without them. The SSO setup provider is optional and is not a dependency.

Build the owner UI and provider with Node.js and JDK 21:

```sh
npm ci --prefix addons/scim/admin-ui
npm run verify --prefix addons/scim/admin-ui
mvn -f addons/scim/pom.xml package
```

For a standalone installation, place `addons/scim/target/keycloak-scim-provisioning-1.0.0-SNAPSHOT.jar` in Keycloak's `providers/` directory and run `KC_IDP_SETUP_PROVISIONING_ENABLED=true kc.sh build`. Set the flag again when starting Keycloak. Choose one artifact per server: the standalone JAR for provisioning by itself or the SSO extension JAR for setup links with provisioning. Both artifacts register the same SCIM providers.

A reproducible independent container image uses only the add-on JAR:

```sh
docker build -f addons/scim/Dockerfile -t keycloak-scim-provisioning:local addons/scim
```

The standalone image enables provisioning at build time and at startup. `KEYCLOAK_VERSION` defaults to `26.8.2` and `KEYCLOAK_DB` defaults to `postgres`. For MySQL qualification, rebuild with `--build-arg KEYCLOAK_DB=mysql` and a separate image tag. Configure the native database and independent rate HMAC key when starting the server.

Open `/realms/{realm}/scim-provisioning/admin`. The native `security-admin-console` client uses PKCE. Every discovery and management operation requires both native realm management and user management authority; an SSO-specific delegated role grants no authority here. Master administrators can choose a native target realm, then **Realm-wide connections** or an enabled organization. Remove the SCIM panel redirects from the native client to disable panel sign-in after the first visit.

The owner API is `/admin/realms/{realm}/scim-provisioning`, with `/access`, `/organizations`, `/organizations/{id}/providers`, `/organizations/{id}/connections`, `/realm/providers` and `/realm/connections`. Connection credential issue, rotation, revocation, activation and disable are scoped under the two `connections` paths. A realm-wide connection must pin an enabled provider that belongs to no organization. The public endpoint and exact OAuth audience are `/realms/{realm}/scim-provisioning/connections/{id}/scim/v2` at the configured frontend origin and native HTTP relative path.

Static credentials are shown once and stored only as hashes. OAuth credentials require an enabled confidential service-account client, its enabled service-account subject, the exact issuer/audience and a current immutable connection binding. Draft credentials permit discovery only. To disable, send `POST .../connections/{id}/disable` with `{"expectedVersion":7}`, using the version from the connection view. A directory with active projections returns HTTP 200 with state `DISABLING` and a new version. Its bearer credentials are retired and OAuth access stops immediately. Repeat the same request with each returned version until the state is `DISABLED`. Each cleanup request handles at most 100 projections and 100 group memberships. The panel continues automatically. After an interruption, resume from the current connection view. The provider remains reserved until cleanup completes.

Disable removes access the connector granted and preserves native accounts, existing organization memberships and empty native groups. A native user or group already deleted by an administrator can be retired from the directory. Conflicting ownership on a surviving object stops the current batch. Earlier batches remain committed and SCIM stays blocked. Reconcile the conflicting membership or group in Keycloak and resume disable. Metadata cleanup does not remove native users or access. Native admin events record connection/resource lifecycle and membership changes; no SSO notification outbox is used.

Every connection must allow Users. Groups are optional, and their members must be users provisioned and owned by that same connection. The owner form and API reject a groups-only scope before creating a connection.

## Deployment settings

All settings are independent of the SSO provider:

| Variable | Default |
| --- | --- |
| `KC_SCIM_PROVISIONING_RATE_LIMIT_HMAC_KEY` | Required in production; at least 32 random bytes, identical across nodes |
| `KC_SCIM_PROVISIONING_DEVELOPMENT_MODE` | `false`; explicit local development only |
| `KC_SCIM_PROVISIONING_OWNER_RATE_LIMIT` | `60` requests per minute per realm/source |
| `KC_SCIM_PROVISIONING_SCIM_RATE_LIMIT` | `120` requests per minute per realm/source |
| `KC_SCIM_PROVISIONING_CONNECTION_LIMIT` | `10` retained connections per organization, and per realm for realm-wide connections |
| `KC_SCIM_PROVISIONING_ACTIVE_CREDENTIAL_LIMIT` | `2` per connection |
| `KC_SCIM_PROVISIONING_TOTAL_CREDENTIAL_LIMIT` | `20` retained credentials per connection |
| `KC_SCIM_PROVISIONING_METADATA_RETENTION_DAYS` | `30` |
| `KC_SCIM_PROVISIONING_CLEANUP_BATCH` | `100` metadata operations |
| `KC_SCIM_PROVISIONING_CLEANUP_INTERVAL_SECONDS` | `60` |

Rate buckets use an independent JPA entity/table and independently committed transactions; invalid bearers cannot bypass the realm/source budget by changing connection IDs or credentials. Cleanup runs without notification configuration. Active/recovery ownership survives normal retention. Missing organizations receive a metadata grace period; disabled organizations still own metadata. Connection quota includes disabled retained rows.

## Qualification

The moved Java tests cover OAuth audience/service-account restrictions, connection/credential quotas and races, scoped SQL/filtering/pagination, native organization groups, account-preserving access removal, rollback and bounded cleanup. The owner SPA tests cover one-time secrets, stale async selection, resource/provider validation and safe quota feedback. Native acceptance must additionally exercise standalone and bundled SCIM, exercise native owner denial when either required authority is absent, and assert native users/accounts survive successful and failed disable. With provisioning disabled, the bundled artifact must expose no provisioning routes, tables or timers.


The independent native suite is `node browser-tests/node_modules/@playwright/test/cli.js test -c addons/scim/browser-tests/playwright.config.js` after building the matching disposable images. From the repository root, `node browser-tests/support/build-scope-images.js --mysql` builds the SSO-only, standalone SCIM, bundled SCIM and MySQL candidates from already built provider JARs and records their hashes in `target/sso-scope-images/images.json`. It also builds standalone and bundled `/auth` images. The suite runs one worker across standalone and bundled Chromium and Firefox projects, including master and realm owner sign-in at `/auth`, and a core-only isolation check. Image overrides are `SCIM_BROWSER_ADDON_IMAGE`, `SCIM_BROWSER_BOTH_IMAGE`, `SCIM_BROWSER_CORE_IMAGE`, `SCIM_BROWSER_ADDON_AUTH_IMAGE` and `SCIM_BROWSER_BOTH_AUTH_IMAGE`. Set `SCIM_BROWSER_RESULTS` to choose the evidence directory. The fixtures use fresh random Compose projects and delete only those fixtures on completion. Set `IDP_BROWSER_SCIM_CLEANUP_INTERVAL=5` to accelerate the supported bounded cleanup timer in disposable tests. Set `SCIM_BROWSER_MYSQL=1` and `SCIM_BROWSER_MYSQL_IMAGE` to a separately MySQL-augmented add-on image for the native capacity case. Screenshots mask one-time credentials, and traces are disabled so test evidence does not retain response secrets.

### Directory scale check

After building the bundled SCIM image, run the dedicated PostgreSQL project from the repository root.

```sh
SCIM_BROWSER_SCALE=1 node browser-tests/node_modules/@playwright/test/cli.js test \
  -c addons/scim/browser-tests/playwright.config.js --project=directory-scale
```

The fixture seeds 10,005 users and 10,005 groups and checks the first, deep, final and empty pages for both collections. A filtered walk verifies all 1,999 matching visible IDs in each collection across 21 consecutive pages using alternating GET and POST requests. Each page records its request time. Set `SCIM_BENCH_SHA256` to the expected bundled JAR checksum to verify the running provider. The project deletes its disposable database when it finishes.
