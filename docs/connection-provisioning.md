# Connection provisioning (SCIM)

Provisioning lets a customer's directory (Entra ID, Okta, or any SCIM 2.0 client) create, update and deactivate the
users and groups behind their SSO connection, the way Auth0's self-service setup offers an optional provisioning step.
It ships inside the main extension JAR and is **off by default**.

## Turn it on

| Variable | Default | Meaning |
| --- | --- | --- |
| `KC_IDP_SETUP_PROVISIONING_ENABLED` | `false` | `true` registers the provisioning providers during the Keycloak build and enables their routes and background tasks at runtime. |
| `KC_SCIM_PROVISIONING_RATE_LIMIT_HMAC_KEY` | none | Required in production once provisioning is on: at least 32 random bytes, identical on every node. |

**Set the flag at build time and at run time.** Keycloak decides which providers exist during `kc.sh build`, so an
optimized image (`start --optimized`) must be built with `KC_IDP_SETUP_PROVISIONING_ENABLED=true` (the repository
`Dockerfile` takes `--build-arg IDP_SETUP_PROVISIONING=true`), and the server must also run with it. `start-dev` and a
plain `start` rebuild on startup, so the run-time value is enough there. The SSO wizard offers provisioning only when
both hold: if the flag is set at run time on an image built without it, provisioning stays unavailable.

The other `KC_SCIM_PROVISIONING_*` limits in the [add-on README](../addons/scim/README.md#deployment-settings) apply
unchanged. Set the same values on every node and restart. While the flag is off at run time, no provisioning route
answers (404), no provisioning timer runs, the link option is rejected, and the customer wizard never shows the step.
Turning it off later leaves existing tables and connections in place but inert.

## Who can offer it

Only issuers with native **manage-realm, manage-identity-providers and manage-users** can include provisioning on a
setup link. Organization-delegated issuers cannot. Provisioning is offered on connections that are **realm-wide or
for exactly one organization**, never on shared connections:

- **New connection:** tick **Include provisioning** on the create link. The step appears after single sign-on is
  active. To withdraw a pending offer after activation, open the completed link in setup history and choose
  **Withdraw provisioning offer**. The existing single sign-on connection and its setup receipt stay available.
  If the connection changes after activation, send a new **Add provisioning** link to grant SCIM access.
- **Existing connection** (Auth0's edit-connection ticket): open **Create link to update** on the connection and choose
  **Add provisioning** under *Allowed updates*. The link offers only the provisioning step; single sign-on settings,
  tests and activation are refused on it. The profile still supplies branding and lifetime limits. The existing
  connection's protocol determines eligibility. If the target connection changes after the link is issued, create
  a new invitation. After the token is issued, the link moves to completed history and the original browser session
  can still view its receipt.

Choose the **Token permissions** (Auth0's provisioning scopes): Read, Create, Replace, Update and Delete, for users and
for groups, which map to `get`, `post`, `put`, `patch` and `delete` on `/Users` and `/Groups`. At least one user
permission is required; the default is every user permission and no group permission. A request outside the token's
permissions gets SCIM 403 (a `POST .search` counts as a read). Then choose a **Token lifetime** of 1â€“366 days (default
365). Every token expires; replace it from the provisioning panel (`/realms/{realm}/scim-provisioning/admin`) before
it does.

## What the customer sees

After single sign-on is tested and active, the completion screen shows an optional **Provisioning** step (an
*Add provisioning* link shows only that step). **Turn on provisioning** creates a SCIM connection pinned to the
connection's identity provider and shows, once:

- the SCIM base URL `/realms/{realm}/scim-provisioning/connections/{id}/scim/v2`;
- a one-time bearer token. On reload, the receipt shows that provisioning was set up; use the connection list to see its current state;
- its expiry date, what the token may do, and the attributes to send.

**`externalId` must equal the user ID this connection receives at sign-in**: the OIDC `sub` claim, or the SAML NameID
or the user ID attribute chosen in the wizard. Provisioned accounts are pre-linked to the connection with that value,
so the first SSO sign-in lands on the provisioned account without an account-linking prompt.

Entra ID's OIDC `sub` is specific to each application, and Entra's SCIM mappings cannot produce it. With Entra, prefer
SAML with a persistent NameID mapped to the same attribute you send as `externalId` (for example `objectId`).

## Behavior in Keycloak

- The token can read and change only accounts and groups it created or adopted, in its organization or, for a
  realm-wide connection, in its realm.
- Retrying an equivalent `POST /Users` or `POST /Groups` with the same `externalId` preserves the resource ID and version. To change a
  live resource, use an authorized `PUT` or `PATCH`. Conflicting creates return HTTP 409. Reprovisioning a deleted
  resource also requires update permission for that resource type. A create-only connection may create an inactive
  user. Adopting an existing user as inactive requires user update permission.
- `GET /Users`, `GET /Groups` and their `.search` operations return resources ordered by their stable SCIM IDs.
  `startIndex` starts at 1 and each page contains up to 100 resources. `totalResults` counts all visible matches
  for the filter, including when `count=0` or the requested page is past the end. A directory can span more than
  1,000 matching resources. A group can contain up to 1,000 members. Request a smaller group page if its combined
  memberships exceed 10,000.
  Supported local JPA configurations apply visibility checks and pagination in the database. On MySQL,
  user and group searches check inherited roles by following the relevant groups’ parent IDs. Unrelated
  branches are skipped. When a custom provider or database requires Keycloak model checks, the extension
  scans filtered candidates in batches to compute the exact total. A selective filter reduces that work.
- **Organization connections:** provisioned users join the organization; groups are organization groups.
- **Realm-wide connections:** there is no membership step. Groups are top-level realm groups the connection creates;
  a name already used by another top-level group is a SCIM conflict, and the token can never rename, adopt, join or
  delete a group it did not create. A person who also belongs to an organization, holds an extra role, or sits in a
  group the connection did not create is not exclusively owned (no profile edits, no disable).
- Keycloak assigns each new account to the realm’s default groups. When a default group or one of its ancestors
  grants a role, creating a new account returns HTTP 409 with a provisioning-policy message. The request leaves
  no native account or SCIM record. A realm administrator can review the group’s role mappings or remove it from
  the realm defaults before the directory retries. Role-free defaults allow ordinary provisioning.
- A person who signed in through the connection before the first sync is **adopted** when their only identity-provider
  link is this connection with the same `externalId`, they belong to no other organization, and they sit only in groups
  this connection created. Anything else is a SCIM conflict; there is no matching by username or email. An adopted
  person keeps the organization membership they already had: they can join the connection's groups, and leaving
  (deactivation or delete) removes those groups and disables the account without removing that membership.
- An adopted account remains eligible for disable only while its provider link still has the original upstream subject.
  A role granted through an organization group or its ancestors also protects a memberâ€™s profile from directory edits.
- Deactivating or deleting a person disables the account when this connection exclusively owns it. To restore a
  disabled account, a Keycloak administrator must enable it in the Users console before the directory retries
  activation or reprovisioning. A retry against a disabled account returns SCIM 409. Restoration also requires the
  connection to retain exclusive ownership of the account. For an adopted person, retry with the original upstream
  subject after the administrator enables the same native account. Its pre-existing organization membership must
  still be present. The person keeps the same SCIM ID and native profile.
- Provisioned email addresses are not limited to verified domains: provisioning gets the same trust as the
  connection's identity provider.
- A realm-wide suspension or deletion returns HTTP 409 if another credential, broker link or membership
  prevents exclusive ownership. A realm administrator can reconcile the account and the directory can retry.
- User offboarding removes up to 100 group memberships per request. For a user with more groups, the
  directory receives HTTP 503 with `Retry-After`. Repeat the same request after the indicated delay.
  Each committed batch reduces the remaining memberships. The user's version stays valid across retries.
  Keycloak blocks new directory group assignments for that person until the final request completes.
- While provisioning is on, the connection cannot be shared with more organizations. If a realm-wide connection's
  identity provider is later added to an organization in the native console, provisioning stops (recovery required)
  until it is disabled. **Disable provisioning** on the connection (realm connections view) uses the add-on's safe
  disable, which removes only the access it granted: organization membership it added and groups it created. It does
  not disable accounts, so people keep signing in through the connection, as with Auth0 when SCIM is turned off.
  When disable starts, Keycloak retires the bearer credentials and blocks new directory requests. The owner panel
  continues cleanup in batches. If interrupted, resume from the connection. A conflicting native membership requires
  reconciliation before cleanup can finish. The connection keeps its provider reservation until it reaches
  `DISABLED`. To set it up again, issue a new invitation and use the
  new connection's credentials. If a retained group name collides with the replacement directory's groups, review
  the native group in Keycloak and rename or delete it before the directory retries. In standalone OAuth mode, use
  a new dedicated service account for the replacement.
- Realm-wide connections appear under **Realm-wide connections** in the provisioning panel
  (`/realms/{realm}/scim-provisioning/admin`), where their tokens are rotated or revoked. They share one connection
  quota per realm (`KC_SCIM_PROVISIONING_CONNECTION_LIMIT`).
