# Invitation API

Use a Keycloak administrator or service account with the required native realm/organization permissions. The realm name is in the path; organization IDs are in the request body. An invitation cannot grant authority the issuer does not have.

Keycloak 26.8.2 also requires the native `kc-admin-api` scope and the realm Admin API audience in administrator access tokens. Add the built-in `kc-admin-api` client scope to your backend client as a default scope, or as an optional scope requested when obtaining the token. Its mapper supplies the audience. This does not grant roles or organization permissions. Missing scope or audience returns HTTP 401.

```http
POST /admin/realms/{realm}/idp-setup-links
Authorization: Bearer <access-token>
Content-Type: application/json

{
  "organizationIds": ["organization-id"],
  "allowedProviderTypes": ["oidc", "saml"],
  "requireTwoSuccessfulTests": true
}
```

For a realm connection, omit organization IDs when deployment policy permits it. Several organization IDs create one shared connection. `organizationId` remains available for a single organization; use one form consistently.

A successful request returns HTTP 201 with the invitation ID and a one-time copy of the setup URL. For example:

```json
{
  "id": "7fa0185a-3ed4-4509-80f7-11752e7bd608",
  "purpose": "CREATE",
  "status": "ACTIVE",
  "setupUrl": "https://sso.northstar.example/realms/northstar/idp-setup#ticket=<setup-ticket>"
}
```

The response includes additional invitation metadata. Store and transmit that URL as a credential. It cannot be retrieved later; revoke and replace a lost invitation.

## Purposes

| `purpose` | Behavior |
| --- | --- |
| `CREATE` | Create a new connection. This is the default. |
| `ROTATE_CREDENTIALS` | Replace an OIDC client secret or SAML verification certificate on a fixed existing target. Requires a successful sign-in test. |
| `MAINTAIN` | Apply only the update operations allowed by the selected profile. Requires two successful sign-ins. |
| `PROVISION` | Let the recipient turn on SCIM for an existing connection. Supply `targetIdentityProviderId` and `provisioning`. |

An update request supplies `targetIdentityProviderId`, the immutable provider ID, and a compatible profile when broader maintenance is requested. Use the connection catalogue or administrator panel to obtain the target ID. Its associations and configuration are rechecked before applying changes.

For updates, omit `organizationId` and `organizationIds`: the link inherits every organization already attached to the connection. The connection also determines the protocol, so `allowedProviderTypes` is unnecessary.

Credential-only links inherit the default profile's lifetime and sign-in test requirements. If that default covers a different protocol, the link uses credential rotation rules for the target connection. An explicitly selected profile must support the target protocol.

SAML certificate changes require a provider that verifies signatures against its configured certificates. If the provider obtains signing keys from a metadata descriptor, manage rotation through that descriptor. A successful `ROTATE_CREDENTIALS` sign-in verifies that one of the submitted certificates works. To prove a new key before adding it alongside an old one, use `MAINTAIN` with `CERTIFICATE_ADD`. For a provider with backchannel logout enabled, change the logout URL in the native Keycloak console.

Treat an update invitation as administrator access to that connection: whoever completes it chooses the credential that every user already linked to the connection signs in with. Update links therefore never accept an untested-risk acknowledgement, and issuing one (or adding organizations through `POST .../connections/{id}/organizations`) requires native `manage-identity-providers` unless the connection was created through a setup link (`kc.setup.delegated-updates=true`). Otherwise the request returns HTTP 403. `CREATE` returns HTTP 409 `unsafe_first_broker_login_flow` while the realm's default first broker login flow links existing accounts automatically.

## Finding an existing connection

To open an update for a known provider, send its immutable ID. The direct request and the picker both check that the caller can manage the target. Supply `organizationId` for an organization-scoped lookup. A platform administrator can omit it for realm-wide lookup.

```http
GET /admin/realms/northstar/idp-setup-links/targets/2e5c4699-5c03-49b1-baff-778ac7f99ebc?organizationId=org-id
Authorization: Bearer <access-token>
```

An eligible target returns HTTP 200 with its ID, alias, display name, provider type, organization associations and provisioning status. An unavailable target in an authorized scope returns HTTP 404.

Use `GET .../targets?organizationId=org-id&search=northstar&max=25` to search. The response is a JSON array. For the next page, pass the last result's `id` as `after` and keep the same scope and search. The organization and profile pickers also support `search`, `max` and `after` on `GET .../organizations` and `GET .../profiles`. A shared connection supports up to 50 distinct organizations across all updates.

## Optional settings

```json
{
  "organizationIds": ["organization-id"],
  "allowedProviderTypes": ["oidc"],
  "expirationSeconds": 86400,
  "requireTwoSuccessfulTests": true,
  "profileId": "profile-id",
  "profileRevision": 1,
  "connectionDisplayName": "Northstar Workforce",
  "showOnLoginPage": true,
  "provisioning": {
    "scopes": ["get:users", "post:users", "patch:users"],
    "tokenLifetimeDays": 90
  }
}
```

| Field | Values |
| --- | --- |
| `allowedProviderTypes` | Array containing `"oidc"`, `"saml"`, or both. |
| `expirationSeconds` | Positive integer within the effective profile's lifetime limit. |
| `requireTwoSuccessfulTests` | Boolean; cannot weaken a profile requirement. |
| `profileId` | Enabled realm or shared instance profile. |
| `profileRevision` | Optional latest enabled revision, with `profileId`. |
| `connectionDisplayName` | Plain-text label of up to 80 characters for a new connection. A single organization supplies the default when it has a valid name. |
| `showOnLoginPage` | Boolean, false by default. Organization connections with a button appear after Keycloak knows the organization. Available for `CREATE`. |
| `provisioning` | Optional object for `CREATE` or required for `PROVISION`. Requires enabled SCIM and native realm, identity-provider and user management. Supply allowed token `scopes` and a `tokenLifetimeDays` value from 1 to 366. See [connection provisioning](connection-provisioning.md). |

Omit profile fields to use the realm default, instance default, or standard rules. A shared profile changes defaults, not the invitation's realm or organization scope.

Branding belongs to the profile policy, rather than the invitation request:

```json
{
  "branding": {
    "name": "Example app",
    "logoAssetId": null,
    "accent": "#006D77",
    "headerColor": "#fffefa",
    "welcomeHeading": "Connect to Example app",
    "welcomeText": "Configure your organization's single sign-on.",
    "introduction": "Have your identity provider administrator console open before you start."
  }
}
```

`accent` sets accent and button colors. Optional `headerColor` sets the header background; omit it or use null for the default dark header. Both accept six-digit hex colors, with readable black or white text chosen automatically. Upload a PNG or JPEG through the profile editor for `logoAssetId`; transparent PNGs display directly on the header. The optional heading accepts up to 80 plain-text characters; the optional message accepts up to 500 and allows line breaks. Omit either welcome field, or use null, for the standard wording. The optional `introduction` provides up to 2,000 plain-text characters, including line breaks. These values are copied into each issued invitation; editing a profile affects new invitations. Native and external identity-provider sign-in pages keep their own themes.

## Management

An OIDC mapping source accepts an absolute URI claim name such as `https://claims.example/user/email` as one JSON key. Use `profile.email` for the `email` property of a nested `profile` object. For a top-level key named `profile.email`, enter `profile\.email` in the form or `"profile\\.email"` in a JSON request.

Realm owners can read `GET /admin/realms/{realm}/idp-setup-links/profiles/settings` for `availableMappingFields` (safe custom fields already defined in Keycloak User Profile) and `approvedMappingFields` (fields offered to new invitations). Update only this approval with:

```http
PUT /admin/realms/{realm}/idp-setup-links/profiles/settings/mapping-fields
Content-Type: application/json

{"approvedMappingFields":["employeeId","department"]}
```

The list accepts up to 32 existing custom fields; an empty list clears it. This does not create Keycloak fields or change profile defaults. Instance settings have no field catalogue. Each CREATE invitation freezes its approved fields. A missing or unapproved required profile field returns HTTP 400 with `required_mapping_unavailable` for CREATE; optional unavailable defaults are omitted. Update links continue to use their profile’s permitted source changes.

- `GET /admin/realms/{realm}/idp-setup-links` lists authorized invitations.
- `GET /admin/realms/{realm}/idp-setup-links/connections` lists the realm's visible OIDC and SAML connections. Use `organizationId` to scope the list to one organization, or `realmOnly=true` for unassigned connections. `search` matches text in the alias or display name. With Keycloak's native store, matching and alias ordering follow the database collation, with the provider ID breaking ties. The response includes `items` and `total`. Use `first` and `max` to page, or `max=0` to request only the count.
- `DELETE /admin/realms/{realm}/idp-setup-links/{id}` revokes an invitation.
- `GET /admin/realms/{realm}/idp-setup-links/workspace/links` lists accessible invitations across realms for authorized instance administration.
- `GET /admin/realms/{realm}/idp-setup-links/workspace/connections` provides the searchable connection catalogue.

The bundled guide's API page documents current filters, pagination, profile selection and accepted update settings. Customer-session endpoints are driven by the recipient wizard and do not use the administrator bearer token.

### Starting sign-in tests

`POST /realms/{realm}/idp-setup/session/draft` returns the saved revision, the broker `redirectUri` to register, and a `startTestUrl`. To start testing, send a POST to `startTestUrl` with the setup session cookie and the `X-IDP-Setup-CSRF` header from session exchange or bootstrap. The response has status `TEST_STARTED` and includes `testUrl` for the first sign-in and `testReauthUrl` for the second. Each new POST restarts the pair and invalidates earlier sign-in URLs. A GET on the session can resume a pair that has already started.

The session's probe result can include `details` for both sign-ins. Claims use `valueJson` (JSON text) to preserve exact values, including large numbers. These redacted previews expire after 900 seconds and are removed with their tests. Link-creation responses, activity events and notifications do not include claim values.

### Editing maintenance endpoints

A maintenance invitation with the `ENDPOINTS` capability can inspect editable endpoint URLs with their query strings hidden. A realm owner manages SAML backchannel logout URLs in Keycloak. To replace an editable endpoint, supply its complete URL in `maintenance.endpoints`. OIDC replacements must keep the existing scheme, host and port. Omitted endpoints keep their live values.

On draft readback, `maintenance.keepEndpoints` lists selected endpoints whose saved URLs contain a query. For a correction, return the names to retain in `keepEndpoints`, send explicit replacements in `endpoints`, and omit any previous selections to restore their live values. For example, the following body for `PUT /realms/{realm}/idp-setup/session/draft` changes the name while preserving a selected token URL and its saved query on the server.

```json
{
  "expectedDraftRevision": 1,
  "credentialAction": "KEEP",
  "draft": {
    "providerType": "oidc",
    "maintenance": {
      "displayName": "Northstar Workforce",
      "keepEndpoints": ["tokenUrl"]
    }
  }
}
```
