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

The response contains the invitation ID and shown-once `setupUrl`. Store and transmit that URL as a credential. It cannot be retrieved later; revoke and replace a lost invitation.

## Purposes

| `purpose` | Behavior |
| --- | --- |
| `CREATE` | Create a new connection. This is the default. |
| `ROTATE_CREDENTIALS` | Replace an OIDC client secret or SAML verification certificate on a fixed existing target. Requires a successful sign-in test. |
| `MAINTAIN` | Apply only the update operations allowed by the selected profile. Requires two successful sign-ins. |

An update request supplies `targetIdentityProviderId`, the immutable provider ID, and a compatible profile when broader maintenance is requested. Use the connection catalogue or administrator panel to obtain the target ID. Its associations and configuration are rechecked before applying changes.

For updates, omit `organizationId` and `organizationIds`: the link inherits every organization already attached to the connection. The connection also determines the protocol, so `allowedProviderTypes` is unnecessary.

Treat an update invitation as administrator access to that connection: whoever completes it chooses the credential that every user already linked to the connection signs in with. Update links therefore never accept an untested-risk acknowledgement, and issuing one (or adding organizations through `POST .../connections/{id}/organizations`) requires native `manage-identity-providers` unless the connection was created through a setup link (`kc.setup.delegated-updates=true`). Otherwise the request returns HTTP 403. `CREATE` returns HTTP 409 `unsafe_first_broker_login_flow` while the realm's default first broker login flow links existing accounts automatically.

## Optional settings

```json
{
  "organizationIds": ["organization-id-a", "organization-id-b"],
  "allowedProviderTypes": ["oidc"],
  "expirationSeconds": 86400,
  "requireTwoSuccessfulTests": true,
  "profileId": "profile-id",
  "profileRevision": 1
}
```

| Field | Values |
| --- | --- |
| `allowedProviderTypes` | Array containing `"oidc"`, `"saml"`, or both. |
| `expirationSeconds` | Positive integer within the effective profile's lifetime limit. |
| `requireTwoSuccessfulTests` | Boolean; cannot weaken a profile requirement. |
| `profileId` | Enabled realm or shared instance profile. |
| `profileRevision` | Optional latest enabled revision, with `profileId`. |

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
    "welcomeText": "Configure your organization's single sign-on."
  }
}
```

`accent` sets accent and button colors. Optional `headerColor` sets the header background; omit it or use null for the default dark header. Both accept six-digit hex colors, with readable black or white text chosen automatically. Upload a PNG or JPEG through the profile editor for `logoAssetId`; transparent PNGs display directly on the header. The optional heading accepts up to 80 plain-text characters; the optional message accepts up to 500 and allows line breaks. Omit either welcome field, or use null, for the standard wording. These values are copied into each issued invitation; editing a profile affects new invitations. Native and external identity-provider sign-in pages keep their own themes.

## Management

Realm owners can read `GET /admin/realms/{realm}/idp-setup-links/profiles/settings` for `availableMappingFields` (safe custom fields already defined in Keycloak User Profile) and `approvedMappingFields` (fields offered to new invitations). Update only this approval with:

```http
PUT /admin/realms/{realm}/idp-setup-links/profiles/settings/mapping-fields
Content-Type: application/json

{"approvedMappingFields":["employeeId","department"]}
```

The list accepts up to 32 existing custom fields; an empty list clears it. This does not create Keycloak fields or change profile defaults. Instance settings have no field catalogue. Each CREATE invitation freezes its approved fields. A missing or unapproved required profile field returns HTTP 400 with `required_mapping_unavailable` for CREATE; optional unavailable defaults are omitted. Update links continue to use their profile’s permitted source changes.

- `GET /admin/realms/{realm}/idp-setup-links` lists authorized invitations.
- `DELETE /admin/realms/{realm}/idp-setup-links/{id}` revokes an invitation.
- `GET /admin/realms/{realm}/idp-setup-links/workspace/links` lists accessible invitations across realms for authorized instance administration.
- `GET /admin/realms/{realm}/idp-setup-links/workspace/connections` provides the searchable connection catalogue.

The bundled guide's API page documents current filters, pagination, profile selection and accepted update settings. Customer-session endpoints are driven by the recipient wizard and do not use the administrator bearer token.

The session's probe result can include `details` for both sign-ins. Claims use `valueJson` (JSON text) to preserve exact values, including large numbers. These redacted previews expire after 900 seconds and are removed with their tests. Link-creation responses, activity events and notifications do not include claim values; invitation request fields are unchanged.
