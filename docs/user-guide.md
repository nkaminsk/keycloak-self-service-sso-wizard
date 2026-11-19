# User guide

Open **User guide** in the administrator panel for the illustrated OIDC and SAML instructions. Fields marked `*` are required; most customers can leave **Advanced** closed.

## Issue a link

In **Links**, choose **Create link**, select the application realm, then select organizations or **Realm Connection (no orgs)**. Several organizations share one connection. Search by name or ID and use the paged results for large instances.

Choose standard rules or an enabled profile, review protocols, expiration and required sign-in tests, set the connection display name and login button visibility, then create the invitation. Copy its shown-once URL and share it privately with the customer's identity-provider administrator.

For an existing connection, open **Connections → Create update link** and choose the permitted changes. The recipient cannot select another realm, organization or target connection. Shared-connection updates require authority over all its organizations.

The invitation works until it expires, is revoked or setup completes. Active work keeps the browser session open. After 30 minutes of inactivity by default, reopen the original invitation to start setup again; previous draft settings and sign-in tests are cleared. An update restart leaves the live connection unchanged. A session already open in another browser must become inactive before it can restart elsewhere.

## OIDC setup

1. **Create application:** register a confidential OIDC application at the customer's provider. Copy the exact callback URL into its allowed callbacks. Use Authorization Code; Keycloak exchanges the code on the server.
2. **Configure connection:** enter its OpenID configuration URL, client ID and client secret, or the credential required by the selected authentication method. Automatic imports endpoints when you continue. Upload/paste and manual entry are alternatives.
3. **Map claims:** review the profile’s prefilled sources and edit those the invitation permits. **Remove** omits an optional mapping. Choose an approved user field and **Add mapping** to include it. Realm administrators approve extra custom fields under **Settings → Approved custom fields**. Required mappings stay included. The provider supplies values. OIDC uses `sub` as the account ID; profile mappings do not replace it.
4. **Test sign-in:** save with **Create connection**, run the required tests, then choose **Activate connection** on the test page.

When editing a saved OIDC draft, its imported provider URLs are under **Advanced**. Keep the saved credential unless replacing it. Claim-mapping changes do not require re-entering provider endpoints.

Enter a URI claim name exactly as your provider sends it. For nested objects, enter a path such as `profile.email`. For a single key named `profile.email`, enter `profile\.email`. If an older draft contains a URI source, save its mappings again and repeat the sign-in tests to use the literal name.

[Registration](../admin-ui/src/guide-images/oidc-registration.png) · [Configuration](../admin-ui/src/guide-images/oidc-configuration.png) · [Mappings](../admin-ui/src/guide-images/oidc-mappings.png) · [Tests](../admin-ui/src/guide-images/oidc-tests.png)

## SAML setup

1. **Create application:** register the exact ACS URL and SP entity ID (Audience URI) at the customer's provider.
2. **Configure connection:** Automatic needs its metadata URL or uploaded/pasted XML. Manual needs its entity ID, sign-on URL and public signing certificate. Request signing and HTTP Redirect/POST binding are under Advanced. Imported signing requirements remain enforced.
3. **Map claims:** select a stable NameID or identity attribute, then review the permitted user-field mappings. **Add mapping** and **Remove** change the optional fields for this connection; required fields stay included. A transient NameID needs a separate stable identity attribute. Email and username mappings do not replace the account identifier.
4. **Test sign-in:** save the configuration, complete the required tests and activate on the same page. Downloadable SP metadata is also available there.

In **Advanced**, the optional single logout service URL fills in a missing metadata endpoint. When metadata advertises a logout URL, an explicit value must match the selected endpoint.

[Registration](../admin-ui/src/guide-images/saml-registration.png) · [Configuration](../admin-ui/src/guide-images/saml-configuration.png) · [Mappings](../admin-ui/src/guide-images/saml-mappings.png) · [Tests](../admin-ui/src/guide-images/saml-tests.png)

## Testing and activation

A **draft** is the saved test version of a connection. It stays inactive until activation. When updating a connection, the current version stays live until you apply the tested changes. **Back** preserves edits; **Cancel editing** restores the saved draft. Saving changes clears earlier test results. Complete the tests required by the invitation before activation.

When two sign-ins are required, use the same provider account for both. The second requests fresh authentication. The wizard checks the identities returned by the provider and records a completed test after both responses have identified the same user and satisfied the required claim checks. For OIDC, enter the issuer exactly as it appears in the provider’s discovery document, including capitalization and path.

For SAML, **First sign-in received** means the first response arrived and the second sign-in is the next step. **Stable identifier confirmed** means both sign-ins returned the same ID.

A different account, changing identifier or missing required claim blocks required confirmation. Correct the settings or restart the check and repeat the tests. Closing the sign-in window lets you retry. Confirmation lasts 15 minutes. Test sign-ins do not create or link Keycloak users.

Open **Test details** under either result to inspect the user ID and available verified OIDC token claims and UserInfo, or SAML NameID and attributes. Details also appear when claim validation fails. Tokens and credentials are hidden. Preview size limits can shorten values or omit claims from large responses. If no verified response was captured, no claim details are available. Each test's details expire after 15 minutes and are cleared when its tests are reset or setup ends. Claim values stay out of activity logs and notifications.

Use **Copy JSON** to copy the displayed response, including any redaction or truncation.

Saving the configuration prepares a test connection. Activation makes it available for ordinary application sign-in. After activation, verify your application's normal login separately.

Keycloak can require email verification during normal organization sign-in. Your administrator configures that in Keycloak; setup-link tests do not create users or send verification emails.

## Optional provisioning

An invitation can include [SCIM provisioning](connection-provisioning.md) for a realm or single-organization connection. Turn on provisioning after activating SSO, or open an **Add provisioning** invitation for an existing connection. Copy the one-time token into your directory’s SCIM configuration along with the displayed URL.

## Profiles and settings

In **Profiles → Edit → Setup page branding**, set the brand name, logo, accent/button color, header color and optional welcome heading, welcome message and setup introduction. Header text switches to black or white for readability. Choose a logo that suits the header color; transparent PNGs display without a background box. Share an instance profile across realms or choose a realm profile for different branding. Each invitation keeps the profile version used when it was issued; edits affect new invitations. Native and external identity-provider sign-in pages keep their own themes.

Profiles hold reusable invitation rules: protocols, mappings, testing, expiration, permitted updates and branding. An instance profile can be shared across realms. New links use an explicitly selected profile, then the realm default, then the instance default, or standard rules. Each invitation retains its saved rules.

To offer a custom destination such as `employeeId` on a new connection, define it in the destination realm’s Keycloak User Profile, then approve it under the extension’s **Realm settings → Approved custom fields**. Customers can add it even when it is absent from their profile defaults. Add it to a profile’s mappings only when it should be prefilled or required; the profile also controls source editing. Unavailable optional defaults are omitted. A required field that is missing or unapproved prevents new-connection link creation. Shared instance profiles follow the same checks in each destination realm. The extension never provisions user fields. Existing-connection updates retain their profile’s permitted source changes.

Each invitation retains the approved list saved when it was issued. Changes affect new invitations; they do not grant extra fields to existing links. Revoking an invitation ends its saved permissions.

Mapping settings belong to the connection; imported values belong to the user within the realm. Linked providers can write to the same field according to their sync settings. Removing a mapping does not erase stored user values. Claims sent to applications remain controlled by Keycloak client scopes and protocol mappers.

Add/Remove controls apply to new connection setup and draft corrections. Update links change permitted mapping sources; unselected fields keep their existing mappings. A Keycloak administrator can remove mappings from an active connection.

Settings choose defaults and optional Support/Return URLs. A realm can inherit instance defaults; a profile can override completion links. These links appear after successful setup and are separate from protocol callbacks. Notifications are optional; **Activity** shows setup progress and delivery details.
