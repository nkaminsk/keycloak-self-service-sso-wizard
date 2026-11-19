import { useEffect, useRef, useState, type ReactNode } from "react";
import { AppFrame } from "./AppFrame";
import "./guide.css";
import { guideImages, type GuideImageName } from "./guideImages";

function GuideScreenshot({ name, caption }: { name: GuideImageName; caption: string }) {
  const image = guideImages[name];
  const full = new URL(`./guide-images/${name}.png`, import.meta.url).href;
  const detail = "detail" in image
    ? new URL(`./guide-images/${name}-detail.png`, import.meta.url).href
    : full;
  const focusResult = name === "oidc-tests" || name === "saml-tests";
  const inline = focusResult && "detail" in image ? image.detail : image.full;
  return <figure className="guide-screenshot">
    <a href={full} target="_blank" rel="noopener">
      <picture>
        {"detail" in image && <source media="(max-width: 650px)" srcSet={detail} width={image.detail[0]} height={image.detail[1]} />}
        <img src={focusResult ? detail : full} width={inline[0]} height={inline[1]} alt={caption} loading="lazy" />
      </picture>
    </a>
    <figcaption>{caption} · <a href={full} target="_blank" rel="noopener">View full screenshot</a></figcaption>
  </figure>;
}

function SignInGuide({ protocol }: { protocol: "oidc" | "saml" }) {
  return <>
    <h2>4. Test sign-in and activate</h2>
    <p>Choose <strong>Run test login</strong> and sign in at your identity provider. When two tests are required, choose <strong>Run second test login</strong> and use the same account. Both must return the same user ID.</p>
    <details>
      <summary>What does the sign-in window look like?</summary>
      <p>Your provider supplies this page. This example shows the same account being asked to sign in again.</p>
      <GuideScreenshot name="test-sign-in" caption="Example identity-provider sign-in" />
    </details>
    <p>The test page shows missing required claims or a different account. Correct the settings or restart the check, then complete both sign-ins again. Closing the sign-in window lets you retry.</p>
    <p>Open <strong>Test details</strong> under either result to inspect the user ID and available verified claims, including when validation fails. Use <strong>Copy JSON</strong> to copy the displayed response. Tokens and credentials are hidden. Preview size limits can shorten values or omit claims. Each test's details expire after 15 minutes and stay out of activity logs and notifications. If no verified response was captured, no claim details are available.</p>
    <GuideScreenshot name={protocol === "oidc" ? "oidc-tests" : "saml-tests"} caption={`${protocol.toUpperCase()}: two sign-ins returned the same user ID`} />
    <p>A <strong>draft</strong> is the saved test version created by <strong>Create connection</strong>. It stays inactive until you choose <strong>Activate connection</strong>. When updating a connection, the current version stays live until you apply the tested changes. The sign-in confirmation lasts 15 minutes; saving changes requires fresh tests. Test sign-ins do not create or link Keycloak user accounts.</p>
    <p>After activation, try an ordinary application sign-in. Optional Support and Return links appear on the success screen when configured.</p>
  </>;
}

const topics: {
  id: string;
  title: string;
  description: string;
  content: ReactNode;
}[] = [
  {
    id: "start",
    title: "Start here",
    description: "Send a customer a temporary invitation to configure SSO.",
    content: (
      <>
        <div className="guide-note">
          <strong>The basic path</strong>
          <p>
            Create a setup link in your application realm → send it to the customer administrator.
          </p>
        </div>
        <p>
          The panel opens <strong>Links</strong> across accessible realms with <strong>Active</strong>{" "}
          selected. Search the Realm and Organization filters by name or ID to narrow this list.
          Select View to see setup progress. Connections, Activity, Profiles and Settings are
          available in the top navigation.
        </p>
        <p>
          <strong>Active</strong> includes unexpired invitations waiting to start or already in
          progress. <strong>Not started</strong> narrows the list to invitations with no draft yet.
        </p>
        <h2>Four terms you need</h2>
        <dl className="guide-definitions">
          <div>
            <dt>Realm</dt>
            <dd>The Keycloak space containing your application’s sign-in settings.</dd>
          </div>
          <div>
            <dt>Organization</dt>
            <dd>A customer, such as Northstar. Optional when realm links are available.</dd>
          </div>
          <div>
            <dt>Connection</dt>
            <dd>
              The saved SAML or OIDC settings connecting Keycloak to the customer’s identity
              provider.
            </dd>
          </div>
          <div>
            <dt>Setup link</dt>
            <dd>A temporary invitation to create or update one connection.</dd>
          </div>
        </dl>
        <h2>What you need</h2>
        <p>
          An installed extension, an existing application realm and permission to issue links.
          Create the organization in Keycloak first if you use one.
        </p>
        <p>
          Organizations need no configured domains for setup. Profiles, support links, return links
          and notifications are optional. Start with the standard rules.
        </p>
      </>
    ),
  },
  {
    id: "create-a-link",
    title: "Create a link",
    description: "Choose what the recipient may change, then share the invitation.",
    content: (
      <>
        <ol className="guide-steps">
          <li>
            Open <strong>Links → Create link</strong>, then choose your application realm inside
            the dialog.
          </li>
          <li>
            Choose <strong>Set up a new connection</strong> or{" "}
            <strong>Update an existing connection</strong>.
          </li>
          <li>
            For a new connection, check one or more <strong>Organizations</strong>. Use{" "}
            <strong>Realm Connection (no orgs)</strong> when you do not need an organization. For an
            update, select the existing connection and permitted changes.
          </li>
          <li>
            Review the <strong>Require two successful sign-in tests</strong> checkbox near the top.
            A profile can require it; broader updates always require it.
          </li>
          <li>Keep the standard rules, or select a profile. Review protocols and expiry.</li>
          <li>Set the connection’s display name and choose whether it has a button on the Keycloak sign-in page.</li>
          <li>When SCIM is enabled, authorized owners can offer provisioning for a realm or single-organization connection.</li>
          <li>Create the link. Copy it now and send it privately to the customer administrator.</li>
        </ol>
        <GuideScreenshot name="login-page-setting" caption="The issuer chooses the connection’s login-page button. The recipient sees the saved choice." />
        <h2>Offer SCIM for one directory</h2>
        <p>Northstar East is a single-organization example. Select <strong>Include provisioning</strong>, choose user and group permissions, and set the token lifetime. A realm-wide connection is also eligible. Shared connections support SSO only.</p>
        <GuideScreenshot name="scim-invitation" caption="Owner permission choices for the Northstar East directory" />
        <p>After SSO activation, the recipient chooses <strong>Turn on provisioning</strong> or <strong>Skip</strong>. On acceptance, enter the SCIM base URL and one-time token in the directory. Its <code>externalId</code> must match the OIDC subject or the stable SAML identifier configured for sign-in.</p>
        <GuideScreenshot name="scim-offer" caption="The recipient can turn on provisioning or skip the offer" />
        <GuideScreenshot name="scim-complete" caption="The returning recipient sees a provisioning receipt" />
        <p>The provisioning console shows the directory name, ID and current status. SCIM clients can page through more than 1,000 resources in batches of up to 100. Use the console to rotate a credential or confirm permanent retirement.</p>
        <GuideScreenshot name="scim-owner" caption="The owner can identify the active directory by name, organization and ID" />
        <p>After SSO activates, you can still open the link details and choose <strong>Withdraw provisioning</strong>
          while the offer is pending. The SSO connection stays active.</p>
        <p>
          The invitation works until it expires, is revoked or setup completes. Active work keeps
          the session open. After 30 minutes of inactivity by default, reopen the original invitation
          to start again; previous draft settings and sign-in tests are cleared. An update restart
          leaves the live connection unchanged. Continue an active session in its current browser.
        </p>
        <p>
          Search organizations by name or alias and browse 20 results per page. Your checked
          organizations stay visible across searches and pages. The plugin permits up to 50
          organizations in a selection; this is not a Keycloak or realm organization limit.
        </p>
        <p>
          <strong>Connections</strong> lists saved connections across accessible realms. Filter by
          realm or organization, or search by display name, alias or ID. Choose <strong>Create update
          link</strong> on a row to prefill that connection and its realm.
        </p>
        <p>
          Selecting several organizations creates one shared connection, not a separate connection
          for each. To share a saved connection, choose <strong>Add organizations</strong> on its
          row. Updates affect every organization using that connection and require permission for
          all of them.
        </p>
        <div className="guide-note">
          <strong>Why sign in twice?</strong>
          <p>
            Both tests must return the same stable account ID from the identity provider. The second
            test asks for a fresh sign-in. A different account or changing ID fails the comparison;
            these tests do not create Keycloak users. The provider must give each account a unique,
            stable ID. Two matching tests check repeatability, not that two people could never share
            an account.
          </p>
        </div>
        <div className="guide-note">
          <strong>Updating a connection creates a new invitation.</strong>
          <p>
            Credential updates replace an OIDC client secret or SAML verification certificate.
            For broader changes, select a maintenance profile. The recipient selects an allowed change, signs in twice, and chooses Apply tested changes.
          </p>
        </div>
        <GuideScreenshot name="maintenance-apply" caption="Apply the maintenance change after both required sign-ins pass" />
        <p>
          The recipient supplies settings, tests as required, then activates or updates the
          connection. Lost the URL? Revoke the invitation and create another; it is shown only once.
        </p>
      </>
    ),
  },
  {
    id: "oidc-setup",
    title: "OIDC setup",
    description: "Register an application, supply its configuration, map claims and test sign-in.",
    content: <>
      <p>Open the invitation and choose <strong>Custom OIDC</strong>. You need access to the customer's identity-provider administration and an account there for testing. Screenshots use example HTTPS addresses; use your own provider's URLs.</p>
      <GuideScreenshot name="connection-type-choices" caption="Choose the connection type allowed by your invitation" />
      <h2>1. Create application</h2>
      <p>Create a confidential OpenID Connect application at your provider. Copy the exact <strong>Redirect URI / callback URL</strong> shown here into its allowed callbacks. Use Authorization Code; Keycloak exchanges the code on the server.</p>
      <GuideScreenshot name="oidc-registration" caption="OIDC: register the callback before entering credentials" />
      <h2>2. Configure connection</h2>
      <p>Enter the <strong>OpenID configuration URL</strong>, <strong>Client ID</strong> and <strong>Client secret</strong>. If your invitation uses another authentication method, supply the credential it asks for. Fields marked <strong>*</strong> are required.</p>
      <p><strong>Automatic</strong> imports provider endpoints when you choose Next. You can upload or paste the configuration document instead. Most setups can leave <strong>Advanced</strong> closed.</p>
      <GuideScreenshot name="oidc-configuration" caption="OIDC: discovery URL and application credentials" />
      <details><summary>Manual configuration and optional settings</summary><p>Manual configuration uses the issuer, authorization URL, token URL and signing-key information supplied by your provider. The UserInfo URL is optional. Advanced contains client authentication settings. When editing a saved OIDC draft, its imported provider URLs are also under Advanced; leave them unchanged unless correcting an endpoint.</p></details>
      <h2>3. Map claims</h2>
      <p>OIDC uses <code>sub</code> as the account identifier. Mappings copy user details such as email and name. Edit permitted sources, <strong>Remove</strong> optional mappings, or choose an approved user field and <strong>Add mapping</strong>. Required mappings stay included.</p>
      <GuideScreenshot name="oidc-mappings" caption="OIDC: required user fields and an optional Employee ID mapping" />
      <p>Choose <strong>Create connection</strong> to open the test screen. Use <strong>Back</strong> to review earlier steps. A saved client secret stays hidden and is kept unless you choose <strong>Replace saved client secret</strong>. Choose <strong>Save draft changes</strong> to save edits and run fresh tests, or <strong>Cancel editing</strong> to keep the saved draft.</p>
      <SignInGuide protocol="oidc" />
    </>,
  },
  {
    id: "saml-setup",
    title: "SAML setup",
    description: "Register the ACS and Audience URI, import metadata, map attributes and test sign-in.",
    content: <>
      <p>Open the invitation and choose <strong>Custom SAML</strong>. You need access to the customer's SAML provider administration and an account there for testing. Screenshots use example HTTPS addresses; use your own provider's URLs.</p>
      <GuideScreenshot name="connection-type-choices" caption="Choose the connection type allowed by your invitation" />
      <h2>1. Create application</h2>
      <p>Register a SAML application at your provider. Copy both the <strong>Assertion consumer service (ACS) URL</strong> and <strong>SP entity ID / Audience URI</strong> exactly as shown.</p>
      <GuideScreenshot name="saml-registration" caption="SAML: register the ACS URL and Audience URI first" />
      <h2>2. Configure connection</h2>
      <p>Under <strong>Automatic</strong>, enter the provider's <strong>SAML metadata URL</strong>. You can upload or paste its metadata XML instead. Choose Next to import it. Fields marked <strong>*</strong> are required.</p>
      <GuideScreenshot name="saml-configuration" caption="SAML: automatic configuration from a metadata URL" />
      <details><summary>Manual configuration and Advanced</summary><p>If your provider has no metadata, choose <strong>Manual</strong> and enter its entity ID, sign-on URL and public signing certificate. Under Advanced, you can select request signing and HTTP Redirect or POST when needed. Signing required by imported metadata stays enforced. Most setups can keep the defaults.</p></details>
      <h2>3. Map claims</h2>
      <p>Choose a stable <strong>Subject NameID</strong> or an identity attribute that uniquely identifies the same account across sign-ins. A transient NameID needs a separate stable identity attribute.</p>
      <p>Review the prefilled user fields. Edit permitted sources, <strong>Remove</strong> optional mappings, or choose an approved field and <strong>Add mapping</strong>. Email or username mappings do not replace the account identifier.</p>
      <GuideScreenshot name="saml-mappings" caption="SAML: stable account identity and approved user-field mappings" />
      <p>Choose <strong>Create connection</strong> to open the test screen. Use <strong>Back</strong> to review earlier steps. Choose <strong>Save draft changes</strong> to save edits and run fresh tests, or <strong>Cancel editing</strong> to keep the saved draft. A downloadable SP metadata URL is also available on the test screen.</p>
      <SignInGuide protocol="saml" />
    </>,
  },
  {
    id: "profiles",
    title: "Profiles",
    description: "Save reusable rules when standard rules are not enough.",
    content: (
      <>
        <p>
          A profile is a reusable set of invitation rules: protocols, mappings, lifetime, testing,
          permitted updates, branding and separate Return and Support URLs. Each new invitation
          receives a copy of the selected profile.
        </p>
        <p><strong>Setup page branding</strong> sets the brand name, uploaded logo, separate accent/button and header colors, and an optional welcome heading, message and introduction. The introduction accepts paragraphs and HTTPS links. Header text adjusts for readability. Choose a logo that suits the header color; transparent PNGs display without a background box. Use an instance profile to share branding across realms, or select a realm profile for different branding. Changes apply to new invitations. The identity provider's sign-in page keeps its own theme.</p>
        <GuideScreenshot name="setup-page-branding" caption="Profile editor with the optional introduction for recipients" />
        <p>
          Mapping sources prefill the recipient form with claim or attribute names, such as
          <code> email</code>. The actual values come from the identity provider at sign-in;
          mappings cannot supply arbitrary fixed values. Recipients can edit source names only when
          you allow it. Profiles supply the starting mappings and required fields. In realm
          <strong> Settings → Approved custom fields</strong>, approve existing Keycloak user fields
          customers may add beyond those defaults. These choices are saved with each new invitation;
          changing the list affects future invitations. Required mappings stay included.
          Destination user fields stay fixed, and protected fields remain restricted. Keycloak can
          still import standard OIDC profile claims automatically.
        </p>
        <p>Custom fields stay in each realm’s native Keycloak User profile. The extension does not create them. For new connections, unavailable optional profile defaults are omitted; missing or unapproved required fields prevent link creation, including when using a shared instance profile. Update links retain their profile’s existing mapping rules.</p>
        <p>
          Mapping settings belong to each connection. Mapped values are saved on the realm’s
          user record, so linked providers can write to the same user field according to their
          sync settings. Removing a mapping does not erase values already saved on users.
          Application token claims remain controlled by Keycloak client scopes and protocol mappers.
        </p>
        <p>Update links can change permitted mapping sources. Fields left unselected keep their existing mappings; removing mappings from an active connection requires a Keycloak administrator.</p>
        <p>
          The stable account ID is separate: OIDC uses <code>sub</code>; SAML uses NameID or a
          chosen stable attribute. It needs no extra profile mapping. A readable username or email
          mapping does not replace it.
        </p>
        <h2>Use one when you need it</h2>
        <ol className="guide-steps">
          <li>
            Open <strong>Profiles</strong>. Choose <strong>Instance profiles</strong> for shared rules or <strong>Realm profiles</strong> for one realm. Instance scope requires instance administrator access.
          </li>
          <li>Choose the rules and save it.</li>
          <li>
            Select it when creating a link. In <strong>Settings</strong>, choose <strong>Instance settings</strong> for shared defaults or <strong>Realm settings</strong> for the chosen realm.
          </li>
        </ol>
        <p>
          Saving creates a revision. Policy, branding, mapping defaults and support/return URLs are
          copied into each invitation when it is created. Profile edits affect new invitations only.
          Instance defaults and defaults using shared profiles follow their latest revision. For a realm-owned default, select the latest revision again in Realm settings after editing it.
        </p>
        <div className="guide-note">
          <strong>A profile stores rules, not customer secrets.</strong>
          <p>
            An <strong>OIDC client secret</strong> is an application password issued by the
            customer’s identity provider. The customer administrator enters it later in the setup
            wizard. It is not a profile setting.
          </p>
        </div>
        <p>New links use the selected profile, then the realm default, then the instance default. Standard rules apply when none is configured. Custom mapping destinations must already exist in each destination realm.</p>
      </>
    ),
  },
  {
    id: "after-setup",
    title: "After setup",
    description: "Optionally offer a help link and a way back to your application.",
    content: (
      <>
        <dl className="guide-definitions">
          <div>
            <dt>Support URL</dt>
            <dd>
              Use a helpdesk page if you want a <strong>Get support</strong> link. Example:{" "}
              <code>https://support.example.com/sso</code>
            </dd>
          </div>
          <div>
            <dt>Return URL</dt>
            <dd>
              Use your SaaS SSO settings page if the customer should return there. Example:{" "}
              <code>https://app.example.com/settings/sso</code>
            </dd>
          </div>
        </dl>
        <p>
          Both are ordinary links shown only after successful setup or update. The recipient clicks
          them; neither redirects automatically nor tells your backend setup succeeded. They are
          separate from SAML/OIDC callbacks. Leave either blank to inherit its default, if configured.
        </p>
        <h2>Set them up</h2>
        <ol className="guide-steps">
          <li>
            Under <strong>Settings → Instance → After-setup links</strong>, save optional full
            Support and Return URLs once to reuse them across realms.
          </li>
          <li>
            Under <strong>Settings → Realm → Optional realm settings → After-setup links</strong>,
            override either URL or leave it blank to inherit that instance default.
          </li>
          <li>
            A profile’s <strong>Optional links after setup</strong> can override either destination.
            Blank profile fields inherit realm or instance defaults. Invitations without a profile
            use those defaults too.
          </li>
        </ol>
        <p>
          Use HTTPS URLs without query parameters, fragments or credentials. Profile overrides must
          use destinations permitted by the realm or instance settings. New invitations save their
          resolved URLs; changing a default affects future invitations. An existing invitation’s
          button may disappear if you remove its website from your settings.
        </p>
      </>
    ),
  },
  {
    id: "notifications",
    title: "Notifications",
    description: "Use this optional integration when your backend needs to stay in sync.",
    content: (
      <>
        <p>
          The extension can automatically send connection lifecycle events to your server. For
          example, your backend can record that a connection was activated. A return link cannot do
          this.
        </p>
        <h2>Connect your server</h2>
        <ol className="guide-steps">
          <li>Your deployment operator enables notifications and approves the destination.</li>
          <li>
            A realm owner adds the endpoint under{" "}
            <strong>Settings → Optional realm settings</strong> after choosing a realm. One
            shared endpoint receives events for the realm.
          </li>
          <li>
            Save the signing secret when it is revealed; configure your receiver to verify
            signatures.
          </li>
        </ol>
        <div className="guide-note">
          <strong>Two different secrets</strong>
          <p>
            The notification signing secret is a shared key your server uses to verify that the
            extension sent the message. It is different from the customer’s OIDC application
            password.
          </p>
        </div>
        <p>
          Delivery may retry. Your receiver must remember event IDs and ignore repeats, so the same
          event does not trigger the same action twice. Replacing the destination applies to future
          events, including events from existing invitations; queued deliveries keep their original
          destination.
        </p>
        <p>No backend synchronization needed? Leave notifications unconfigured.</p>
        <p>
          To inspect setup actions and outcomes, open <strong>Activity</strong>. Search realm and
          organization filters or select a result. Open an event and expand <strong>Notification
          delivery</strong> for its exact delivery records. Older events may have no exact delivery
          correlation. Realm connections and retained deleted-organization history remain visible.
          Connection scope is unavailable when the original setup link is no longer retained.
        </p>
      </>
    ),
  },
  {
    id: "api",
    title: "API",
    description: "Issue a link from an authorized backend instead of the admin panel.",
    content: (
      <>
        <p>
          Your backend uses the same permissions as the admin panel. Send a Keycloak access token
          authorized for the realm and every organization affected by the request.
        </p>
        <p>
          On Keycloak 26.8.2, add the built-in <code>kc-admin-api</code> client scope to
          your backend client as a default scope, or request it as an optional scope when
          obtaining the token. It supplies the required Admin API audience; it grants no
          permissions. Missing scope or audience returns HTTP 401.
        </p>
        <details>
          <summary>Get a backend access token</summary>
          <p>Enable client authentication and service accounts on your automation client. Keep its standard <code>roles</code> scope and add <code>kc-admin-api</code> as a default or optional scope. For native realm administration, assign the <code>realm-management</code> client roles <code>manage-realm</code> and <code>manage-identity-providers</code>. Delegated organization issuers use the existing <code>manage-idp-setup-links</code> realm role and native management permission for each affected organization.</p>
          <pre className="guide-code"><code>{String.raw`curl --request POST \
  'https://sso.northstar.example/realms/customer-portal/protocol/openid-connect/token' \
  --header 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode 'client_id=YOUR_BACKEND_CLIENT_ID' \
  --data-urlencode 'client_secret=YOUR_BACKEND_CLIENT_SECRET' \
  --data-urlencode 'scope=kc-admin-api'`}</code></pre>
          <p>Use the returned <code>access_token</code> in the API request below. Keep this token and the automation client’s secret on your backend. The customer receives only the setup URL and enters their identity-provider settings in the wizard.</p>
        </details>
        <h2>Create a link for one organization</h2>
        <p>
          Put the realm’s <strong>name</strong> in the URL. Put the organization’s native ID in the
          JSON body. Here, <code>customer-portal</code> is the realm name.
        </p>
        <pre className="guide-code">
          <code>{String.raw`curl --request POST \
  'https://sso.northstar.example/admin/realms/customer-portal/idp-setup-links' \
  --header 'Authorization: Bearer YOUR_ACCESS_TOKEN' \
  --header 'Content-Type: application/json' \
  --data '{"organizationIds":["YOUR_ORGANIZATION_ID"]}'`}</code>
        </pre>
        <h2>Create one shared connection for several organizations</h2>
        <p>Use the same endpoint and headers. Replace the body with:</p>
        <pre className="guide-code">
          <code>{`{
  "organizationIds": ["<org-id-a>", "<org-id-b>"]
}`}</code>
        </pre>
        <p>
          Use up to 50 unique organization IDs. Send <code>organizationId</code> or{" "}
          <code>organizationIds</code>, never both. One invitation creates one connection shared by
          the selected organizations.
        </p>
        <div className="guide-note">
          <strong>The response is the invitation.</strong>
          <p>
            A successful request returns <code>201 Created</code> and a <code>setupUrl</code>. Send
            that URL privately to the customer administrator. It is returned once; listing links
            cannot recover it.
          </p>
          <pre className="guide-code"><code>{`{
  "id": "6a7eb764-3696-46f0-ac87-e7779e398522",
  "status": "ACTIVE",
  "setupUrl": "https://sso.northstar.example/realms/customer-portal/idp-setup#ticket=EXAMPLE_ONE_TIME_TICKET"
}`}</code></pre>
        </div>
        <h2>Choose optional rules</h2>
        <p>
          The minimal request uses the realm default, then the instance default, or standard rules if neither is set. You
          do not need domains, support links or notifications.
        </p>
        <p>The optional <code>profileId</code> can name an enabled realm or instance profile; the request still targets one realm and its authorized organizations. Instance administrators manage shared profiles at <code>/admin/realms/master/idp-setup-links/workspace/profiles</code>; this does not create unscoped invitations.</p>
        <p>
          An authorized realm owner can send <code>{"{}"}</code> for a realm connection when realm
          links are enabled. The usual request fields are listed below. Codes are case-sensitive;
          use JSON booleans and numbers for flags and seconds.
        </p>
        <div className="guide-table-wrap">
          <table className="guide-table">
            <caption>Setup-link request values</caption>
            <thead>
              <tr>
                <th scope="col">Field</th>
                <th scope="col">Accepted values and defaults</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">
                  <code>purpose</code>
                </th>
                <td>
                  <ul className="guide-enum-values">
                    <li><code>CREATE</code>: set up a new connection (default when omitted, null or blank).</li>
                    <li><code>ROTATE_CREDENTIALS</code>: replace an existing connection’s secret or verification certificates.</li>
                    <li><code>MAINTAIN</code>: allow the broader changes named by a saved profile.</li>
                    <li><code>PROVISION</code>: offer SCIM provisioning on an existing connection.</li>
                  </ul>
                </td>
              </tr>
              <tr>
                <th scope="row">
                  <code>organizationId</code>
                </th>
                <td>
                  One native organization ID, not its name or alias. For <code>CREATE</code> only;
                  omit for realm creation and updates.
                </td>
              </tr>
              <tr>
                <th scope="row">
                  <code>organizationIds</code>
                </th>
                <td>
                  Array of 1–50 unique native organization IDs, for <code>CREATE</code> only. Use
                  this or <code>organizationId</code>, never both.
                </td>
              </tr>
              <tr>
                <th scope="row">
                  <code>targetIdentityProviderId</code>
                </th>
                <td>
                  Immutable connection <code>id</code>, required for existing-connection purposes. Omit for{" "}
                  <code>CREATE</code>. Never use its alias or display name.
                </td>
              </tr>
              <tr>
                <th scope="row">
                  <code>allowedProviderTypes</code>
                </th>
                <td>
                  <ul className="guide-enum-values">
                    <li><code>"oidc"</code>: OpenID Connect.</li>
                    <li><code>"saml"</code>: SAML.</li>
                  </ul>
                  Use either or both. Omitted/empty means the profile’s protocols (standard: both).
                  Updates stay locked to the target’s protocol; normally omit this field.
                </td>
              </tr>
              <tr>
                <th scope="row">
                  <code>expirationSeconds</code>
                </th>
                <td>
                  Integer from 1 to the selected profile’s maximum. Omitted: its default. Standard
                  rules: 604800 seconds (7 days), maximum 2592000 (30 days).
                </td>
              </tr>
              <tr>
                <th scope="row">
                  <code>requireTwoSuccessfulTests</code>
                </th>
                <td>
                  <code>true</code> requires two fresh sign-ins with the same stable account ID.
                  Omitted/<code>false</code> keeps the profile’s requirement; standard default is{" "}
                  <code>false</code>. A profile requirement cannot be disabled.
                </td>
              </tr>
              <tr>
                <th scope="row"><code>connectionDisplayName</code> and <code>showOnLoginPage</code></th>
                <td>Optional settings for <code>CREATE</code>. Use up to 80 plain-text characters for the label.
                  The button is hidden by default. An organization’s button appears after Keycloak knows the organization.</td>
              </tr>
              <tr>
                <th scope="row"><code>provisioning</code></th>
                <td>Optional for <code>CREATE</code> and required for <code>PROVISION</code>. When provisioning is
                  enabled, native realm, identity-provider and user managers can set <code>scopes</code> and
                  <code>tokenLifetimeDays</code> for a realm or single-organization connection.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>profileId</code>
                </th>
                <td>
                  Saved profile <code>id</code>, not its name. Omitted: the realm default, then
                  the instance default, then standard rules. <code>MAINTAIN</code> needs a saved profile, explicitly selected
                  or the default, with permitted changes and two-test enforcement.
                </td>
              </tr>
              <tr>
                <th scope="row">
                  <code>profileRevision</code>
                </th>
                <td>
                  Positive integer, only with <code>profileId</code>. Omitted: that profile’s latest
                  revision. An explicit revision must be the latest and the profile must be enabled;
                  stale selections return <code>404</code>.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <details>
          <summary>With optional settings</summary>
          <pre className="guide-code">
            <code>{`{
  "purpose": "CREATE",
  "organizationId": "<org-id>",
  "allowedProviderTypes": ["oidc"],
  "expirationSeconds": 86400,
  "requireTwoSuccessfulTests": true,
  "profileId": "<profile-id>",
  "profileRevision": 1,
  "connectionDisplayName": "Northstar Workforce",
  "showOnLoginPage": true,
  "provisioning": {
    "scopes": ["get:users", "post:users", "patch:users"],
    "tokenLifetimeDays": 90
  }
}`}</code>
          </pre>
          <p>
            For shared creation, use <code>organizationIds</code> and omit <code>provisioning</code>.
            Omit <code>provisioning</code> when setting up SSO alone.
          </p>
          <p>
            Omit the profile fields to use the configured default or standard rules. An explicit
            revision must be the profile’s latest enabled revision. These settings can narrow its
            rules, never weaken them.
          </p>
        </details>
        <h2>Create a link to update an existing connection</h2>
        <p>POST to the same link endpoint with this body for a credential-only update:</p>
        <pre className="guide-code">
          <code>{`{
  "purpose": "ROTATE_CREDENTIALS",
  "targetIdentityProviderId": "<immutable-provider-id>"
}`}</code>
        </pre>
        <p>
          Use the connection’s immutable <code>id</code>, not its alias or display name. Omit both
          organization fields: the server keeps every organization already using that connection.
          The recipient can replace its OIDC client secret or SAML verification certificate.
        </p>
        <details>
          <summary>Allow other connection changes</summary>
          <p>
            Use <code>MAINTAIN</code> with a saved profile that permits those changes and requires
            two tests. A realm or instance default can also supply this policy. For example:
          </p>
          <pre className="guide-code">
            <code>{`{
  "purpose": "MAINTAIN",
  "targetIdentityProviderId": "<immutable-provider-id>",
  "profileId": "<profile-id>",
  "profileRevision": 1
}`}</code>
          </pre>
        </details>
        <h2>Add organizations to a saved connection</h2>
        <pre className="guide-code">
          <code>{`POST /admin/realms/customer-portal/idp-setup-links/connections/<immutable-provider-id>/organizations
Authorization: Bearer <access-token>
Content-Type: application/json

{"organizationIds":["<additional-org-id>"]}`}</code>
        </pre>
        <p>
          This adds associations directly; it does not issue a setup link or remove existing
          associations. A connection supports up to 50 distinct organizations in total. You need permission for every current and added organization. Native
          Keycloak membership settings stay in control.
        </p>
        <h2>List active setup links</h2>
        <pre className="guide-code">
          <code>{`GET /admin/realms/customer-portal/idp-setup-links?activeOnly=true&first=0&max=50`}</code>
        </pre>
        <p>
          This includes unexpired invitations waiting to start, being configured or being tested.
          Completed, revoked and expired invitations are excluded. The separate{" "}
          <code>status=ACTIVE</code> filter means <strong>Not started</strong> only.
        </p>
        <h2>Find the IDs</h2>
        <p>Under the same API base, use these authenticated discovery requests:</p>
        <pre className="guide-code">
          <code>{`GET /organizations?search=northstar&first=0&max=20
GET /connections?organizationId=<org-id>&first=0&max=50
GET /targets?organizationId=<org-id>&search=northstar&max=20
GET /targets/<provider-id>?organizationId=<org-id>
GET /profiles?organizationId=<org-id>&search=northstar&max=20`}</code>
        </pre>
        <p>
          Organizations return their <code>id</code>. Connections appear in <code>items</code>.
          Use a connection’s <code>id</code> with <code>/targets/&lt;provider-id&gt;</code> to check
          whether you can update it in the selected scope. Profiles return <code>id</code> and the
          latest <code>revision</code>. For the next organization, target or profile page, send the
          last returned <code>id</code> as <code>after</code> with the same search and scope.
          Leave <code>first</code> at zero when using <code>after</code>.
        </p>
        <details>
          <summary>Realm-approved custom fields</summary>
          <p>Realm owners approve existing Keycloak User profile fields. This list is saved into new invitations; profiles supply defaults and required rules.</p>
          <pre className="guide-code"><code>{`GET /profiles/settings
PUT /profiles/settings/mapping-fields
{"approvedMappingFields":["employeeId","department"]}`}</code></pre>
          <p>GET returns <code>availableMappingFields</code> and <code>approvedMappingFields</code>. Approve up to 32 existing custom fields, or send an empty list to clear approval. Instance settings have no field catalogue. A required missing or unapproved profile field prevents new-connection link creation with <code>required_mapping_unavailable</code>. Existing-connection updates keep their profile’s mapping rules.</p>
        </details>
        <details>
          <summary>Profile API codes</summary>
          <p>
            A profile’s <code>policy</code> uses exact codes, separate from its display labels:
          </p>
          <div className="guide-table-wrap">
            <table className="guide-table">
              <caption>Profile policy accepted values</caption>
              <thead>
                <tr>
                  <th scope="col">Policy field</th>
                  <th scope="col">Values and meaning</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row">
                    <code>allowedProtocols</code>
                  </th>
                  <td>
                    <ul className="guide-enum-values">
                      <li><code>saml</code>: SAML.</li>
                      <li><code>oidc</code>: OpenID Connect.</li>
                    </ul>
                  </td>
                </tr>
                <tr>
                  <th scope="row">
                    <code>allowedProviderIds</code>
                  </th>
                  <td>
                    <ul className="guide-enum-values">
                      <li><code>generic-saml</code>: SAML provider.</li>
                      <li><code>generic-oidc</code>: OpenID Connect provider.</li>
                    </ul>
                    Each must match an allowed protocol.
                  </td>
                </tr>
                <tr>
                  <th scope="row">
                    <code>allowedOidcAuthMethods</code>
                  </th>
                  <td>
                    <ul className="guide-enum-values">
                      <li><code>client_secret_post</code>: secret in request body.</li>
                      <li><code>client_secret_basic</code>: HTTP Basic.</li>
                      <li><code>client_secret_jwt</code>: JWT signed with the secret.</li>
                    </ul>
                    Standard rules allow the first two.
                  </td>
                </tr>
                <tr>
                  <th scope="row">
                    Mapping source <code>kind</code>
                  </th>
                  <td>
                    <ul className="guide-enum-values">
                      <li><code>OIDC_CLAIM</code> accepts a literal URI claim name, a nested path such as <code>profile.email</code>, or <code>profile\.email</code> for one key containing a dot.</li>
                      <li><code>SAML_ATTRIBUTE_NAME</code>: attribute Name.</li>
                      <li><code>SAML_ATTRIBUTE_FRIENDLY_NAME</code>: attribute FriendlyName.</li>
                    </ul>
                    These select where a value comes from; they do not set its value.
                  </td>
                </tr>
                <tr>
                  <th scope="row">
                    <code>maintenanceCapabilities</code>
                  </th>
                  <td>
                    <ul className="guide-enum-values">
                      <li><code>CREDENTIAL_ROTATION</code>: credentials.</li>
                      <li><code>ENDPOINTS</code> permits changes to protocol URLs. Saved query strings stay private. Supply a complete replacement to change a URL. SAML backchannel logout belongs to the Keycloak owner.</li>
                      <li><code>DISPLAY_NAME</code>: connection label.</li>
                      <li><code>PROFILE_MAPPINGS</code>: profile fields.</li>
                      <li><code>CERTIFICATE_ADD</code>: add SAML verification certificates.</li>
                      <li><code>CERTIFICATE_REPLACE</code>: replace SAML verification certificates.</li>
                      <li><code>CERTIFICATE_RETIRE</code>: retire SAML verification certificates.</li>
                    </ul>
                    Any capability requires <code>requireTwoSuccessfulTests: true</code>.
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p>
            A profile is a complete versioned policy, not a partial link request. Use the profile
            editor for its other fields. Empty <code>mappings: []</code> is valid; required mappings
            cannot be omitted by recipients. A SAML username mapping must use the attribute Name,
            not FriendlyName.
          </p>
        </details>
      </>
    ),
  },
  {
    id: "advanced",
    title: "Advanced",
    description: "Find realm settings, notification history and deployment information.",
    content: (
      <>
        <h2>Where each setting applies</h2>
        <p>
          Open <strong>Profiles</strong> for reusable rules, <strong>Settings</strong> for realm
          configuration and <strong>Activity</strong> for setup history. Use the named Instance or Realm
          scope controls in Profiles and Settings. Switching scope keeps your selected realm.
        </p>
        <div className="guide-table-wrap">
          <table className="guide-table">
            <caption>Setting scope</caption>
            <thead>
              <tr>
                <th scope="col">Where</th>
                <th scope="col">What it affects</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">Profiles</th>
                <td>
                  Reusable protocols, mappings, lifetime, tests, permitted updates, branding and
                  separate Return/Support URLs. New invitations copy the selected revision; profile
                  edits affect future invitations only.
                </td>
              </tr>
              <tr>
                <th scope="row">Realm settings → Default profile</th>
                <td>
                  A realm-owned default uses the selected revision; select its latest revision
                  after editing. Defaults using shared instance profiles follow the latest revision.
                </td>
              </tr>
              <tr>
                <th scope="row">Realm settings → Optional realm settings</th>
                <td>
                  <strong>After-setup links</strong> saves optional Support and Return URLs for this realm.
                  Each blank field inherits its instance default; explicit profile URLs take precedence.
                  The optional shared backend notification destination receives future events;
                  queued deliveries keep their original destination.
                </td>
              </tr>
              <tr>
                <th scope="row">Realm settings → Deployment information</th>
                <td>
                  Read-only effective deployment configuration. The deployment operator changes
                  these values on the server.
                </td>
              </tr>
              <tr>
                <th scope="row">Activity → Notification delivery</th>
                <td>
                  Setup actions across accessible realms, newest first, including realm connections
                  and retained deleted-organization history. Delivery records appear in event details
                  when exact correlation is available.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <h2>Native Keycloak settings</h2>
        <p>
          Shared connections follow native Keycloak rules. New associations are unmanaged; at most
          one association can be Managed. Manage membership settings in Keycloak. Updating a shared
          connection requires permission for every linked organization and affects them all.
        </p>
        <p>Configure advanced organization and sign-in behavior in native Keycloak.</p>
      </>
    ),
  },
];

function topicFromHash() {
  const hash = window.location.hash.slice(1);
  return topics.findIndex((topic) => topic.id === hash) < 0 ? "start" : hash;
}

export function AdminGuide() {
  const [topicId, setTopicId] = useState(topicFromHash);
  const heading = useRef<HTMLHeadingElement>(null);
  const index = topics.findIndex((topic) => topic.id === topicId);
  const topic = topics[index];
  const previous = topics[index - 1];
  const next = topics[index + 1];
  const topicUrl = (id: string) => `${window.location.pathname}${window.location.search}#${id}`;

  useEffect(() => {
    const onHashChange = () => setTopicId(topicFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    const previousTitle = document.title;
    document.title = `${topic.title} · SSO Setup Links guide`;
    heading.current?.focus();
    return () => {
      document.title = previousTitle;
    };
  }, [topicId, topic.title]);

  return (
    <AppFrame guide>
      <div className="guide-layout">
        <nav className="guide-nav" aria-label="Guide topics">
          <p className="guide-eyebrow">User guide</p>
          <ol>
            {topics.map((item, position) => (
              <li key={item.id}>
                <a href={topicUrl(item.id)} aria-current={item.id === topicId ? "page" : undefined}>
                  <span className="guide-topic-number" aria-hidden="true">
                    {position + 1}
                  </span>
                  {item.title}
                </a>
              </li>
            ))}
          </ol>
        </nav>
        <article className="guide-article" aria-labelledby="guide-title">
          <header className="guide-page-header">
            <p className="guide-eyebrow">
              SSO Setup Links · {index + 1} of {topics.length}
            </p>
            <h1 id="guide-title" ref={heading} tabIndex={-1}>
              {topic.title}
            </h1>
            <p className="guide-description">{topic.description}</p>
          </header>
          <div className="guide-body">{topic.content}</div>
          <nav className="guide-pagination" aria-label="Guide pages">
            {previous ? (
              <a href={topicUrl(previous.id)} aria-label={`Previous: ${previous.title}`}>
                <span>← Previous</span>
                <strong>{previous.title}</strong>
              </a>
            ) : (
              <span />
            )}
            {next ? (
              <a href={topicUrl(next.id)} aria-label={`Next: ${next.title}`}>
                <span>Next →</span>
                <strong>{next.title}</strong>
              </a>
            ) : (
              <a href={topicUrl("start")}>
                <span>Back to the beginning</span>
                <strong>Start here</strong>
              </a>
            )}
          </nav>
        </article>
      </div>
    </AppFrame>
  );
}
