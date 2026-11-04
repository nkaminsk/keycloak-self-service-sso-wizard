import { ContextHelp } from "./ContextHelp";

/** An empty authorized list does not establish whether native organizations exist. */
export function OrganizationSetupHint() {
  return <div className="sso-notice" role="note">
    <strong>No organizations available to you</strong>{" "}
    <ContextHelp label="organization access">
      In Keycloak, a realm owner can enable Organizations in Realm settings and create a customer
      organization under Organizations. Existing organizations may require an access update.
    </ContextHelp>
    <p>Ask the realm owner for organization access, then refresh.</p>
  </div>;
}
