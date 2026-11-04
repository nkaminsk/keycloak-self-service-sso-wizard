import { Button } from "@patternfly/react-core";
import { useState } from "react";
import type { WorkspaceOrganization, WorkspaceRealm } from "./types";
export function RealmContext({ realm }: { realm: WorkspaceRealm }) {
  return <span className="sso-labeled-context">
    {realm.displayName && <span><span className="sso-context-label">Display name: </span><strong>{realm.displayName}</strong></span>}
    <span><span className="sso-context-label">Realm name: </span><span>{realm.name}</span></span>
  </span>;
}
export function OrganizationContext({ organization, showId = true }: { organization: WorkspaceOrganization; showId?: boolean }) {
  return <span className="sso-labeled-context">
    <span><span className="sso-context-label">Name: </span><span>{organization.name || "Deleted organization"}</span></span>
    {organization.alias && <span><span className="sso-context-label">Alias: </span><span>{organization.alias}</span></span>}
    {showId && <span><span className="sso-context-label">ID: </span><code>{organization.id}</code></span>}
  </span>;
}
export function OrganizationScopeSummary({ organizations }: { organizations: WorkspaceOrganization[] }) {
  return organizations.length ? <details className="sso-connection-organizations">
    <summary>{organizations.length === 1 ? `Organization: ${organizations[0].name || organizations[0].alias || "Deleted organization"}` : `${organizations.length} organizations`}</summary>
    {organizations.map(organization => <div key={organization.id}><OrganizationContext organization={organization} /></div>)}
  </details> : <small>Realm Connection (no orgs)</small>;
}
export function CopyIdentifier({ label, value }: { label: string; value: string }) {
  const [notice, setNotice] = useState("");
  return <span className="sso-copy-id"><code>{value}</code><Button variant="link" isInline aria-label={`Copy ${label}`} onClick={() => {
    if (!navigator.clipboard) { setNotice("Could not copy"); return; }
    void navigator.clipboard.writeText(value).then(() => setNotice("Copied"), () => setNotice("Could not copy"));
  }}>Copy</Button><span role="status">{notice}</span></span>;
}
export function WorkspaceScope({ realm, organizations, organizationLabel = "Organizations" }: {
  realm: WorkspaceRealm; organizations: WorkspaceOrganization[]; organizationLabel?: string;
}) {
  return <dl className="sso-workspace-scope">
    <dt>Realm</dt><dd><RealmContext realm={realm} /><span className="sso-context-label">Realm ID</span><CopyIdentifier label="realm ID" value={realm.id} /></dd>
    <dt>{organizationLabel}</dt><dd>{organizations.length ? organizations.map(org => <div key={org.id} className="sso-bottom">
      <OrganizationContext organization={org} showId={false} /><span className="sso-context-label">Organization ID</span><CopyIdentifier label="organization ID" value={org.id} />
    </div>) : "Realm Connection (no orgs)"}</dd>
  </dl>;
}
