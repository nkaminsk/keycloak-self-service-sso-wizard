import { useEffect, useMemo, useState } from "react";
import { Alert, Button, Spinner, Title } from "@patternfly/react-core";
import type Keycloak from "keycloak-js";
import { resolveEnvironment } from "./config";
import { initKeycloak } from "./keycloak";
import { AdminApi, listRealms, safeAdminError } from "./api";
import { AppFrame } from "./AppFrame";
import { ProvisioningWorkspace } from "./ProvisioningWorkspace";
import { CatalogueControls, PAGE_SIZE, useCataloguePage } from "../../../../shared-ui/CataloguePage";
import type { OrganizationSummary, RealmSummary } from "./types";
export function App() {
 const env = useMemo(() => resolveEnvironment(), []);
 const [keycloak, setKeycloak] = useState<Keycloak>(); const [error, setError] = useState("");
 const [realms, setRealms] = useState<RealmSummary[]>([]); const [realm, setRealm] = useState(env.loginRealm);
 const [credentialPending, setCredentialPending] = useState(false);
 useEffect(() => { let current = true; void initKeycloak(env).then(async kc => {
   if (env.multiRealm) { const values = await listRealms(env.serverBaseUrl, kc); if (current) setRealms(values); }
   if (current) setKeycloak(kc);
 }).catch(() => { if (current) setError("Could not sign in. Reload the page to try again."); }); return () => { current = false; }; }, [env]);
 const api = useMemo(() => keycloak ? new AdminApi(env.serverBaseUrl, realm, keycloak) : undefined, [env.serverBaseUrl, realm, keycloak]);
 return <AppFrame realm={realm}><Title headingLevel="h1" size="2xl">SCIM provisioning administration</Title>
 <p>Manage scoped directory connections using native realm and user management permissions.</p>
 {error && <Alert variant="danger" isInline title={error} />}
 {!keycloak && !error && <Spinner aria-label="Signing in" />}
 {keycloak && env.multiRealm && <label className="sso-field">Realm<select value={realm} disabled={credentialPending} onChange={event => setRealm(event.target.value)}>{realms.map(value => <option key={value.id} value={value.realm}>{value.displayName || value.realm}</option>)}</select></label>}
 {api && <OrganizationPanel key={realm} api={api} serverBaseUrl={env.serverBaseUrl} realm={realm} credentialPending={credentialPending} onCredentialPending={setCredentialPending} />}</AppFrame>;
}
function OrganizationPanel({ api, serverBaseUrl, realm, credentialPending, onCredentialPending }: {
 api: AdminApi; serverBaseUrl: string; realm: string; credentialPending: boolean; onCredentialPending: (pending: boolean) => void;
}) {
 const [organizations, setOrganizations] = useState<OrganizationSummary[]>(); const [available, setAvailable] = useState(true);
 // "realm" selects realm-wide connections; "org:<id>" selects an organization, so no organization ID can collide.
 const [selected, setSelected] = useState(""); const [error, setError] = useState(""); const [reload, setReload] = useState(0);
 const page = useCataloguePage();
 const [selectedOrg, setSelectedOrg] = useState<OrganizationSummary>();
 const options = selectedOrg && !organizations?.some(row => row.id === selectedOrg.id)
   ? [selectedOrg, ...(organizations ?? [])] : organizations ?? [];
 useEffect(() => { let current = true;
   api.getAccess().then(access => { if (current) setAvailable(access.organizationsAvailable); })
     .catch(reason => { if (current) setError(safeAdminError(reason, "Could not load organizations.")); });
   return () => { current = false; };
 }, [api, reload]);
 useEffect(() => { let current = true;
   api.listOrganizations(page.index * PAGE_SIZE, PAGE_SIZE, page.search).then(values => {
     if (current) setOrganizations(values);
   }).catch(reason => { if (current) setError(safeAdminError(reason, "Could not load organizations.")); });
   return () => { current = false; };
 }, [api, reload, page.index, page.search]);
 useEffect(() => {
   if (!selected && organizations) {
     setSelected(organizations[0] ? `org:${organizations[0].id}` : "realm");
     setSelectedOrg(organizations[0]);
   }
 }, [selected, organizations]);
 return <>{error && <Alert variant="danger" isInline title={error} />}
 {!organizations && !error && <Spinner aria-label="Loading organizations" />}
 {!available && <Alert variant="info" isInline title="Enable native Organizations for this realm to provision organization members. Realm-wide connections are available below." />}
 {available && !page.input && page.index === 0 && organizations?.length === 0 && <p>Create an enabled organization in the native Keycloak console, then refresh.</p>}
 {organizations && <label className="sso-field">Connections for<select value={selected} disabled={credentialPending} onChange={event => { setSelected(event.target.value); setSelectedOrg(options.find(org => `org:${org.id}` === event.target.value)); }}><option value="realm">Realm-wide connections</option>{options.map(org => <option key={org.id} value={`org:${org.id}`}>{org.name}</option>)}</select></label>}
 {available && <CatalogueControls page={page} rows={organizations} label="organizations" disabled={credentialPending} />}
 <Button variant="link" isDisabled={credentialPending} onClick={() => { setError(""); setOrganizations(undefined); setReload(value => value + 1); }}>Refresh organizations</Button>
 {organizations && selected && <ProvisioningWorkspace key={selected} api={api} onCredentialPending={onCredentialPending}
   organizationId={selected === "realm" ? undefined : selected.slice(4)} organizationName={selectedOrg?.name}
   endpointBase={`${serverBaseUrl}/realms/${encodeURIComponent(realm)}/scim-provisioning/connections`} />}</>;
}
