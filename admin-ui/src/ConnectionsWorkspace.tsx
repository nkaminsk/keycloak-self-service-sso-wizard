import { Alert, Button, Label, Spinner, TextInput } from "@patternfly/react-core";
import type Keycloak from "keycloak-js";
import { useEffect, useMemo, useState } from "react";
import { AdminApi, AdminApiError, safeAdminError, type WorkspaceApi } from "./api";
import { AddConnectionOrganizationsModal } from "./AddConnectionOrganizationsModal";
import { ContextHelp } from "./ContextHelp";
import { DisableProvisioningButton } from "./DisableProvisioningButton";
import { providerTypeLabel } from "./format";
import { OrganizationContext, RealmContext } from "./WorkspaceScope";
import type { WorkspaceConnection, WorkspacePage, WorkspaceQuery } from "./types";
import { provisioningConnectionSummary } from "./provisioning";

export function ConnectionsWorkspace({ api, query, serverBaseUrl, keycloak, refreshKey, provisioningApi, onUpdate, onDenied }: {
  api: WorkspaceApi; query: WorkspaceQuery; serverBaseUrl: string; keycloak: Keycloak; refreshKey: number;
  provisioningApi?: AdminApi;
  onUpdate: (item: WorkspaceConnection, trigger: HTMLElement) => void; onDenied?: () => void;
}) {
  const [input, setInput] = useState("");
  const [search, setSearch] = useState("");
  const filterContext = JSON.stringify([query.realmId, query.organizationId, query.realmOnly, search]);
  const [position, setPosition] = useState({ context: filterContext, first: 0 });
  const first = position.context === filterContext ? position.first : 0;
  const context = JSON.stringify([filterContext, first]);
  const [revision, setRevision] = useState(0);
  const [notice, setNotice] = useState<string>();
  const [disabling, setDisabling] = useState(false);
  const [provisioningNotice, setProvisioningNotice] = useState<{ realmId: string; variant: "success" | "danger"; message: string }>();
  const [adding, setAdding] = useState<WorkspaceConnection>();
  const addingApi = useMemo(() => adding ? new AdminApi(serverBaseUrl, adding.realm.name, keycloak) : undefined, [adding, serverBaseUrl, keycloak]);
  const [result, setResult] = useState<{ api: WorkspaceApi; context: string; page?: WorkspacePage<WorkspaceConnection>; error?: string }>();
  const current = input.trim() === search && result?.api === api && result.context === context ? result : undefined;
  useEffect(() => {
    setPosition({ context: filterContext, first: 0 });
  }, [filterContext]);
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 300);
    return () => clearTimeout(timer);
  }, [input]);
  useEffect(() => {
    let active = true;
    api.connections({ realmId: query.realmId, organizationId: query.organizationId, realmOnly: query.realmOnly, search, first, max: 20 })
      .then(page => { if (active) setResult({ api, context, page }); })
      .catch(reason => {
        if (!active) return;
        if (reason instanceof AdminApiError && reason.status === 403 && onDenied) onDenied();
        else setResult({ api, context, error: safeAdminError(reason, "Could not load connections.") });
      });
    return () => { active = false; };
  }, [api, context, query.realmId, query.organizationId, query.realmOnly, search, first, refreshKey, revision, onDenied]);
  const disableProvisioning = async (realmApi: AdminApi, realmId: string, connectionId: string, directoryId?: string | null) => {
    setDisabling(true);
    setProvisioningNotice(undefined);
    try {
      await realmApi.disableProvisioning(connectionId, directoryId);
      setProvisioningNotice({ realmId, variant: "success", message: "Provisioning disabled." });
    } catch (reason) {
      setProvisioningNotice({ realmId, variant: "danger", message: safeAdminError(reason, "Could not disable provisioning.") });
    } finally {
      setResult(previous => previous?.api === api && previous.context === context ? undefined : previous);
      setRevision(value => value + 1);
      setDisabling(false);
    }
  };
  return <section aria-label="Connections list">
    <label className="sso-connection-search">Search connections
      <TextInput aria-label="Search connections" placeholder="Display name, alias or ID" value={input} onChange={(_, value) => setInput(value)} />
    </label>
    {input && <Button variant="link" onClick={() => { setInput(""); setSearch(""); }}>Clear search</Button>}
    {notice && <Alert variant="success" isInline title={notice} />}
    {provisioningNotice && provisioningNotice.realmId === query.realmId && <Alert variant={provisioningNotice.variant} isInline title={provisioningNotice.message} />}
    {!current && <Spinner size="lg" aria-label="Loading connections" />}
    {current?.error && <Alert variant="danger" isInline title={current.error} />}
    {current?.page && <>
      <div className="sso-table-wrap"><table className="pf-v5-c-table sso-focused-table sso-connections-table" role="grid" aria-label="Existing SSO connections">
        <thead><tr><th>Connection</th><th>Realm</th><th>Organizations</th><th>Actions</th></tr></thead>
        <tbody>{current.page.items.map(item => {
          const { connection, realm } = item;
          const known = new Map(item.organizations.map(org => [org.id, org]));
          const provisioning = provisioningConnectionSummary(connection);
          return <tr key={`${realm.id}-${connection.id}`}>
            <td><strong>{connection.displayName || connection.alias}</strong>
              <small>{connection.displayName ? "Display name" : "Alias"}</small>
              {connection.displayName && <small>Alias: <code>{connection.alias}</code></small>}
              <small>ID: <code>{connection.id}</code></small>
              <small>{providerTypeLabel(connection.providerType)}</small>
              {!connection.enabled && <Label>Disabled</Label>}
              {provisioning && <small>{provisioning.status}</small>}
            </td>
            <td><RealmContext realm={realm} /><small>Realm ID: <code>{realm.id}</code></small></td>
            <td>{connection.organizationIds.length ? <details className="sso-connection-organizations">
              <summary>{connection.organizationIds.length === 1 ? known.get(connection.organizationIds[0])?.name || known.get(connection.organizationIds[0])?.alias || "1 organization" : `${connection.organizationIds.length} organizations`}{connection.shared ? " · Shared connection" : ""}</summary>
              {connection.organizationIds.map(id => <div key={id}>{known.has(id) ? <OrganizationContext organization={known.get(id)!} /> : <small>Organization ID: <code>{id}</code></small>}</div>)}
            </details> : <span>Realm Connection (no orgs)</span>}</td>
            <td><div className="sso-connection-actions">{connection.updateAllowed ? <Button variant="secondary" data-testid={`update-connection-${connection.id}`} onClick={event => onUpdate(item, event.currentTarget)}>Create update link</Button> :
              <span className="sso-field-hint">Manage in Keycloak<ContextHelp label={`update permission for ${connection.displayName || connection.alias}`}>Update links are unavailable for this connection's permissions or settings. Shared updates require permission for every organization.</ContextHelp></span>}
              {item.organizationsEnabled && connection.linkOrganizationsAllowed && <Button variant="link" onClick={() => { setNotice(undefined); setAdding(item); }}>Add organizations</Button>}
              {provisioning?.disableAction && provisioningApi && realm.id === query.realmId &&
                <DisableProvisioningButton key={connection.provisioningConnectionId} connection={connection}
                  organizations={connection.organizationIds.map(id => known.get(id)?.name || known.get(id)?.alias || id)}
                  action={provisioning.disableAction} busy={disabling} onDisable={() => void disableProvisioning(provisioningApi, realm.id, connection.id, connection.provisioningConnectionId)} />}
            </div></td>
          </tr>;
        })}</tbody>
      </table></div>
      {!current.page.items.length && <p className="sso-focused-empty">No matching connections.</p>}
      <div className="sso-focused-pagination"><span>{current.page.total} {current.page.total === 1 ? "connection" : "connections"}</span><div>
        <Button variant="secondary" aria-label="Previous connections page" isDisabled={first === 0} onClick={() => setPosition({ context: filterContext, first: Math.max(0, first - 20) })}>Previous</Button>{" "}
        <Button variant="secondary" aria-label="Next connections page" isDisabled={first + 20 >= current.page.total} onClick={() => setPosition({ context: filterContext, first: first + 20 })}>Next</Button>
      </div></div>
    </>}
    {adding && addingApi && <AddConnectionOrganizationsModal api={addingApi} connection={adding.connection} onClose={() => setAdding(undefined)} onAdded={() => { setAdding(undefined); setNotice("Organizations added."); setRevision(value => value + 1); }} />}
  </section>;
}
