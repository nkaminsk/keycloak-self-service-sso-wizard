import { OwnerErrorSummary, OwnerFieldError } from "./OwnerFormErrors";
import { useOwnerValidation } from "./ownerValidation";
import { ContextHelp } from "./ContextHelp";
import { Alert, Button, Modal, ModalVariant, Title } from "@patternfly/react-core";
import { useCallback, useEffect, useRef, useState } from "react";
import { safeAdminError, type AdminApi } from "./api";
import { CatalogueControls, PAGE_SIZE, useCataloguePage } from "../../../../shared-ui/CataloguePage";
import type { IdentityProviderTargetSummary, ProvisioningConnection, ProvisioningCredential, RevealedCredential } from "./types";

const expiryEpoch = (days: number) => Math.floor(Date.now() / 1000) + Math.round(days * 86400);

/** Without an organization, manages the realm's realm-wide connections, each tied to a realm-wide identity provider. */
export function ProvisioningWorkspace({ api, organizationId, organizationName, endpointBase, onCredentialPending }: {
  api: AdminApi; organizationId?: string; organizationName?: string; endpointBase?: string; onCredentialPending?: (pending: boolean) => void;
}) {
  const realmWide = organizationId === undefined;
  const [connections, setConnections] = useState<ProvisioningConnection[]>([]);
  const [providers, setProviders] = useState<IdentityProviderTargetSummary[]>([]);
  const [selected, setSelected] = useState<ProvisioningConnection>();
  const [retiring, setRetiring] = useState<ProvisioningConnection>();
  const [credentialListing, setCredentialListing] = useState<{ connectionId: string; items: ProvisioningCredential[] }>();
  const [credentialLoadingFor, setCredentialLoadingFor] = useState<string>();
  const [revealed, setRevealed] = useState<RevealedCredential>();
  const [clientId, setClientId] = useState("");
  const providerPage = useCataloguePage();
  const connectionPage = useCataloguePage();
  const [chosenProvider, setChosenProvider] = useState<IdentityProviderTargetSummary>();
  const providerId = chosenProvider?.id ?? "";
  const providerOptions = chosenProvider && !providers.some(row => row.id === providerId)
    ? [chosenProvider, ...providers] : providers;
  const [brokerSubject, setBrokerSubject] = useState(false);
  const [users, setUsers] = useState(true);
  const [groups, setGroups] = useState(false);
  const [expiresDays, setExpiresDays] = useState("90");
  const [error, setError] = useState<string>();
  const [status, setStatus] = useState<string>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let current = true;
    setProviders([]);
    api.listProviders(organizationId, providerPage.index * PAGE_SIZE, PAGE_SIZE, providerPage.search)
      .then(rows => { if (current) setProviders(rows); })
      .catch(reason => { if (current) setError(safeAdminError(reason, "Could not load identity providers.")); });
    return () => { current = false; };
  }, [api, organizationId, providerPage.index, providerPage.search]);
  const creationValidation = useOwnerValidation({
    "provisioning-client": clientId.trim().length > 36 ? "Native client internal ID must contain at most 36 characters." : undefined,
    "provisioning-provider": realmWide && !providerId ? "Select the realm-wide identity provider this connection belongs to."
      : brokerSubject && !providerId ? "Select an identity provider when external ID is the broker subject." : undefined,
    "provisioning-resources": !users ? groups ? "Users are required for groups because group members must be users owned by this connection." : "Allow Users to provision user access. Groups are optional." : undefined,
  });
  const credentialValidation = useOwnerValidation({ "credential-days": !Number.isFinite(Number(expiresDays)) || Math.round(Number(expiresDays) * 86400) < 1 || Number(expiresDays) > 366 ? "Credential lifetime must be greater than zero and at most 366 days (minimum 1 second)." : undefined });
  const request = useRef(0);
  const selectedConnection = useRef<string>();
  const credentialRequest = useRef(0);
  const loadCredentials = async (connectionId: string) => {
    const version = ++credentialRequest.current;
    setCredentialLoadingFor(connectionId);
    try {
      const items = await api.listCredentials(organizationId, connectionId);
      if (version !== credentialRequest.current || selectedConnection.current !== connectionId) return;
      setCredentialListing({ connectionId, items });
    } catch (reason) {
      if (version === credentialRequest.current && selectedConnection.current === connectionId) setError(safeAdminError(reason, "Could not load credentials."));
    } finally {
      if (version === credentialRequest.current && selectedConnection.current === connectionId) setCredentialLoadingFor(undefined);
    }
  };
  const load = useCallback(async () => {
    const version = ++request.current;
    try {
      const rows = await api.listConnections(organizationId, connectionPage.index * PAGE_SIZE, PAGE_SIZE);
      if (version !== request.current) return;
      setConnections(rows);
      setSelected(current => rows.find(row => row.id === current?.id));
      if (selectedConnection.current && !rows.some(row => row.id === selectedConnection.current)) {
        selectedConnection.current = undefined;
        credentialRequest.current++;
        setCredentialListing(undefined);
        setCredentialLoadingFor(undefined);
      }
    } catch (reason) { if (version === request.current) setError(safeAdminError(reason, "Could not load provisioning connections.")); }
  }, [api, organizationId, connectionPage.index]);
  useEffect(() => { void load(); const activeRequest = request; return () => { activeRequest.current++; }; }, [load]);
  const action = async (work: () => Promise<unknown>, message: string) => {
    const version = request.current;
    setBusy(true); setError(undefined); setStatus(undefined);
    try { await work(); if (version === request.current) setStatus(message); }
    catch (reason) { if (version === request.current) { setStatus(undefined); setError(safeAdminError(reason, "The provisioning action could not be completed.")); } }
    finally {
      if (version === request.current) {
        await load();
        if (selectedConnection.current) await loadCredentials(selectedConnection.current);
        setBusy(false);
      }
    }
  };
  const disable = (connection: ProvisioningConnection) => {
    const version = request.current;
    void action(async () => {
      let current = connection;
      do {
        const previousVersion = current.version;
        current = await api.changeConnection(organizationId, connection.id, "disable", previousVersion);
        if (version !== request.current) return;
        if (current.id !== connection.id || !["DISABLING", "DISABLED"].includes(current.state) ||
            current.state === "DISABLING" && !(current.version > previousVersion)) {
          throw new Error("Unexpected disable response");
        }
        const updated = current;
        setConnections(rows => rows.map(row => row.id === updated.id ? updated : row));
        setSelected(row => row?.id === updated.id ? updated : row);
        if (current.state === "DISABLING") setStatus("SCIM access is suspended. Removing connector-owned access…");
      } while (current.state === "DISABLING");
    }, "Connection disabled.");
  };
  const create = () => { if (!creationValidation.validate()) return; void action(() => api.createConnection(organizationId, {
    ...(organizationId === undefined ? {} : { organizationId }), ...(clientId.trim() ? { clientInternalId: clientId.trim() } : {}),
    ...(providerId.trim() ? { targetProviderInternalId: providerId.trim() } : {}),
    externalIdIsBrokerSubject: brokerSubject, usersAllowed: users, groupsAllowed: groups,
  }), "Provisioning connection created in draft state."); };
  const expiry = () => {
    const days = Number(expiresDays);
    if (!credentialValidation.validate()) return undefined;
    return expiryEpoch(days);
  };
  const reveal = async (connectionId: string, work: (expiresAt: number) => Promise<RevealedCredential>) => {
    const expiresAt = expiry(); if (!expiresAt) return;
    setBusy(true); setError(undefined);
    onCredentialPending?.(true);
    try {
      const result = await work(expiresAt);
      setRevealed(result);
      await loadCredentials(connectionId);
    }
    catch (reason) { onCredentialPending?.(false); setError(safeAdminError(reason, "Could not issue credential.")); }
    finally { setBusy(false); }
  };
  const credentialsRetired = selected?.state === "DISABLING" || selected?.state === "DISABLED";
  const scopeName = realmWide ? "Realm-wide" : organizationName || organizationId;
  const providerName = (connection: ProvisioningConnection) => {
    if (!connection.targetProviderId) return "No identity provider";
    const provider = providers.find(item => item.id === connection.targetProviderId);
    return provider?.displayName || provider?.alias || `Provider ID: ${connection.targetProviderId}`;
  };
  const identity = (connection: ProvisioningConnection) => <>
    <strong>{providerName(connection)}</strong> · {scopeName}
    <div>Directory ID: <code>{connection.id}</code></div>
    {connection.clientId && <div>Client ID: <code>{connection.clientId}</code></div>}
  </>;
  const dismissCredential = () => { setRevealed(undefined); onCredentialPending?.(false); };
  const open = (connection: ProvisioningConnection) => {
    selectedConnection.current = connection.id;
    setSelected(connection); setError(undefined);
    setCredentialListing(undefined);
    void loadCredentials(connection.id);
  };
  return <section className="sso-workspace" aria-label="SCIM provisioning">
    <div className="sso-section-heading"><Title headingLevel="h2" size="xl">{realmWide ? "Realm-wide provisioning connections" : "Optional provisioning connections"}</Title><ContextHelp label="SCIM provisioning">{realmWide
      ? "SCIM is a standard for an external system to create and manage users and top-level realm groups for one realm-wide identity provider. A draft allows discovery reads; activation enables the permitted writes."
      : "SCIM is a standard for an external system to create and manage user and group access in this organization. A draft allows discovery reads; activation enables the permitted writes."}</ContextHelp></div><p>Create a scoped connection and issue a credential to test discovery. Activate the connection when ready for SCIM writes. Secrets are shown once after issue or rotation.</p><p className="sso-notice">{realmWide ? "Disable removes connector-owned group access while preserving accounts." : "Disable removes connector-owned organization and group access while preserving global accounts."} Disabling permanently closes the connection. SCIM access stops when cleanup starts. You can resume interrupted cleanup here.</p>
    {error && <Alert variant="danger" isInline title={error} role="alert" />}{status && <p role="status" aria-live="polite">{status}</p>}
    <details className="sso-top"><summary>Create provisioning connection</summary><OwnerErrorSummary validation={creationValidation} /><p>Allow only the resource types this external system needs. You can issue a discovery credential before activating writes.</p><fieldset><legend>Connection scope</legend>
      <label className="sso-field">Native service-account client ID (internal; optional for a static connection)<input {...creationValidation.props("provisioning-client", "provisioning-client-hint")} className="sso-input" placeholder="123e4567-e89b-42d3-a456-426614174000" value={clientId} onChange={event => setClientId(event.target.value)} /></label>
      <OwnerFieldError id="provisioning-client" errors={creationValidation.errors} /><p id="provisioning-client-hint" className="sso-field-hint">For OAuth client credentials, enter the native client's internal ID (at most 36 characters), not its display name. It must be enabled, confidential and have an enabled service account with no realm-management roles. Leave empty for a static secret.</p>
      <label className="sso-field">{realmWide ? "Realm-wide identity provider (required)" : "Existing organization identity provider (optional)"}<select {...creationValidation.props("provisioning-provider")} className="sso-input" value={providerId} onChange={event => setChosenProvider(providerOptions.find(row => row.id === event.target.value))}><option value="">{realmWide ? "Select an identity provider" : "None (static connection)"}</option>{providerOptions.map(provider => <option key={provider.id} value={provider.id}>{provider.displayName || provider.alias}</option>)}</select></label><OwnerFieldError id="provisioning-provider" errors={creationValidation.errors} />
      <CatalogueControls page={providerPage} rows={providers} label="identity providers" disabled={busy || !!revealed} />
      <label className="sso-field"><input type="checkbox" checked={brokerSubject} onChange={event => setBrokerSubject(event.target.checked)} /> External ID is the broker subject</label><p>Enable this only when SCIM externalId matches the selected identity provider’s stable user identifier.</p>
      <label className="sso-field"><input {...creationValidation.props("provisioning-resources", "provisioning-resources-hint")} type="checkbox" checked={users} onChange={event => setUsers(event.target.checked)} /> Users</label>
      <label className="sso-field"><input type="checkbox" checked={groups} onChange={event => setGroups(event.target.checked)} /> Groups</label>
      <p id="provisioning-resources-hint" className="sso-field-hint">Users are required for groups. Group members must be users owned by this connection.</p>
      <OwnerFieldError id="provisioning-resources" errors={creationValidation.errors} /></fieldset><Button onClick={create} isDisabled={busy}>Create connection</Button>
    </details>
    <div role="region" aria-label="Provisioning connections" tabIndex={0} className="sso-top">
      {connections.map(connection => <div key={connection.id} className="sso-record sso-bottom-sm">
        {identity(connection)}
        <div>{connection.state} · {connection.usersAllowed ? "Users" : ""}{connection.groupsAllowed ? " · Groups" : ""}</div>
        <Button variant="link" aria-label={`Manage connection ${connection.id}`} onClick={() => open(connection)} isDisabled={busy}>Manage</Button>
        {connection.state === "DRAFT" && <Button variant="secondary" onClick={() => void action(() => api.changeConnection(organizationId, connection.id, "activate", connection.version), "Connection activated.")} isDisabled={busy}>Activate</Button>}
        {["DRAFT", "ACTIVE", "RECOVERY_REQUIRED", "DISABLING"].includes(connection.state) &&
          <Button variant="secondary" onClick={() => connection.state === "DISABLING" ? disable(connection) : setRetiring(connection)} isDisabled={busy}>{connection.state === "RECOVERY_REQUIRED" ? "Disable / reconcile" : connection.state === "DISABLING" ? "Resume disable" : "Disable"}</Button>}
      </div>)}
      <CatalogueControls page={connectionPage} rows={connections} label="provisioning connections" disabled={busy || !!revealed} searchable={false} />
      {!connections.length && <p>No provisioning connections.</p>}
    </div>
    {selected && <div className="sso-top"><Title headingLevel="h3" size="lg">Credentials for {selected.id}</Title>
      {endpointBase && <p>SCIM endpoint: <code>{endpointBase}/{encodeURIComponent(selected.id)}/scim/v2</code></p>}
      {selected.state === "DRAFT" && <p>DRAFT: a credential permits discovery reads only. Activate this connection to enable SCIM writes.</p>}
      {selected.state === "ACTIVE" && <p>ACTIVE: SCIM writes are enabled for this connection.</p>}
      {selected.state === "DISABLING" && <p>Credentials are retired. Cleanup is removing the remaining connector-owned access.</p>}
      {selected.state === "RECOVERY_REQUIRED" && <p className="sso-notice">RECOVERY_REQUIRED: a native client or identity-provider binding is missing or invalid. SCIM access and new credentials are blocked. Retained ownership records do not mean existing organization access was removed. Try Disable / reconcile; if it cannot safely complete, a platform owner must reconcile the native state. Metadata and its quota slot remain retained.</p>}
      {selected.state === "DISABLED" && <p>This provisioning connection is permanently disabled. Its credentials have been retired.</p>}
      <OwnerErrorSummary validation={credentialValidation} /><p>Issued secrets expire after this lifetime. Rotation replaces an existing credential; revocation stops that credential immediately.</p><label className="sso-field">Credential lifetime (days)<input {...credentialValidation.props("credential-days", "credential-days-hint")} className="sso-input" type="number" min={1 / 86400} max="366" step="any" disabled={credentialsRetired} value={expiresDays} onChange={event => setExpiresDays(event.target.value)} /></label><p id="credential-days-hint" className="sso-field-hint">Greater than zero, up to 366 days. Fractional days are allowed; the minimum is 1 second.</p><OwnerFieldError id="credential-days" errors={credentialValidation.errors} />
      <Button onClick={() => void reveal(selected.id, expiresAt => api.issueCredential(organizationId, selected.id, expiresAt))} isDisabled={busy || !["DRAFT", "ACTIVE"].includes(selected.state)}>Issue credential</Button>
      {credentialLoadingFor === selected.id && <p role="status" aria-live="polite">Loading credentials…</p>}
      {(credentialListing?.connectionId === selected.id ? credentialListing.items : []).map(credential => <div className="sso-record" key={credential.id}>{credential.id} · {credentialsRetired ? "Retired" : credential.revoked ? "Revoked" : `Expires ${new Date(credential.expiresAt * 1000).toLocaleString()}`}
        {!credential.revoked && !credentialsRetired && <><Button variant="link" onClick={() => void reveal(selected.id, expiresAt => api.rotateCredential(organizationId, selected.id, credential.id, expiresAt))} isDisabled={busy || !["DRAFT", "ACTIVE"].includes(selected.state)}>Rotate</Button><Button variant="link" onClick={() => void action(() => api.revokeCredential(organizationId, selected.id, credential.id), "Credential revoked.")} isDisabled={busy}>Revoke</Button></>}
      </div>)}
    </div>}
    {retiring && <Modal variant={ModalVariant.small} title="Disable provisioning?" isOpen onClose={() => setRetiring(undefined)}
      elementToFocus="[data-cancel-retirement]" actions={[
        <Button key="disable" variant="danger" onClick={() => { setRetiring(undefined); disable(retiring); }}>Disable permanently</Button>,
        <Button key="cancel" variant="link" data-cancel-retirement onClick={() => setRetiring(undefined)}>Cancel</Button>,
      ]}>
      {identity(retiring)}
      <p>This permanently closes the provisioning connection and stops SCIM access immediately.
        Cleanup removes connector-owned {realmWide ? "group access" : "organization and group access"}. User accounts are preserved.</p>
    </Modal>}
    {revealed && <Modal variant={ModalVariant.small} title="Save this secret now" isOpen onClose={dismissCredential} actions={[<Button key="dismiss" onClick={dismissCredential}>I have saved the secret</Button>]}><p>This secret is displayed once and cannot be retrieved later.</p><code>{revealed.secret}</code></Modal>}
  </section>;
}
