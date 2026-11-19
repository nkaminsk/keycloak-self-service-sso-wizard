import { Alert, Button, FormSelect, FormSelectOption, Label, Modal, ModalVariant, PageSection, Spinner, Title } from "@patternfly/react-core";
import type Keycloak from "keycloak-js";
import { useEffect, useMemo, useRef, useState } from "react";
import { AdminApi, AdminApiError, safeAdminError, type WorkspaceApi } from "./api";
import { ActivityWorkspace } from "./ActivityWorkspace";
import { ContextHelp } from "./ContextHelp";
import { CreatedLinkModal } from "./CreatedLinkModal";
import { canWithdrawProvisioning, formatExpiry, isTerminal, linkNeedsAttention, providerTypeLabel, statusColor, statusLabel } from "./format";
import { LinkDetail } from "./LinkDetail";
import { ConnectionsWorkspace } from "./ConnectionsWorkspace";
import { PluginSettingsWorkspace } from "./PluginSettingsWorkspace";
import { ProfileWorkspace } from "./ProfileWorkspace";
import { InstanceProfileSettings } from "./InstanceProfileSettings";
import { WorkspaceCreateDialog } from "./WorkspaceCreateDialog";
import { WorkspaceDirectoryPicker } from "./WorkspaceDirectoryPicker";
import { OrganizationScopeSummary, RealmContext, WorkspaceScope } from "./WorkspaceScope";
import type { ConnectionLinkMode } from "./CreateLinkModal";
import type { IdentityProviderTargetSummary, OrganizationSummary, SetupLink, SetupStatus, WorkspaceActivity, WorkspaceLink, WorkspaceOrganization, WorkspacePage, WorkspaceRealm } from "./types";
import "./workspace.css";

const sections = ["Links", "Connections", "Activity", "Profiles", "Settings"] as const;
type Section = typeof sections[number];
type LinkFilter = SetupStatus | "OPEN" | "ALL" | "ATTENTION";
const statuses: [LinkFilter, string][] = [["OPEN", "Active"], ["ATTENTION", "Needs attention"], ["ALL", "All statuses"], ["ACTIVE", "Not started"], ["DRAFT_CREATED", "Draft created"], ["TEST_STARTED", "Test started"], ["TEST_SUCCEEDED", "Test succeeded"], ["ACTIVATING", "Activating"], ["ACTIVATED", "Activated"], ["FAILED", "Failed"], ["REVOKED", "Revoked"], ["EXPIRED", "Expired"]];
function organizationsFor(item: WorkspaceLink): OrganizationSummary[] {
  return item.organizations.map(org => ({ id: org.id, name: org.name || org.alias || "Deleted organization", alias: org.alias ?? undefined, domains: [] }));
}
export function FocusedWorkspace({ api, serverBaseUrl, keycloak, onDenied }: {
  api: WorkspaceApi; serverBaseUrl: string; keycloak: Keycloak; onDenied?: () => void;
}) {
  // Mount a fresh workspace for each authenticated API identity.
  return <Workspace key={workspaceKey(api)} api={api} serverBaseUrl={serverBaseUrl} keycloak={keycloak} onDenied={onDenied} />;
}
const scopes = new WeakMap<WorkspaceApi, number>();
let nextScope = 0;
function workspaceKey(api: WorkspaceApi) { if (!scopes.has(api)) scopes.set(api, ++nextScope); return scopes.get(api); }
function Workspace({ api, serverBaseUrl, keycloak, onDenied }: {
  api: WorkspaceApi; serverBaseUrl: string; keycloak: Keycloak; onDenied?: () => void;
}) {
  const [section, setSection] = useState<Section>("Links");
  const [configurationScope, setConfigurationScope] = useState<"INSTANCE" | "REALM">();
  const [realm, setRealm] = useState<WorkspaceRealm>();
  const [organization, setOrganization] = useState<WorkspaceOrganization>();
  const [realmOnly, setRealmOnly] = useState(false);
  const [status, setStatus] = useState<LinkFilter>("OPEN");
  const [outcome, setOutcome] = useState<WorkspaceActivity["outcome"]>();
  const [first, setFirst] = useState(0);
  const [revision, setRevision] = useState(0);
  const [connectionsReset, setConnectionsReset] = useState(0);
  const [selectedId, setSelectedId] = useState<string>();
  const [creating, setCreating] = useState<{ mode: ConnectionLinkMode; realm?: WorkspaceRealm; connection?: IdentityProviderTargetSummary; organization?: OrganizationSummary; organizations?: OrganizationSummary[] }>();
  const [created, setCreated] = useState<{ link: SetupLink; organizations: OrganizationSummary[] }>();
  const createTrigger = useRef<HTMLElement>();
  const openCreation = (trigger: HTMLElement, options: NonNullable<typeof creating>) => {
    createTrigger.current = trigger;
    setCreating(options);
  };
  useEffect(() => {
    if (!creating && !created && createTrigger.current) {
      createTrigger.current.focus();
      createTrigger.current = undefined;
    }
  }, [creating, created]);
  const [revoking, setRevoking] = useState<WorkspaceLink>();
  const withdrawingProvisioning = revoking?.link.status === "ACTIVATED";
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [notice, setNotice] = useState<string>();
  const context = JSON.stringify([realm?.id, organization?.id, realmOnly, status, first]);
  const [result, setResult] = useState<{ api: WorkspaceApi; context: string; page?: WorkspacePage<WorkspaceLink>; error?: string }>();
  const current = result?.api === api && result.context === context ? result : undefined;
  const selected = current?.page?.items.find(item => item.link.id === selectedId);
  const realmApi = useMemo(() => realm ? new AdminApi(serverBaseUrl, realm.name, keycloak) : undefined, [realm, serverBaseUrl, keycloak]);
  const [access, setAccess] = useState<{ api: AdminApi; value?: Awaited<ReturnType<AdminApi["getAccess"]>>; error?: string }>();
  const currentAccess = access?.api === realmApi ? access : undefined;
  const configurationSection = section === "Profiles" || section === "Settings";
  const configurationReady = !configurationSection || configurationScope !== undefined;
  const instanceSection = configurationSection && configurationScope === "INSTANCE";
  const needsRealmAccess = section === "Connections" || (configurationSection && configurationReady && !instanceSection);
  const [instanceAccess, setInstanceAccess] = useState<{ api: WorkspaceApi; allowed: boolean; error?: string }>();
  const currentInstanceAccess = instanceAccess?.api === api ? instanceAccess : undefined;
  const instanceApi = useMemo(() => currentInstanceAccess?.allowed ? api.instanceProfilesApi() : undefined, [api, currentInstanceAccess?.allowed]);
  useEffect(() => {
    if (!configurationSection || currentInstanceAccess) return;
    let active = true;
    api.access().then(value => { if (active) setInstanceAccess({ api, allowed: value.instanceAdmin }); })
      .catch(reason => { if (active) setInstanceAccess({ api, allowed: false, error: safeAdminError(reason, "Could not check instance access.") }); });
    return () => { active = false; };
  }, [api, configurationSection, currentInstanceAccess]);
  useEffect(() => {
    if (configurationSection && !configurationScope && currentInstanceAccess)
      setConfigurationScope(realm || !currentInstanceAccess.allowed ? "REALM" : "INSTANCE");
  }, [configurationSection, configurationScope, currentInstanceAccess, realm]);
  useEffect(() => {
    if (section !== "Links") return;
    let active = true;
    api.links({ realmId: realm?.id, organizationId: organization?.id, realmOnly, status, first, max: 20 }).then(page => {
      if (active) setResult({ api, context, page });
    }).catch(reason => {
      if (!active) return;
      if (reason instanceof AdminApiError && reason.status === 403 && onDenied) onDenied();
      else setResult({ api, context, error: safeAdminError(reason, "Could not load setup links.") });
    });
    return () => { active = false; };
  }, [api, context, realm?.id, organization?.id, realmOnly, status, first, section, onDenied, revision]);
  useEffect(() => {
    if (!realmApi || !needsRealmAccess) return;
    let active = true;
    realmApi.getAccess().then(value => { if (active) setAccess({ api: realmApi, value }); })
      .catch(reason => { if (active) setAccess({ api: realmApi, error: safeAdminError(reason, "Could not load realm access.") }); });
    return () => { active = false; };
  }, [realmApi, needsRealmAccess]);
  const changeRealm = (value: WorkspaceRealm | undefined) => { setRealm(value); setOrganization(undefined); setFirst(0); setSelectedId(undefined); };
  const realmSelector = <WorkspaceDirectoryPicker api={api} kind="realm" value={realm} onSelect={item => changeRealm(item as WorkspaceRealm | undefined)} />;
  const scoped = configurationSection;
  return <>
    <PageSection variant="light" className="sso-focused-heading">
      <div><div className="sso-eyebrow">SSO administration</div><Title headingLevel="h1" size="2xl">{section}</Title>
        <p>{section === "Links" ? "Create and manage customer setup invitations." : section === "Activity" ? "Customer setup progress and failures." : section === "Connections" ? "Existing SSO connections and their organizations." : section === "Profiles" ? "Reusable rules copied into new invitations." : "Instance defaults and settings for each realm."}</p></div>
      {(section === "Links" || section === "Connections") && <Button variant="primary" data-testid="create-link" onClick={event => openCreation(event.currentTarget, { mode: "new", realm })}>Create link</Button>}
    </PageSection>
    <PageSection className="sso-sheet sso-focused-sheet">
      <nav className="sso-focused-nav" aria-label="Setup administration">{sections.map(name => <Button key={name} variant="plain" className={section === name ? "sso-focused-tab-active" : ""} aria-current={section === name ? "page" : undefined} onClick={() => { setSection(name); setSelectedId(undefined); }}>{name}</Button>)}</nav>
      {configurationSection && configurationReady && <fieldset className="sso-configuration-scope">
        <legend>Manage {section.toLowerCase()}<ContextHelp label="configuration scope">Instance profiles and defaults are shared across realms. Realm profiles and settings apply to the chosen realm. Switching scope keeps your selected realm.</ContextHelp></legend>
        <label><input type="radio" name="configuration-scope" checked={instanceSection} disabled={!currentInstanceAccess?.allowed} onChange={() => { if (currentInstanceAccess?.allowed) setConfigurationScope("INSTANCE"); }} /> Instance {section.toLowerCase()}</label>
        <label><input type="radio" name="configuration-scope" checked={!instanceSection} onChange={() => setConfigurationScope("REALM")} /> Realm {section.toLowerCase()}</label>
      </fieldset>}
      {!instanceSection && configurationReady && <>
      <div className="sso-focused-filters">
        {realmSelector}
        {!scoped && <>
          <WorkspaceDirectoryPicker api={api} kind="organization" realmId={realm?.id} value={organization} onSelect={item => {
            const org = item as WorkspaceOrganization | undefined; setOrganization(org); if (org) setRealm(org.realm); setRealmOnly(false); setFirst(0); setSelectedId(undefined);
          }} />
          {section === "Links" ? <label>Status<ContextHelp label="active setup links">Active includes unexpired invitations that have not started or are in progress.</ContextHelp><FormSelect aria-label="Status" value={status} onChange={(_, value) => { setStatus(value as LinkFilter); setFirst(0); setSelectedId(undefined); }}>{statuses.map(([value, label]) => <FormSelectOption key={value} value={value} label={label} />)}</FormSelect></label> : section === "Activity" &&
            <label>Result<FormSelect aria-label="Result" value={outcome ?? ""} onChange={(_, value) => setOutcome(value as WorkspaceActivity["outcome"] || undefined)}>{[["", "All results"], ["SUCCESS", "Succeeded"], ["FAILED", "Failed"], ["DENIED", "Denied"]].map(([value, label]) => <FormSelectOption key={value} value={value} label={label} />)}</FormSelect></label>}
        </>}
      </div>
      {!scoped && <div className="sso-focused-controls"><span>{realm ? <>Realm: {realm.displayName || realm.name}</> : "All accessible realms"}{organization && <span className="sso-filter-organization">Organization: {organization.name || organization.alias || "Deleted organization"}</span>}</span>
        {(section === "Links" || section === "Connections") && <label><input type="checkbox" checked={realmOnly} onChange={event => { setRealmOnly(event.target.checked); setOrganization(undefined); setFirst(0); setSelectedId(undefined); }} /> Realm Connection (no orgs)</label>}
        <Button variant="secondary" onClick={() => setRevision(value => value + 1)}>Refresh</Button><Button variant="link" onClick={() => { changeRealm(undefined); setRealmOnly(false); setStatus("OPEN"); setOutcome(undefined); setConnectionsReset(value => value + 1); }}>Clear filters</Button>
      </div>}
      </>}
      {notice && <Alert variant="danger" isInline title={notice} />}
      {section === "Links" && <div className={`sso-focused-grid${selected ? " sso-focused-split" : ""}`}>
        <section aria-label="Links list">
          {!current && <Spinner size="lg" aria-label="Loading setup links" />}
          {current?.error && <Alert variant="danger" isInline title={current.error} />}
          {current?.page && <>
            {current.page.items.length ? <div className="sso-table-wrap"><table className="pf-v5-c-table sso-focused-table" role="grid" aria-label="Setup links">
              <thead><tr><th>Connection / scope</th>{!selected && <th>Purpose</th>}<th>Progress</th>{!selected && <th>Expires</th>}<th /></tr></thead>
              <tbody>{current.page.items.map(item => <tr key={`${item.realm.id}-${item.link.id}`} className={selected?.link.id === item.link.id ? "sso-focused-selected" : ""}>
                <td><strong>{item.link.targetIdentityProviderAlias || item.link.pendingIdentityProviderAlias || "Pending connection"}</strong>{(item.link.targetIdentityProviderAlias || item.link.pendingIdentityProviderAlias) && <small>Connection alias</small>}<RealmContext realm={item.realm} /><OrganizationScopeSummary organizations={item.organizations} /><small>{item.link.allowedProviderTypes.map(providerTypeLabel).join(" · ")}</small></td>
                {!selected && <td>{item.link.purpose === "MAINTAIN" ? "Update connection" : item.link.purpose === "ROTATE_CREDENTIALS" ? "Update credentials" : item.link.purpose === "PROVISION" ? "Add provisioning" : "New connection"}</td>}
                <td><Label color={linkNeedsAttention(item.link) ? "orange" : statusColor(item.link.status)}>{linkNeedsAttention(item.link) ? "Needs attention" : item.link.status === "ACTIVE" ? "Not started" : statusLabel(item.link.status)}</Label>{item.link.requireTwoSuccessfulTests && <small>Two sign-in tests required</small>}{item.link.lastError && !linkNeedsAttention(item.link) && <small>Last action needs attention</small>}</td>
                {!selected && <td>{formatExpiry(item.link.expiresAt)}</td>}
                <td><Button variant="link" isInline aria-label="View details" onClick={() => setSelectedId(item.link.id)}>View</Button></td>
              </tr>)}</tbody>
            </table></div> : <p className="sso-focused-empty">No matching setup links.</p>}
            <div className="sso-focused-pagination"><span>{current.page.total} {current.page.total === 1 ? "link" : "links"}</span><div><Button variant="secondary" aria-label="Previous links page" isDisabled={first === 0} onClick={() => { setSelectedId(undefined); setFirst(Math.max(0, first - 20)); }}>Previous</Button>{" "}<Button variant="secondary" aria-label="Next links page" isDisabled={first + 20 >= current.page.total} onClick={() => { setSelectedId(undefined); setFirst(first + 20); }}>Next</Button></div></div>
          </>}
        </section>
        {selected && <aside aria-label="Setup progress" className="sso-focused-detail">
          <div className="sso-focused-detail-heading"><Title headingLevel="h2" size="lg">Setup progress</Title><Button variant="plain" aria-label="Close details" onClick={() => setSelectedId(undefined)}>×</Button></div>
          <WorkspaceScope realm={selected.realm} organizations={selected.organizations} />
          <LinkDetail link={selected.link} organizations={organizationsFor(selected)} serverBaseUrl={serverBaseUrl} realm={selected.realm.name} />
          <h3 className="sso-top">Setup activity</h3><ActivityWorkspace key={selected.link.id} api={api} query={{ realmId: selected.realm.id, setupLinkId: selected.link.id }} refreshKey={revision} compact />
          <div className="sso-row sso-top">
            <Button variant="secondary" onClick={event => openCreation(event.currentTarget, { mode: "new", realm: selected.realm })}>Create another link</Button>
            {canWithdrawProvisioning(selected.link)
              ? <Button variant="danger" onClick={() => setRevoking(selected)}>Withdraw provisioning</Button>
              : <Button variant="danger" isDisabled={isTerminal(selected.link.status)} onClick={() => setRevoking(selected)}>Revoke link</Button>}
          </div>
        </aside>}
      </div>}
      {section === "Activity" && <ActivityWorkspace api={api} query={{ realmId: realm?.id, organizationId: organization?.id, outcome }} refreshKey={revision} />}
      {section === "Connections" && <ConnectionsWorkspace key={connectionsReset} api={api} query={{ realmId: realm?.id, organizationId: organization?.id, realmOnly }} serverBaseUrl={serverBaseUrl} keycloak={keycloak} refreshKey={revision} onDenied={onDenied}
        provisioningApi={currentAccess?.value?.provisioningAvailable ? realmApi : undefined}
        onUpdate={(item, trigger) => openCreation(trigger, { mode: "update", realm: item.realm, connection: { ...item.connection, organizationId: item.connection.organizationIds[0] }, organizations: item.organizations.map(org => ({ id: org.id, name: org.name || org.alias || "Deleted organization", alias: org.alias ?? undefined, domains: [] })) })} />}
      {scoped && <>
        {(!currentInstanceAccess || !configurationReady) && <Spinner size="lg" aria-label="Checking instance access" />}
        {currentInstanceAccess?.error && <Alert variant="danger" isInline title={currentInstanceAccess.error} />}
        {instanceSection && instanceApi && (section === "Profiles" ? <ProfileWorkspace api={instanceApi} /> : <InstanceProfileSettings api={instanceApi} />)}
        {configurationReady && !instanceSection && !realm && currentInstanceAccess && <p className="sso-focused-empty">Choose a realm to {section === "Profiles" ? "manage its reusable setup profiles" : "manage its shared settings"}.</p>}
        {configurationReady && !instanceSection && realm && !currentAccess && <Spinner size="lg" aria-label="Loading realm access" />}
        {configurationReady && !instanceSection && currentAccess?.error && <Alert variant="danger" isInline title={currentAccess.error} />}
        {configurationReady && !instanceSection && realmApi && currentAccess?.value && <>
          {!currentAccess.value.platformOwner ? <Alert variant="info" isInline title="Realm owner access is required." /> : section === "Profiles" ? <ProfileWorkspace api={realmApi} /> : <PluginSettingsWorkspace api={realmApi} />}
        </>}
      </>}
    </PageSection>
    {creating && <WorkspaceCreateDialog workspaceApi={api} serverBaseUrl={serverBaseUrl} keycloak={keycloak} initialRealm={creating.realm} mode={creating.mode} connection={creating.connection} organization={creating.organization} initialOrganizations={creating.organizations} onClose={() => setCreating(undefined)} onCreated={(link, organizations) => { setCreating(undefined); setCreated({ link, organizations }); setFirst(0); setRevision(value => value + 1); }} />}
    {created && <CreatedLinkModal link={created.link} organizations={created.organizations} onClose={() => setCreated(undefined)} />}
    {revoking && <Modal title={withdrawingProvisioning ? "Withdraw provisioning?" : "Revoke setup link?"} variant={ModalVariant.small} isOpen onClose={() => { if (!revokeBusy) setRevoking(undefined); }} actions={[
      <Button key="revoke" variant="danger" isLoading={revokeBusy} isDisabled={revokeBusy} onClick={() => {
        setRevokeBusy(true); setNotice(undefined);
        new AdminApi(serverBaseUrl, revoking.realm.name, keycloak).revokeLink(revoking.link.id).then(() => {
          setRevoking(undefined);
          if (!withdrawingProvisioning) setSelectedId(undefined);
          setRevision(value => value + 1);
        }).catch(reason => setNotice(safeAdminError(reason, withdrawingProvisioning ? "Could not withdraw provisioning." : "Could not revoke the setup link.")))
          .finally(() => setRevokeBusy(false));
      }}>{withdrawingProvisioning ? "Withdraw provisioning" : "Revoke"}</Button>,
      <Button key="cancel" variant="link" isDisabled={revokeBusy} onClick={() => setRevoking(undefined)}>Cancel</Button>,
    ]}>{withdrawingProvisioning
      ? "The recipient will lose the option to turn on provisioning with this link. Single sign-on stays active."
      : "This permanently disables the link and removes any unactivated draft connection."}</Modal>}
  </>;
}
