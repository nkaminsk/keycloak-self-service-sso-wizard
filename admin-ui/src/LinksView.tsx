import {
  Alert,
  Bullseye,
  Breadcrumb,
  BreadcrumbItem,
  Button,
  Drawer,
  DrawerActions,
  DrawerCloseButton,
  DrawerContent,
  DrawerContentBody,
  DrawerHead,
  DrawerPanelContent,
  EmptyState,
  EmptyStateBody,
  FormSelect,
  FormSelectOption,
  FormGroup,
  Label,
  Modal,
  ModalVariant,
  PageSection,
  Pagination,
  Spinner,
  Title,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
} from "@patternfly/react-core";
import { ActionsColumn, Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { useCallback, useEffect, useRef, useState } from "react";
import { AdminApi, AdminApiError, safeAdminError } from "./api";
import { CreateLinkModal, type ConnectionLinkMode } from "./CreateLinkModal";
import { CreatedLinkModal } from "./CreatedLinkModal";
import {
  canWithdrawProvisioning,
  formatExpiry,
  formatTimestamp,
  isTerminal,
  providerTypeLabel,
  statusColor,
  statusLabel,
  linkScopeLabel,
} from "./format";
import { LinkDetail } from "./LinkDetail";
import { OrganizationSelect } from "./OrganizationPicker";
import { PluginSettingsWorkspace } from "./PluginSettingsWorkspace";
import { ProfileWorkspace } from "./ProfileWorkspace";
import { OrganizationWorkspace } from "./OrganizationWorkspace";
import { OrganizationSetupHint } from "./OrganizationSetupHint";
import { ContextHelp } from "./ContextHelp";
import { OrganizationConnectionsWorkspace } from "./OrganizationConnectionsWorkspace";
import type { LinkLocation } from "./RealmList";
import type {
  IdentityProviderTargetSummary,
  OrganizationSummary,
  SetupLink,
  SetupStatus,
} from "./types";

type LinkStatusFilter = SetupStatus | "ALL" | "OPEN";

const STATUS_FILTERS: { value: LinkStatusFilter; label: string }[] = [
  { value: "OPEN", label: "Active" },
  { value: "ALL", label: "All statuses" },
  { value: "ACTIVE", label: "Not started" },
  { value: "DRAFT_CREATED", label: "Draft created" },
  { value: "TEST_STARTED", label: "Test started" },
  { value: "TEST_SUCCEEDED", label: "Test succeeded" },
  { value: "ACTIVATING", label: "Activating" },
  { value: "ACTIVATED", label: "Activated" },
  { value: "REVOKED", label: "Revoked" },
  { value: "EXPIRED", label: "Expired" },
  { value: "FAILED", label: "Failed" },
];

/**
 * Mount one realm at a time so switching realms discards the previous workspace state.
 */
export function LinksView(props: {
  api: AdminApi;
  serverBaseUrl: string;
  realm: string;
  onBack?: () => void;
  initialSection?: "connections" | "links";
  initialStatus?: LinkStatusFilter;
  initialLink?: LinkLocation;
}) {
  return <RealmLinksView key={props.realm} {...props} />;
}
function RealmLinksView({
  api,
  serverBaseUrl,
  realm,
  onBack,
  initialSection = "connections",
  initialStatus = "ALL",
  initialLink,
}: {
  api: AdminApi;
  serverBaseUrl: string;
  realm: string;
  onBack?: () => void;
  initialSection?: "connections" | "links";
  initialStatus?: LinkStatusFilter;
  initialLink?: LinkLocation;
}) {
  const [loading, setLoading] = useState(true);
  const [links, setLinks] = useState<SetupLink[]>([]);
  const [organizations, setOrganizations] = useState<OrganizationSummary[]>([]);
  const [loadError, setLoadError] = useState<string>();
  const [statusFilter, setStatusFilter] = useState<LinkStatusFilter>(initialStatus);
  const [page, setPage] = useState(initialLink ? Math.floor(initialLink.first / initialLink.max) + 1 : 1);
  const [perPage, setPerPage] = useState(initialLink?.max ?? 50);
  const [total, setTotal] = useState(0);

  const [selectedId, setSelectedId] = useState<string | undefined>(initialLink?.id);
  const requestVersion = useRef(0);
  const [refreshing, setRefreshing] = useState(false);
  const [creating, setCreating] = useState<ConnectionLinkMode>();
  const [updateConnection, setUpdateConnection] = useState<IdentityProviderTargetSummary>();
  const [scopeFilter, setScopeFilter] = useState("ALL");
  const [historyConnection, setHistoryConnection] = useState<IdentityProviderTargetSummary>();
  const historyContext = JSON.stringify([scopeFilter, historyConnection?.id, statusFilter]);
  const [loadedContext, setLoadedContext] = useState<{ api: AdminApi; query: string }>();
  const isHistoryCurrent = loadedContext?.api === api && loadedContext.query === historyContext;
  const selected = isHistoryCurrent ? links.find((link) => link.id === selectedId) : undefined;
  const [created, setCreated] = useState<SetupLink>();
  const [revoking, setRevoking] = useState<SetupLink>();
  const withdrawingProvisioning = revoking?.status === "ACTIVATED";
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [section, setSection] = useState<"connections" | "links" | "profiles">(initialSection);
  const [setupSection, setSetupSection] = useState<"profiles" | "settings" | "organizations">(
    "profiles",
  );
  const [creationScope, setCreationScope] = useState<string>();
  const [creationOrganizations, setCreationOrganizations] = useState<OrganizationSummary[]>([]);
  const creationRequest = useRef(0);
  const [creationGeneration, setCreationGeneration] = useState(0);

  const [access, setAccess] = useState<{
    api: AdminApi;
    platformOwner: boolean;
    realmWideAllowed: boolean;
    organizationsEnabled: boolean;
    provisioningAvailable?: boolean;
  }>();
  const platformOwner = access?.api === api && access.platformOwner;
  const realmWideAllowed = Boolean(platformOwner && access?.realmWideAllowed);
  const organizationsEnabled = access?.api === api && access.organizationsEnabled;
  const previousApi = useRef(api);
  useEffect(() => {
    setCreating(undefined);
    setCreated(undefined);
    setRevoking(undefined);
    setUpdateConnection(undefined);
    setOrganizations([]);
    setScopeFilter("ALL");
    setHistoryConnection(undefined);
    if (previousApi.current !== api) {
      setPage(1);
      setSelectedId(undefined);
      previousApi.current = api;
    }
    const request = creationRequest;
    return () => {
      request.current++;
    };
  }, [api]);
  useEffect(() => {
    let current = true;
    void api
      .getAccess()
      .then((result) => {
        if (current) setAccess({ api, ...result });
      })
      .catch(() => {
        if (current)
          setAccess({
            api,
            platformOwner: false,
            realmWideAllowed: false,
            organizationsEnabled: false,
          });
      });
    return () => {
      current = false;
    };
  }, [api]);

  const refresh = useCallback(async () => {
    const version = ++requestVersion.current;
    const isCurrent = () => version === requestVersion.current;
    setLoadError(undefined);
    setRefreshing(true);
    try {
      const filters =
        scopeFilter === "ALL" && !historyConnection && statusFilter !== "OPEN"
          ? undefined
          : {
              ...(statusFilter === "OPEN" ? { activeOnly: true } : {}),
              ...(scopeFilter === "__unscoped__"
                ? { realmOnly: true }
                : scopeFilter !== "ALL"
                  ? { organizationId: scopeFilter }
                  : {}),
              ...(historyConnection ? { connectionId: historyConnection.id } : {}),
            };
      const status = statusFilter === "ALL" || statusFilter === "OPEN" ? undefined : statusFilter;
      const [fetchedPage, fetchedOrgs] = await Promise.all([
        filters
          ? api.listLinks((page - 1) * perPage, perPage, status, filters)
          : api.listLinks((page - 1) * perPage, perPage, status),
        api.listOrganizations(0, 20),
      ]);
      if (!isCurrent()) return;
      setLinks(fetchedPage.items);
      setTotal(fetchedPage.total);
      setLoadedContext({ api, query: historyContext });
      setOrganizations((previous) => [
        ...fetchedOrgs,
        ...previous.filter((org) => org.id === scopeFilter && !fetchedOrgs.some((item) => item.id === org.id)),
      ]);
      setSelectedId((id) => (fetchedPage.items.some((item) => item.id === id) ? id : undefined));
    } catch (e) {
      if (!isCurrent()) return;
      setLinks([]);
      setTotal(0);
      setSelectedId(undefined);
      setLoadedContext({ api, query: historyContext });
      setLoadError(
        e instanceof AdminApiError && e.status === 403
          ? `You don't have permission to view setup links in this realm.${e.correlationId ? ` Support code: ${e.correlationId}` : ""}`
          : safeAdminError(e, "Could not load setup links."),
      );
    } finally {
      if (isCurrent()) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [api, page, perPage, statusFilter, scopeFilter, historyConnection, historyContext]);

  const invalidateRequests = useCallback(() => {
    requestVersion.current++;
  }, []);
  useEffect(() => {
    if (section === "links") void refresh();
    return invalidateRequests;
  }, [refresh, invalidateRequests, section]);

  const openCreation = (
    mode: ConnectionLinkMode,
    connection?: IdentityProviderTargetSummary,
    organization?: OrganizationSummary,
  ) => {
    const version = ++creationRequest.current;
    const choices = organization
      ? [organization, ...organizations.filter((org) => org.id !== organization.id).slice(0, 20)]
      : organizations;
    setCreationOrganizations(choices);
    setCreationScope(
      connection
        ? (organization?.id ?? connection.organizationId ?? connection.organizationIds?.[0] ?? "__unscoped__")
        : (organization?.id ??
            (section === "links" && scopeFilter !== "ALL" ? scopeFilter : undefined)),
    );
    setUpdateConnection(connection);
    setCreating(mode);
    setCreationGeneration(version);
  };
  const navigate = (next: typeof section) => {
    creationRequest.current++;
    setSection(next);
  };

  const onCreated = (link: SetupLink) => {
    setStatusFilter("ALL");
    setSelectedId(undefined);
    setScopeFilter(link.organizationId ?? link.organizationIds?.[0] ?? "__unscoped__");
    const updating = link.purpose === "ROTATE_CREDENTIALS" || link.purpose === "MAINTAIN";
    setHistoryConnection(
      updating
        ? link.connectionId
          ? {
              id: link.connectionId,
              alias: link.targetIdentityProviderAlias ?? "Existing connection",
              providerType: link.allowedProviderTypes?.[0] ?? "",
              organizationId: link.organizationId,
            }
          : updateConnection
        : undefined,
    );
    setSection("links");
    setCreating(undefined);
    setCreated(link);
    if (page === 1) void refresh();
    else setPage(1);
  };

  const doRevoke = async () => {
    if (!revoking) return;
    setRevokeBusy(true);
    try {
      await api.revokeLink(revoking.id);
      setRevoking(undefined);
      if (!withdrawingProvisioning && selected?.id === revoking.id) setSelectedId(undefined);
      await refresh();
    } catch (e) {
      setLoadError(safeAdminError(e, withdrawingProvisioning ? "Could not withdraw provisioning." : "Could not revoke the link."));
    } finally {
      setRevokeBusy(false);
    }
  };

  const panelContent = selected ? (
    <DrawerPanelContent widths={{ default: "width_50" }}>
      <DrawerHead>
        <Title headingLevel="h2" size="lg">
          Setup link details
        </Title>
        <DrawerActions>
          <DrawerCloseButton onClick={() => setSelectedId(undefined)} />
        </DrawerActions>
      </DrawerHead>
      <PageSection>
        <LinkDetail link={selected} organizations={organizations} serverBaseUrl={serverBaseUrl} realm={realm} />
        {canWithdrawProvisioning(selected) && <Button className="sso-top" variant="danger" onClick={() => setRevoking(selected)}>Withdraw provisioning</Button>}
      </PageSection>
    </DrawerPanelContent>
  ) : undefined;

  return (
    <>
      <PageSection variant="light" className="sso-page-heading">
        <div>
          {onBack && (
            <div className="sso-row sso-bottom">
              <Button variant="secondary" onClick={onBack}>
                All realms
              </Button>
              <Breadcrumb>
                <BreadcrumbItem
                  to="#"
                  onClick={(e) => {
                    e.preventDefault();
                    onBack();
                  }}
                >
                  Setup links
                </BreadcrumbItem>
                <BreadcrumbItem isActive>{realm}</BreadcrumbItem>
              </Breadcrumb>
            </div>
          )}
          <div className="sso-eyebrow">SSO administration</div>
          <Title headingLevel="h1" size="2xl">
            SSO connection setup
          </Title>
          <p>
            Share a temporary link so a customer administrator can set up or update an SSO
            connection.
          </p>
          {section === "links" && (
            <p className="sso-field-hint">
              {scopeFilter === "ALL"
                ? "All setup links you can manage"
                : scopeFilter === "__unscoped__"
                  ? "Links for connections without an organization"
                  : `Organization: ${organizations.find((org) => org.id === scopeFilter)?.name ?? "Selected organization"}`}
              {historyConnection && section === "links"
                ? ` → Connection: ${historyConnection.displayName || historyConnection.alias}`
                : ""}
            </p>
          )}
        </div>
        <span className="sso-scope">Realm: {realm}</span>
      </PageSection>
      <PageSection className="sso-sheet">
        <nav aria-label="Setup administration" className="sso-admin-nav">
          <Button
            variant={section === "connections" ? "primary" : "secondary"}
            onClick={() => navigate("connections")}
          >
            Organizations & connections
          </Button>{" "}
          <Button
            variant={section === "links" ? "primary" : "secondary"}
            onClick={() => navigate("links")}
          >
            Setup links
          </Button>{" "}
          {platformOwner && (
            <Button
              variant={section === "profiles" ? "primary" : "secondary"}
              onClick={() => navigate("profiles")}
            >
              Profiles & settings
            </Button>
          )}
        </nav>
        {section === "links" && access?.api === api && (
          <FormGroup
            label="Filter links by organization"
            fieldId="browsing-scope"
            className="sso-bottom-lg"
          >
            <OrganizationSelect
              api={organizationsEnabled ? api : undefined}
              organizations={organizations}
              selectProps={{ id: "browsing-scope" }}
              label="Filter links by organization"
              value={scopeFilter}
              onChange={(value, organization) => {
                if (organization) setOrganizations((previous) => [organization, ...previous.filter((org) => org.id !== organization.id).slice(0, 20)]);
                setScopeFilter(value);
                setHistoryConnection(undefined);
                setPage(1);
                setSelectedId(undefined);
              }}
              fixedOptions={[
                { value: "ALL", label: "All organizations and realm links" },
                ...(platformOwner ? [{ value: "__unscoped__", label: "Realm Connection (no orgs)" }] : []),
              ]}
            />
          </FormGroup>
        )}
        {section === "connections" ? (
          access?.api !== api ? (
            <Spinner aria-label="Loading connection access" />
          ) : (
            <OrganizationConnectionsWorkspace
              api={api}
              organizationsEnabled={!!organizationsEnabled}
              allowRealmWide={realmWideAllowed}
              canBrowseRealm={!!platformOwner}
              provisioningAvailable={Boolean(access.provisioningAvailable)}
              onNew={(organization) => void openCreation("new", undefined, organization)}
              onUpdate={(connection, organization) =>
                void openCreation("update", connection, organization)
              }
            />
          )
        ) : section === "profiles" && platformOwner ? (
          <>
            <nav className="sso-actions sso-bottom-lg" aria-label="Profiles and settings">
              <Button
                variant={setupSection === "profiles" ? "primary" : "secondary"}
                onClick={() => setSetupSection("profiles")}
              >
                Profiles
              </Button>{" "}
              <Button
                variant={setupSection === "settings" ? "primary" : "secondary"}
                onClick={() => setSetupSection("settings")}
              >
                Realm settings
              </Button>{" "}
              <Button
                variant={setupSection === "organizations" ? "primary" : "secondary"}
                onClick={() => setSetupSection("organizations")}
              >
                Notification history
              </Button>
            </nav>
            {setupSection === "profiles" ? (
              <ProfileWorkspace api={api} />
            ) : setupSection === "settings" ? (
              <PluginSettingsWorkspace api={api} />
            ) : (
              <OrganizationWorkspace api={api} organizationsEnabled={Boolean(organizationsEnabled)} />
            )}
          </>
        ) : loading || !isHistoryCurrent ? (
          <Bullseye className="sso-state" role="status">
            <div className="sso-loading">
              <Spinner size="lg" aria-label="Loading setup links" />
              <p>Loading setup links…</p>
            </div>
          </Bullseye>
        ) : (
          <Drawer isExpanded={!!selected} onExpand={() => undefined}>
            <DrawerContent panelContent={panelContent}>
              <DrawerContentBody>
                {loadError && (
                  <Alert
                    role="alert"
                    aria-live="assertive"
                    variant="danger"
                    isInline
                    title={loadError}
                    className="pf-v5-u-mb-md"
                  />
                )}
                {historyConnection && (
                  <div>
                    <p>Connection: {historyConnection.displayName || historyConnection.alias}</p>
                    <Button
                      variant="link"
                      onClick={() => {
                        setHistoryConnection(undefined);
                        setPage(1);
                        setSelectedId(undefined);
                      }}
                    >
                      Show all setup links
                    </Button>
                  </div>
                )}
                <Toolbar>
                  <ToolbarContent>
                    <ToolbarItem>
                      <Button
                        variant="primary"
                        onClick={() => void openCreation("new")}
                        isDisabled={!realmWideAllowed && !organizationsEnabled}
                        data-testid="create-link"
                      >
                        Create setup link
                      </Button>
                    </ToolbarItem>
                    <ToolbarItem>
                      <FormSelect
                        value={statusFilter}
                        onChange={(_e, value) => {
                          setStatusFilter(value as LinkStatusFilter);
                          setPage(1);
                        }}
                        aria-label="Filter by status"
                        style={{ width: "12rem" }}
                      >
                        {STATUS_FILTERS.map((f) => (
                          <FormSelectOption key={f.value} value={f.value} label={f.label} />
                        ))}
                      </FormSelect>
                    </ToolbarItem>
                    <ToolbarItem>
                      <Button variant="link" onClick={() => void refresh()}>
                        Refresh
                      </Button>
                    </ToolbarItem>
                    <ToolbarItem align={{ default: "alignRight" }}>
                      <Pagination
                        itemCount={total}
                        page={page}
                        perPage={perPage}
                        onSetPage={(_event, nextPage) => setPage(nextPage)}
                        onPerPageSelect={(_event, nextPerPage, nextPage) => {
                          setPerPage(nextPerPage);
                          setPage(nextPage);
                        }}
                        isCompact
                      />
                    </ToolbarItem>
                  </ToolbarContent>
                </Toolbar>

                <div
                  className="sso-result-count"
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  {refreshing
                    ? "Refreshing setup links…"
                    : `${total} setup ${total === 1 ? "link" : "links"} found.`}
                </div>
                {!loadError && organizations.length === 0 && !realmWideAllowed && (
                  <OrganizationSetupHint />
                )}
                {links.length === 0 ? (
                  <EmptyState>
                    <Title headingLevel="h2" size="lg">
                      No setup links
                    </Title>
                    <EmptyStateBody>
                      {statusFilter === "ALL"
                        ? realmWideAllowed
                          ? "Create a link for a new SSO connection."
                          : organizations.length
                            ? "Create a setup link for a customer organization."
                            : "Ask the realm owner for organization access."
                        : "No links match the selected status."}
                      {!realmWideAllowed && organizations.length === 0 && (
                        <ContextHelp label="realm-level setup access">
                          Realm-level setup requires native realm ownership and deployment permission.
                        </ContextHelp>
                      )}
                    </EmptyStateBody>
                  </EmptyState>
                ) : (
                  <div
                    className="sso-table-wrap"
                    role="region"
                    aria-label="Setup links table"
                    tabIndex={0}
                  >
                    <Table aria-label="Setup links" variant="compact">
                      <Thead>
                        <Tr>
                          <Th>Status</Th>
                          <Th>Task</Th>
                          <Th>Connection</Th>
                          <Th>Scope</Th>
                          <Th>Protocols</Th>
                          <Th>Created by</Th>
                          <Th>Created</Th>
                          <Th>Expires</Th>
                          <Td />
                        </Tr>
                      </Thead>
                      <Tbody>
                        {links.map((link) => (
                          <Tr
                            key={link.id}
                            isSelectable
                            isRowSelected={selected?.id === link.id}
                            onRowClick={() => setSelectedId(link.id)}
                          >
                            <Td dataLabel="Status">
                              <Label color={statusColor(link.status)}>
                                {statusLabel(link.status)}
                              </Label>
                            </Td>
                            <Td dataLabel="Task">
                              {link.purpose === "PROVISION"
                                ? "Add provisioning"
                                : link.purpose === "MAINTAIN" || link.purpose === "ROTATE_CREDENTIALS"
                                  ? "Update connection"
                                  : "New connection"}
                              {link.purpose === "MAINTAIN" ||
                              link.purpose === "ROTATE_CREDENTIALS" ? (
                                <div className="pf-v5-u-mt-xs">
                                  <Label isCompact>
                                    {link.purpose === "ROTATE_CREDENTIALS"
                                      ? "Credential only"
                                      : "Allowed by profile"}
                                  </Label>
                                </div>
                              ) : null}
                              {link.requireTwoSuccessfulTests && (
                                <div className="pf-v5-u-mt-xs">
                                  <Label isCompact>Two tests required</Label>
                                </div>
                              )}
                            </Td>
                            <Td dataLabel="Connection">
                              {link.targetIdentityProviderAlias ||
                                (link.pendingIdentityProviderAlias
                                  ? link.status === "ACTIVATED"
                                    ? link.pendingIdentityProviderAlias
                                    : `Draft: ${link.pendingIdentityProviderAlias}`
                                  : "Pending setup")}
                            </Td>
                            <Td dataLabel="Scope">
                              {linkScopeLabel(link, organizations)}
                            </Td>
                            <Td dataLabel="Protocols">
                              {link.allowedProviderTypes.map(providerTypeLabel).join(", ")}
                            </Td>
                            <Td dataLabel="Created by">{link.createdByUsername ?? "—"}</Td>
                            <Td dataLabel="Created">{formatTimestamp(link.createdAt)}</Td>
                            <Td dataLabel="Expires">
                              {isTerminal(link.status)
                                ? formatTimestamp(link.expiresAt)
                                : formatExpiry(link.expiresAt)}
                            </Td>
                            <Td isActionCell onClick={(event) => event.stopPropagation()}>
                              <ActionsColumn
                                items={[
                                  {
                                    title: "View details",
                                    onClick: () => setSelectedId(link.id),
                                  },
                                  {
                                    title: canWithdrawProvisioning(link) ? "Withdraw provisioning" : "Revoke",
                                    isDisabled: isTerminal(link.status) && !canWithdrawProvisioning(link),
                                    onClick: () => setRevoking(link),
                                  },
                                ]}
                              />
                            </Td>
                          </Tr>
                        ))}
                      </Tbody>
                    </Table>
                  </div>
                )}
              </DrawerContentBody>
            </DrawerContent>
          </Drawer>
        )}
      </PageSection>

      {creating && access?.api === api && (
        <CreateLinkModal
          key={`${creating}-${updateConnection?.id ?? ""}`}
          mode={creating}
          connection={updateConnection}
          initialScope={creationScope}
          api={api}
          organizations={organizationsEnabled ? creationOrganizations : []}
          organizationsEnabled={!!organizationsEnabled}
          allowRealmWide={realmWideAllowed}
          provisioningAvailable={Boolean(access.provisioningAvailable)}
          onCreated={(link) => {
            if (creationGeneration === creationRequest.current) onCreated(link);
          }}
          onClose={() => {
            creationRequest.current++;
            setCreating(undefined);
          }}
        />
      )}

      {created && access?.api === api && (
        <CreatedLinkModal link={created} organizations={organizations} onClose={() => setCreated(undefined)} />
      )}

      {revoking && access?.api === api && (
        <Modal
          variant={ModalVariant.small}
          title={withdrawingProvisioning ? "Withdraw provisioning?" : "Revoke setup link?"}
          isOpen
          onClose={() => { if (!revokeBusy) setRevoking(undefined); }}
          actions={[
            <Button
              key="revoke"
              variant="danger"
              onClick={doRevoke}
              isLoading={revokeBusy}
              isDisabled={revokeBusy}
            >
              {withdrawingProvisioning ? "Withdraw provisioning" : "Revoke"}
            </Button>,
            <Button
              key="cancel"
              variant="link"
              onClick={() => setRevoking(undefined)}
              isDisabled={revokeBusy}
            >
              Cancel
            </Button>,
          ]}
        >
          <p className="pf-v5-u-mb-md">
            <strong>{linkScopeLabel(revoking, organizations)}</strong>
          </p>
          {withdrawingProvisioning
            ? "The recipient will lose the option to turn on provisioning with this link. Single sign-on stays active."
            : "This permanently disables the link and removes any unactivated draft connection. Active connections are unchanged."}
        </Modal>
      )}
    </>
  );
}
