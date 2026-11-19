import { Alert, Button, Label, Spinner, Title } from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { useEffect, useState } from "react";
import { safeAdminError, type AdminApi } from "./api";
import { providerTypeLabel } from "./format";
import { OrganizationSetupHint } from "./OrganizationSetupHint";
import { ContextHelp } from "./ContextHelp";
import { DisableProvisioningButton } from "./DisableProvisioningButton";
import { AddConnectionOrganizationsModal } from "./AddConnectionOrganizationsModal";
import { provisioningConnectionSummary } from "./provisioning";
import type {
  ConnectionSummary,
  IdentityProviderTargetSummary,
  OrganizationSummary,
} from "./types";

const PAGE_SIZE = 20;
export function OrganizationConnectionsWorkspace({
  api,
  organizationsEnabled,
  allowRealmWide,
  canBrowseRealm = allowRealmWide,
  provisioningAvailable = false,
  onNew,
  onUpdate,
}: {
  api: AdminApi;
  organizationsEnabled: boolean;
  allowRealmWide: boolean;
  canBrowseRealm?: boolean;
  provisioningAvailable?: boolean;
  onNew: (organization?: OrganizationSummary) => void;
  onUpdate: (connection: IdentityProviderTargetSummary, organization?: OrganizationSummary) => void;
}) {
  const [selected, setSelected] = useState<OrganizationSummary>();
  const [realmOnly, setRealmOnly] = useState(!organizationsEnabled && canBrowseRealm);
  const [orgAnchors, setOrgAnchors] = useState<string[]>([]);
  const orgPage = orgAnchors.length;
  const after = orgAnchors.at(-1);
  const [connectionPage, setConnectionPage] = useState(0);
  const [orgInput, setOrgInput] = useState("");
  const [orgSearch, setOrgSearch] = useState("");
  const [connectionInput, setConnectionInput] = useState("");
  const [connectionSearch, setConnectionSearch] = useState("");
  const [revision, setRevision] = useState(0);
  const [disabling, setDisabling] = useState(false);
  const [notice, setNotice] = useState("");
  const [adding, setAdding] = useState<{ api: AdminApi; connection: ConnectionSummary }>();
  const orgContext = JSON.stringify([orgPage, orgSearch, revision]);
  const connectionContext = JSON.stringify([
    selected?.id,
    realmOnly,
    connectionPage,
    connectionSearch,
    revision,
  ]);
  const [orgResult, setOrgResult] = useState<{
    api: AdminApi;
    context: string;
    items: OrganizationSummary[];
    error?: string;
  }>();
  const [connectionResult, setConnectionResult] = useState<{
    api: AdminApi;
    context: string;
    items: ConnectionSummary[];
    total: number;
    error?: string;
  }>();
  const browsingConnections = !!selected || realmOnly;
  const currentOrgs =
    orgResult?.api === api && orgResult.context === orgContext ? orgResult : undefined;
  const currentConnections =
    connectionResult?.api === api && connectionResult.context === connectionContext
      ? connectionResult
      : undefined;

  useEffect(() => {
    if (browsingConnections || !organizationsEnabled) return;
    let active = true;
    (after ? api.listOrganizations(0, PAGE_SIZE, orgSearch, after) : api.listOrganizations(0, PAGE_SIZE, orgSearch))
      .then((items) => {
        if (active) setOrgResult({ api, context: orgContext, items });
      })
      .catch((reason) => {
        if (active)
          setOrgResult({
            api,
            context: orgContext,
            items: [],
            error: safeAdminError(reason, "Could not load organizations."),
          });
      });
    return () => {
      active = false;
    };
  }, [api, browsingConnections, organizationsEnabled, after, orgSearch, orgContext]);
  useEffect(() => {
    if (!browsingConnections) return;
    let active = true;
    api
      .listConnections({
        ...(selected ? { organizationId: selected.id } : { realmOnly: true }),
        first: connectionPage * PAGE_SIZE,
        max: PAGE_SIZE,
        search: connectionSearch,
      })
      .then((result) => {
        if (active)
          setConnectionResult({
            api,
            context: connectionContext,
            items: result.items,
            total: result.total,
          });
      })
      .catch((reason) => {
        if (active)
          setConnectionResult({
            api,
            context: connectionContext,
            items: [],
            total: 0,
            error: safeAdminError(reason, "Could not load connections."),
          });
      });
    return () => {
      active = false;
    };
  }, [api, browsingConnections, selected, connectionPage, connectionSearch, connectionContext]);

  const open = (organization?: OrganizationSummary) => {
    setSelected(organization);
    setRealmOnly(!organization);
    setConnectionPage(0);
    setConnectionInput("");
    setConnectionSearch("");
    setNotice("");
  };
  const copyId = async (id: string) => {
    try {
      await navigator.clipboard.writeText(id);
      setNotice("Organization ID copied.");
    } catch {
      setNotice("Select the organization ID to copy it.");
    }
  };
  return (
    <section aria-label="Organizations and connections">
      <div className="sso-section-heading">
        <Title headingLevel="h2">
          {selected?.name ??
            (!organizationsEnabled ? "Connections (no organizations)" : realmOnly ? "Connections without an organization" : "Organizations & connections")}
        </Title>
        <ContextHelp label="organizations and connections">
          A connection is configured once in this realm and can belong to more than one organization.
          Add organizations to reuse a connection. Shared updates require permission for every linked organization. Native membership settings remain managed in Keycloak.
        </ContextHelp>
      </div>
      {browsingConnections ? (
        <>
          {organizationsEnabled && (
            <Button
              variant="secondary"
              className="sso-top"
              onClick={() => {
                setSelected(undefined);
                setRealmOnly(false);
                setNotice("");
              }}
            >
              Back to organizations
            </Button>
          )}
          {selected && (
            <p>
              Organization ID: <code style={{ userSelect: "all" }}>{selected.id}</code>{" "}
              <Button variant="link" onClick={() => void copyId(selected.id)}>
                Copy ID
              </Button>
            </p>
          )}
        </>
      ) : (
        <p>Choose an organization to view its SSO connections.</p>
      )}
      <div className="sso-actions sso-top sso-bottom-lg">
        {(organizationsEnabled || allowRealmWide) && (!realmOnly || allowRealmWide) && (
          <Button variant="primary" data-testid="create-link" onClick={() => onNew(selected)}>
            Create setup link
          </Button>
        )}{" "}
        {!browsingConnections && organizationsEnabled && canBrowseRealm && (
          <Button variant="secondary" onClick={() => open()}>
            Connections without an organization
          </Button>
        )}{" "}
        <Button variant="link" onClick={() => setRevision((value) => value + 1)}>
          Refresh
        </Button>
      </div>
      {notice && <p role="status">{notice}</p>}
      {!organizationsEnabled && !canBrowseRealm ? (
        <OrganizationSetupHint />
      ) : browsingConnections ? (
        <>
          <form
            className="sso-actions sso-bottom"
            onSubmit={(event) => {
              event.preventDefault();
              setConnectionPage(0);
              setConnectionSearch(connectionInput.trim());
            }}
          >
            <input
              className="sso-input"
              aria-label="Search connections"
              placeholder="Connection name or alias"
              value={connectionInput}
              onChange={(event) => setConnectionInput(event.target.value)}
            />
            <Button type="submit" variant="secondary" aria-label="Search connections">
              Search
            </Button>
          </form>
          {!currentConnections ? (
            <Spinner aria-label="Loading connections" />
          ) : currentConnections.error ? (
            <Alert variant="danger" isInline title={currentConnections.error} />
          ) : (
            <>
              {currentConnections.items.length ? (
                <div className="sso-table-wrap" role="region" aria-label="SSO connections table" tabIndex={0}>
                <Table aria-label="Existing SSO connections" variant="compact">
                  <Thead>
                    <Tr>
                      <Th>Connection</Th>
                      <Th>Protocol</Th>
                      <Th>Organizations</Th>
                      <Td />
                    </Tr>
                  </Thead>
                  <Tbody>
                    {currentConnections.items.map((connection) => {
                      const provisioning = provisioningConnectionSummary(connection);
                      return <Tr key={connection.id}>
                        <Td dataLabel="Connection">
                          <strong>{connection.displayName || connection.alias}</strong>
                          <ContextHelp label={`connection identifiers for ${connection.displayName || connection.alias}`}>
                            Alias: {connection.alias}. ID: {connection.id}.
                          </ContextHelp>
                          {!connection.enabled && <Label>Disabled</Label>}
                        </Td>
                        <Td dataLabel="Protocol">{providerTypeLabel(connection.providerType)}</Td>
                        <Td dataLabel="Organizations">
                          {connection.shared && <Label>Shared connection</Label>}
                          <div>
                            {connection.organizationIds.length
                              ? connection.organizationIds.map((id) => {
                                  const organization = id === selected?.id ? selected
                                    : currentOrgs?.items.find(item => item.id === id);
                                  return <div key={id}>
                                    {organization ? `${organization.name} · ${id}` : id}
                                  </div>;
                                })
                              : "No organization"}
                          </div>
                        </Td>
                        <Td dataLabel="Actions">
                          {connection.updateAllowed ? (
                            <Button
                              variant="secondary"
                              aria-label={`Create link to update ${connection.displayName || connection.alias}`}
                              data-testid={`update-connection-${connection.id}`}
                              onClick={() =>
                                onUpdate(
                                  {
                                    id: connection.id,
                                    alias: connection.alias,
                                    displayName: connection.displayName,
                                    providerType: connection.providerType,
                                    organizationId: connection.organizationIds[0],
                                    organizationIds: connection.organizationIds,
                                  },
                                  selected,
                                )
                              }
                            >
                              Create update link
                            </Button>
                          ) : (
                            <span className="sso-field-hint">Manage in Keycloak<ContextHelp label={`update permission for ${connection.displayName || connection.alias}`}>{connection.shared ? "Updates affect multiple organizations. You need permission for every association to issue an update link." : "This connection cannot be updated with a setup link."}</ContextHelp></span>
                          )}
                          {organizationsEnabled && connection.linkOrganizationsAllowed && <Button variant="secondary" className="sso-top" aria-label={`Add organizations to ${connection.displayName || connection.alias}`} onClick={() => setAdding({ api, connection })}>Add organizations</Button>}
                          {provisioning && <div className="sso-top">
                            <small>{provisioning.status}</small>
                            {provisioningAvailable && provisioning.disableAction && <DisableProvisioningButton key={connection.provisioningConnectionId}
                              connection={connection} organizations={connection.organizationIds.map(id =>
                                id === selected?.id ? selected.name : currentOrgs?.items.find(org => org.id === id)?.name || id)}
                              action={provisioning.disableAction} busy={disabling} onDisable={() => {
                              setDisabling(true);
                              api.disableProvisioning(connection.id, connection.provisioningConnectionId)
                                .then(() => setNotice("Provisioning disabled."))
                                .catch(reason => setNotice(safeAdminError(reason, "Provisioning cleanup could not finish. Review its current status and retry.")))
                                .finally(() => {
                                  setConnectionResult(previous => previous?.api === api && previous.context === connectionContext ? undefined : previous);
                                  setRevision(value => value + 1);
                                  setDisabling(false);
                                });
                            }} />}
                          </div>}
                        </Td>
                      </Tr>;
                    })}
                  </Tbody>
                </Table>
                </div>
              ) : (
                <p>No connections found.</p>
              )}
              <p>
                {currentConnections.total}{" "}
                {currentConnections.total === 1 ? "connection" : "connections"}
              </p>
              <Button
                variant="secondary"
                isDisabled={connectionPage === 0}
                aria-label="Previous connections"
                onClick={() => setConnectionPage((value) => value - 1)}
              >
                Previous
              </Button>{" "}
              <Button
                variant="secondary"
                isDisabled={(connectionPage + 1) * PAGE_SIZE >= currentConnections.total}
                aria-label="Next connections"
                onClick={() => setConnectionPage((value) => value + 1)}
              >
                Next
              </Button>
            </>
          )}
        </>
      ) : (
        <>
          <form
            className="sso-actions sso-bottom"
            onSubmit={(event) => {
              event.preventDefault();
              setOrgAnchors([]);
              setOrgSearch(orgInput.trim());
            }}
          >
            <input
              className="sso-input"
              aria-label="Search organizations"
              placeholder="Organization name or alias"
              value={orgInput}
              onChange={(event) => setOrgInput(event.target.value)}
            />
            <Button type="submit" variant="secondary" aria-label="Search organizations">
              Search
            </Button>
          </form>
          {!currentOrgs ? (
            <Spinner aria-label="Loading organizations" />
          ) : currentOrgs.error ? (
            <Alert variant="danger" isInline title={currentOrgs.error} />
          ) : (
            <>
              {currentOrgs.items.length ? (
                <div className="sso-table-wrap" role="region" aria-label="Organizations table" tabIndex={0}>
                <Table aria-label="Organizations" variant="compact">
                  <Thead>
                    <Tr>
                      <Th>Organization</Th>
                      <Th>Organization ID</Th>
                      <Td />
                    </Tr>
                  </Thead>
                  <Tbody>
                    {currentOrgs.items.map((organization) => (
                      <Tr key={organization.id}>
                        <Td dataLabel="Organization">
                          {organization.name}
                          {organization.alias && (
                            <div className="sso-field-hint">{organization.alias}</div>
                          )}
                        </Td>
                        <Td dataLabel="Organization ID">
                          <code style={{ userSelect: "all" }}>{organization.id}</code>
                        </Td>
                        <Td dataLabel="Actions">
                          <Button
                            variant="secondary"
                            aria-label={`View connections for ${organization.name}`}
                            onClick={() => open(organization)}
                          >
                            View connections
                          </Button>
                        </Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
                </div>
              ) : (
                <p>No organizations found.</p>
              )}
              <Button
                variant="secondary"
                isDisabled={orgPage === 0}
                aria-label="Previous organizations"
                onClick={() => setOrgAnchors(value => value.slice(0, -1))}
              >
                Previous
              </Button>{" "}
              <Button
                variant="secondary"
                isDisabled={currentOrgs.items.length < PAGE_SIZE}
                aria-label="Next organizations"
                onClick={() => setOrgAnchors(value => [...value, currentOrgs.items[currentOrgs.items.length - 1].id])}
              >
                Next
              </Button>
            </>
          )}
        </>
      )}
      {adding?.api === api && <AddConnectionOrganizationsModal api={api} connection={adding.connection} onClose={() => setAdding(undefined)} onAdded={() => { setAdding(undefined); setNotice("Organizations added."); setRevision(value => value + 1); }} />}
    </section>
  );
}
