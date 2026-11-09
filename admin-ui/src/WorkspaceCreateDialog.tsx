import { Alert, Button, Modal, ModalVariant, Spinner } from "@patternfly/react-core";
import type Keycloak from "keycloak-js";
import { useEffect, useMemo, useState } from "react";
import { AdminApi, safeAdminError, type WorkspaceApi } from "./api";
import { CreateLinkModal, type ConnectionLinkMode } from "./CreateLinkModal";
import { WorkspaceDirectoryPicker } from "./WorkspaceDirectoryPicker";
import type { IdentityProviderTargetSummary, OrganizationSummary, SetupLink, WorkspaceRealm } from "./types";

export function WorkspaceCreateDialog({ workspaceApi, serverBaseUrl, keycloak, initialRealm, mode = "new", connection, organization, initialOrganizations, onClose, onCreated }: {
  workspaceApi: WorkspaceApi; serverBaseUrl: string; keycloak: Keycloak; initialRealm?: WorkspaceRealm;
  mode?: ConnectionLinkMode; connection?: IdentityProviderTargetSummary; organization?: OrganizationSummary;
  initialOrganizations?: OrganizationSummary[];
  onClose: () => void; onCreated: (link: SetupLink, organizations: OrganizationSummary[]) => void;
}) {
  const [realm, setRealm] = useState(initialRealm);
  const api = useMemo(() => realm ? new AdminApi(serverBaseUrl, realm.name, keycloak) : undefined, [serverBaseUrl, realm, keycloak]);
  const [result, setResult] = useState<{ api: AdminApi; access?: Awaited<ReturnType<AdminApi["getAccess"]>>; organizations?: OrganizationSummary[]; error?: string }>();
  const current = result?.api === api ? result : undefined;
  const organizations = useMemo(() => [...new Map([
    ...(current?.organizations ?? []),
    ...(realm?.id === initialRealm?.id ? initialOrganizations ?? [] : []),
  ].map(item => [item.id, item])).values()], [current?.organizations, realm?.id, initialRealm?.id, initialOrganizations]);
  useEffect(() => {
    if (!api) return;
    let active = true;
    api.getAccess().then(async access => {
      const organizations = access.organizationsEnabled ? await api.listOrganizations(0, 20) : [];
      if (active) setResult({ api, access, organizations });
    }).catch(reason => { if (active) setResult({ api, error: safeAdminError(reason, "Could not load realm access.") }); });
    return () => { active = false; };
  }, [api]);
  const selector = <WorkspaceDirectoryPicker api={workspaceApi} kind="realm" value={realm} onSelect={item => setRealm(item as WorkspaceRealm | undefined)} />;
  return api && current?.access ? <CreateLinkModal key={realm!.id} api={api} mode={mode}
    connection={realm?.id === initialRealm?.id ? connection : undefined}
    initialScope={realm?.id === initialRealm?.id ? organization?.id : undefined}
    realmSelector={selector} organizations={organizations}
    organizationsEnabled={current.access.organizationsEnabled}
    allowRealmWide={current.access.platformOwner && current.access.realmWideAllowed}
    provisioningAvailable={Boolean(current.access.provisioningAvailable)}
    onClose={onClose} onCreated={link => onCreated(link, organizations)} /> :
    <Modal title="Create setup link" variant={ModalVariant.small} isOpen onClose={onClose}
      actions={[<Button key="cancel" variant="link" onClick={onClose}>Cancel</Button>]}>
      {selector}<p className="sso-top">Choose a realm to configure the setup link.</p>
      {api && !current && <Spinner size="md" aria-label="Loading realm access" />}
      {current?.error && <Alert variant="danger" isInline title={current.error} />}
    </Modal>;
}
