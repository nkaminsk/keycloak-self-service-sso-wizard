import { Alert, Button, Modal, ModalVariant } from "@patternfly/react-core";
import { useEffect, useRef, useState } from "react";
import { safeAdminError, type AdminApi } from "./api";
import { ContextHelp } from "./ContextHelp";
import { OrganizationPicker } from "./OrganizationPicker";
import type { ConnectionSummary } from "./types";

export function AddConnectionOrganizationsModal({
  api,
  connection,
  onAdded,
  onClose,
}: {
  api: AdminApi;
  connection: ConnectionSummary;
  onAdded: () => void;
  onClose: () => void;
}) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestVersion = useRef(0);
  useEffect(() => {
    setSelectedIds([]);
    setBusy(false);
    setError("");
    const request = requestVersion;
    return () => {
      request.current++;
    };
  }, [api, connection.id]);
  const submit = async () => {
    if (!selectedIds.length || busy) return;
    const version = ++requestVersion.current;
    setBusy(true);
    setError("");
    try {
      await api.addConnectionOrganizations(connection.id, selectedIds);
      if (version === requestVersion.current) onAdded();
    } catch (reason) {
      if (version === requestVersion.current)
        setError(safeAdminError(reason, "Could not add organizations. Refresh and try again."));
    } finally {
      if (version === requestVersion.current) setBusy(false);
    }
  };
  return (
    <Modal
      variant={ModalVariant.small}
      title={`Add organizations to ${connection.displayName || connection.alias}`}
      isOpen
      onClose={() => {
        if (!busy) onClose();
      }}
      actions={[
        <Button
          key="add"
          onClick={() => void submit()}
          isLoading={busy}
          isDisabled={busy || !selectedIds.length}
        >
          Add selected organizations
        </Button>,
        <Button key="cancel" variant="link" onClick={onClose} isDisabled={busy}>
          Cancel
        </Button>,
      ]}
    >
      <p>
        Changes to this connection affect all linked organizations.
        <ContextHelp label="adding organization associations">
          This adds associations to the existing connection. Existing associations and membership
          settings stay unchanged. Already linked organizations are checked and unavailable. You
          need permission for every affected organization; shared updates require permission for all
          associations.
        </ContextHelp>
      </p>
      {error && <Alert variant="danger" isInline title={error} role="alert" />}
      <fieldset
        disabled={busy}
        className="sso-link-purpose"
        style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
      >
        <legend>Organizations to add</legend>
        <OrganizationPicker
          key={connection.id}
          api={api}
          selectedIds={selectedIds}
          linkedIds={connection.organizationIds}
          reservedCount={connection.organizationIds.length}
          onChange={setSelectedIds}
        />
      </fieldset>
    </Modal>
  );
}
