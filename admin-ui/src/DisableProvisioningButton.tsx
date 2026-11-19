import { Button, Modal, ModalVariant } from "@patternfly/react-core";
import { useState } from "react";
import type { ConnectionSummary } from "./types";

export function DisableProvisioningButton({ connection, organizations, action, busy, onDisable }: {
  connection: ConnectionSummary; organizations: string[]; action: string; busy: boolean; onDisable: () => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const dismiss = () => setConfirming(false);
  return <>
    <Button variant="link" isDanger isDisabled={busy} onClick={() => {
      if (connection.provisioningState === "DISABLING") onDisable();
      else setConfirming(true);
    }}>{action}</Button>
    {confirming && <Modal title="Disable provisioning?" variant={ModalVariant.small} isOpen onClose={dismiss}
      elementToFocus="[data-cancel-retirement]" actions={[
        <Button key="disable" variant="danger" onClick={() => { dismiss(); onDisable(); }}>Disable permanently</Button>,
        <Button key="cancel" variant="link" data-cancel-retirement onClick={dismiss}>Cancel</Button>,
      ]}>
      <p><strong>{connection.displayName || connection.alias}</strong> · {organizations.join(", ") || "Realm-wide"}</p>
      <p>{connection.provisioningConnectionId ? <>Directory ID: <code>{connection.provisioningConnectionId}</code></>
        : <>Provider ID: <code>{connection.id}</code></>}</p>
      <p>This permanently closes the provisioning connection and stops SCIM access immediately.
        Cleanup removes connector-owned {organizations.length ? "organization and group access" : "group access"}. User accounts are preserved.</p>
    </Modal>}
  </>;
}
