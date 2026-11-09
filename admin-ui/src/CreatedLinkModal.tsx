import {
  Alert,
  Button,
  ClipboardCopy,
  Label,
  Modal,
  ModalVariant,
  Stack,
  StackItem,
} from "@patternfly/react-core";
import type { OrganizationSummary, SetupLink } from "./types";
import { linkScopeLabel } from "./format";

/**
 * Shown once, immediately after a link is created. The setup URL is hashed at rest and cannot be retrieved
 * again, so this is the only opportunity to copy it.
 */
export function CreatedLinkModal({
  link,
  organizations = [],
  onClose,
}: {
  link: SetupLink;
  organizations?: OrganizationSummary[];
  onClose: () => void;
}) {
  return (
    <Modal
      variant={ModalVariant.medium}
      title="Setup link created"
      isOpen
      onClose={onClose}
      actions={[
        <Button key="done" variant="primary" onClick={onClose}>
          Done
        </Button>,
      ]}
    >
      <Stack hasGutter>
        <StackItem>
          <div className="sso-eyebrow">
            {link.purpose === "PROVISION"
              ? "Add provisioning"
              : link.purpose === "ROTATE_CREDENTIALS" || link.purpose === "MAINTAIN"
                ? "Update connection"
                : "New connection"}
          </div>
          <p>
            Scope: <strong>{linkScopeLabel(link, organizations)}</strong>
          </p>
          {link.requireTwoSuccessfulTests && <Label>Two tests required</Label>}
        </StackItem>
        <StackItem>
          <Alert variant="warning" isInline title="Copy this link before closing">
            This link is shown only once. Share it securely with the customer administrator. If it
            is lost, revoke it and create a new one.
          </Alert>
        </StackItem>
        <StackItem>
          <ClipboardCopy
            className="sso-created-link-copy"
            isReadOnly
            isExpanded
            hoverTip="Copy"
            clickTip="Copied"
            data-testid="created-setup-url"
          >
            {link.setupUrl ?? link.ticket ?? ""}
          </ClipboardCopy>
        </StackItem>
      </Stack>
    </Modal>
  );
}
