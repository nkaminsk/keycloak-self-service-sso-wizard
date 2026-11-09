import {
  Button,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Label,
  LabelGroup,
} from "@patternfly/react-core";
import { ExternalLinkAltIcon } from "@patternfly/react-icons";
import {
  formatExpiry,
  formatTimestamp,
  providerTypeLabel,
  statusColor,
  statusLabel,
  linkScopeLabel,
  linkNeedsAttention,
  isTerminal,
} from "./format";
import type { OrganizationSummary, SetupLink } from "./types";
import { ContextHelp } from "./ContextHelp";
import { CopyIdentifier } from "./WorkspaceScope";

/** Best-effort deep link into the standard Admin Console for the draft/activated identity provider. */
function idpConsoleUrl(serverBaseUrl: string, realm: string, alias: string, providerType?: string): string {
  const base = `${serverBaseUrl}/admin/master/console/#/${encodeURIComponent(realm)}/identity-providers`;
  const type = providerType === "oidc" || providerType === "saml" ? providerType
    : alias.includes("oidc") ? "oidc" : alias.includes("saml") ? "saml" : undefined;
  return type ? `${base}/${type}/${encodeURIComponent(alias)}/settings` : base;
}

function Row({ term, children }: { term: string; children: React.ReactNode }) {
  return (
    <DescriptionListGroup>
      <DescriptionListTerm>{term}</DescriptionListTerm>
      <DescriptionListDescription>{children}</DescriptionListDescription>
    </DescriptionListGroup>
  );
}

export function LinkDetail({
  link,
  serverBaseUrl,
  realm,
  organizations = [],
}: {
  link: SetupLink;
  serverBaseUrl: string;
  realm: string;
  organizations?: OrganizationSummary[];
}) {
  const targetsExisting = link.purpose === "ROTATE_CREDENTIALS" || link.purpose === "MAINTAIN" || link.purpose === "PROVISION";
  const consoleAlias = link.status === "ACTIVATED" && targetsExisting
    ? link.targetIdentityProviderAlias
    : link.status === "ACTIVATED" || !isTerminal(link.status) ? link.pendingIdentityProviderAlias : undefined;
  return (
    <DescriptionList isHorizontal>
      <Row term="Status">
        <Label color={linkNeedsAttention(link) ? "orange" : statusColor(link.status)}>{linkNeedsAttention(link) ? "Needs attention" : statusLabel(link.status)}</Label>
      </Row>
      <Row term="Task">
        {link.purpose === "MAINTAIN"
          ? "Update connection"
          : link.purpose === "ROTATE_CREDENTIALS"
            ? "Update credentials only"
            : link.purpose === "PROVISION"
              ? "Add provisioning"
              : "New connection"}
        {(link.purpose === "MAINTAIN" || link.purpose === "ROTATE_CREDENTIALS") && (
          <ContextHelp label="allowed connection changes">
            {link.purpose === "MAINTAIN"
              ? "Changes must follow the connection’s saved profile rules."
              : "Only the OIDC client secret or SAML signing certificate can change."}
          </ContextHelp>
        )}
      </Row>
      {(!link.purpose || link.purpose === "CREATE") && (
        <Row term="Login page">
          {link.showOnLoginPage
            ? `Button${link.connectionDisplayName ? ` \u201c${link.connectionDisplayName}\u201d` : ""}`
            : `Hidden${link.connectionDisplayName ? ` · named \u201c${link.connectionDisplayName}\u201d` : ""}`}
        </Row>
      )}
      {link.purpose !== "PROVISION" && <Row term="Tests">
        {link.requireTwoSuccessfulTests ? "Two tests required" : "Optional tests"}
      </Row>}
      {(link.provisioningOffered || link.provisioningEnabled || link.provisioningWithdrawn) && (
        <Row term="Provisioning">
          {link.provisioningWithdrawn ? "Provisioning offer withdrawn" : <>
            {link.provisioningEnabled ? "Provisioning was set up" : "Provisioning offered"}
            {link.provisioningScopes?.some((scope) => scope.endsWith(":groups")) ? " · users and groups" : " · users"}
          </>}
        </Row>
      )}
      <Row term="Connection">
        {link.targetIdentityProviderAlias ?? link.pendingIdentityProviderAlias ?? "Pending setup"}
      </Row>
      <Row term="Scope">{linkScopeLabel(link, organizations)}</Row>
      <Row term="Protocols">
        <LabelGroup>
          {link.allowedProviderTypes.map((t) => (
            <Label key={t} color="blue">
              {providerTypeLabel(t)}
            </Label>
          ))}
        </LabelGroup>
      </Row>
      <Row term="Created by">{link.createdByUsername ?? "—"}</Row>
      <Row term="Created">{formatTimestamp(link.createdAt)}</Row>
      <Row term="Expires">
        {formatTimestamp(link.expiresAt)} ({formatExpiry(link.expiresAt)})
      </Row>
      {link.usedAt != null && <Row term="Activated">{formatTimestamp(link.usedAt)}</Row>}
      {link.revokedAt != null && <Row term="Revoked">{formatTimestamp(link.revokedAt)}</Row>}
      {consoleAlias && (
        <Row term="Keycloak">
          <Button
            variant="link"
            isInline
            component="a"
            href={idpConsoleUrl(serverBaseUrl, realm, consoleAlias,
              link.allowedProviderTypes.length === 1 ? link.allowedProviderTypes[0] : undefined)}
            target="_blank"
            rel="noreferrer"
            icon={<ExternalLinkAltIcon />}
            iconPosition="end"
          >
            Open connection in Keycloak
          </Button>
        </Row>
      )}
      {link.targetIdentityProviderAlias && (
        <Row term="Connection alias">{link.targetIdentityProviderAlias}</Row>
      )}
      {link.lastError && (
        <Row term="Last error">
          The last setup action failed. Contact support with the link ID below.
        </Row>
      )}
      <Row term="Link ID"><CopyIdentifier label="link ID" value={link.id} /></Row>
    </DescriptionList>
  );
}
