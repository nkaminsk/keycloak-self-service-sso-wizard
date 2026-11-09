import type { OrganizationSummary, SetupLink, SetupStatus } from "./types";

type LabelColor = "blue" | "green" | "orange" | "red" | "grey" | "gold" | "purple" | "cyan";

const STATUS_META: Record<SetupStatus, { label: string; color: LabelColor }> = {
  ACTIVE: { label: "Active", color: "blue" },
  DRAFT_CREATED: { label: "Draft created", color: "cyan" },
  TEST_STARTED: { label: "Test started", color: "purple" },
  TEST_SUCCEEDED: { label: "Test succeeded", color: "green" },
  ACTIVATING: { label: "Activating", color: "orange" },
  ACTIVATED: { label: "Activated", color: "green" },
  REVOKED: { label: "Revoked", color: "red" },
  EXPIRED: { label: "Expired", color: "grey" },
  FAILED: { label: "Failed", color: "red" },
};

export function statusLabel(status: SetupStatus): string {
  return STATUS_META[status]?.label ?? status;
}

export function statusColor(status: SetupStatus): LabelColor {
  return STATUS_META[status]?.color ?? "grey";
}

export function linkNeedsAttention(link: SetupLink): boolean {
  return !isTerminal(link.status) && link.expiresAt > Math.floor(Date.now() / 1000)
    && Boolean(link.lastError?.startsWith("probe_"));
}

/** Terminal status for the invitation's main task. */
export function isTerminal(status: SetupStatus): boolean {
  return (
    status === "ACTIVATED" || status === "REVOKED" || status === "EXPIRED" || status === "FAILED"
  );
}

export function canWithdrawProvisioning(link: SetupLink): boolean {
  return link.purpose === "CREATE" && link.status === "ACTIVATED"
    && link.expiresAt > Date.now() / 1000
    && Boolean(link.provisioningOffered && !link.provisioningEnabled && !link.provisioningWithdrawn);
}

/** Formats an epoch-seconds timestamp as a locale date-time, or an em dash when absent. */
export function formatTimestamp(epochSeconds?: number | null): string {
  if (!epochSeconds) {
    return "—";
  }
  return new Date(epochSeconds * 1000).toLocaleString();
}

/**
 * Human-friendly relative description of an expiry given as epoch seconds, e.g. "in 5 days", "in 3 hours",
 * or "expired".
 */
export function formatExpiry(expiresAtSeconds: number): string {
  const deltaMs = expiresAtSeconds * 1000 - Date.now();
  if (deltaMs <= 0) {
    return "expired";
  }
  const minutes = Math.round(deltaMs / 60000);
  if (minutes < 60) {
    return `in ${minutes} minute${minutes === 1 ? "" : "s"}`;
  }
  const hours = Math.round(minutes / 60);
  if (hours < 48) {
    return `in ${hours} hour${hours === 1 ? "" : "s"}`;
  }
  const days = Math.round(hours / 24);
  return `in ${days} day${days === 1 ? "" : "s"}`;
}

export function providerTypeLabel(type: string): string {
  if (type === "saml") return "SAML";
  if (type === "oidc") return "OIDC";
  return type;
}

export function linkScopeLabel(link: SetupLink, organizations: OrganizationSummary[] = []): string {
  const ids = link.organizationIds ?? (link.organizationId ? [link.organizationId] : []);
  if (ids.length > 1 && link.organizationDisplayName) return link.organizationDisplayName;
  return ids.length
    ? ids
        .map(
          (id) =>
            organizations.find((org) => org.id === id)?.name ??
            (ids.length === 1 ? link.organizationDisplayName : undefined) ??
            id,
        )
        .join(", ")
    : (link.organizationDisplayName ?? "Realm Connection (no orgs)");
}
