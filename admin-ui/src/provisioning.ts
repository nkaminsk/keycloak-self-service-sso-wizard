import type { ConnectionSummary } from "./types";

/** Badge text for an active provisioning connection; an expired token is called out, never shown as upcoming. */
export function provisioningLabel(tokenExpiresAt: number | null | undefined, nowSeconds = Date.now() / 1000): string {
  if (!tokenExpiresAt) return "Provisioning on";
  const date = new Date(tokenExpiresAt * 1000).toLocaleDateString();
  return tokenExpiresAt <= nowSeconds
    ? `Provisioning on · token expired ${date}`
    : `Provisioning on · expires ${date}`;
}

export function provisioningConnectionSummary({ provisioningState, provisioningTokenExpiresAt }: ConnectionSummary) {
  if (provisioningState === "ACTIVE") return {
    status: provisioningLabel(provisioningTokenExpiresAt),
    disableAction: "Disable provisioning",
  };
  if (provisioningState === "RECOVERY_REQUIRED") return {
    status: "Provisioning needs recovery",
    disableAction: "Disable / reconcile",
  };
  if (provisioningState === "DISABLING") return { status: "Provisioning cleanup in progress", disableAction: "Resume disable" };
  if (provisioningState === "DRAFT") return { status: "Provisioning setup in progress", disableAction: "Disable provisioning" };
}
