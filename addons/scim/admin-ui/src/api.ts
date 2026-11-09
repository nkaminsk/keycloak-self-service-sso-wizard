import type Keycloak from "keycloak-js";
import type { OrganizationSummary, RealmSummary, IdentityProviderTargetSummary, ProvisioningConnection, ProvisioningCredential, RevealedCredential } from "./types";
export class AdminApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly correlationId?: string,
    readonly code?: string,
  ) {
    super(message);
  }
}

/**
 * Issues an authenticated request against the Admin REST API, attaching a fresh bearer token. The server
 * enforces the relevant admin roles, so a token from an under-privileged admin simply gets 403s. A master-realm
 * token is accepted for any realm (cross-realm `{realm}-realm` roles), which is what lets the master panel manage
 * every realm.
 */
async function authedFetch<T>(
  keycloak: Keycloak,
  url: string,
  init: RequestInit,
  allowEmpty = false,
): Promise<T> {
  // Refresh the token if it expires within 30s so long-lived sessions keep working.
  try {
    await keycloak.updateToken(30);
  } catch {
    await keycloak.login();
  }

  const headers: Record<string, string> = {
    Accept: "application/json",
    Authorization: `Bearer ${keycloak.token ?? ""}`,
  };
  if (init.body) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(url, { ...init, headers });
  if (!response.ok) {
    let message = response.statusText;
    let correlationId: string | undefined;
    let code: string | undefined;
    try {
      const body = await response.json();
      code = typeof body.error === "string" && /^[a-z_]{1,64}$/.test(body.error) ? body.error : undefined;
      correlationId = typeof body.correlationId === "string" && /^[A-Za-z0-9_-]{1,100}$/.test(body.correlationId) ? body.correlationId : undefined;
      message =
        body.errorDescription ||
        body.error_description ||
        body.errorMessage ||
        body.error ||
        message;
    } catch {
      // ignore non-JSON error bodies
    }
    throw new AdminApiError(message, response.status, correlationId, code);
  }

  if (allowEmpty || response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

/**
 * Lists the native realms the signed-in admin is allowed to see (all of them for a master admin, just their own for a
 * delegated realm admin). Used to populate the master panel's realm switcher. Only the brief representation is
 * requested — we never need the full realm config here.
 */
export async function listRealms(
  serverBaseUrl: string,
  keycloak: Keycloak,
): Promise<RealmSummary[]> {
  return authedFetch<RealmSummary[]>(
    keycloak,
    `${serverBaseUrl}/admin/realms?briefRepresentation=true`,
    { method: "GET" },
  );
}


/** Independent native-authenticated SCIM administration API. */
export class AdminApi {
 readonly #base: string; readonly #keycloak: Keycloak;
 constructor(serverBaseUrl: string, realm: string, keycloak: Keycloak) { this.#base = `${serverBaseUrl}/admin/realms/${encodeURIComponent(realm)}/scim-provisioning`; this.#keycloak = keycloak; }
 private request<T>(path: string, method = "GET", body?: unknown): Promise<T> { return authedFetch<T>(this.#keycloak, this.#base + path, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }); }
 getAccess(): Promise<{ organizationsAvailable: boolean }> { return this.request("/access"); }
 listOrganizations(first = 0, max = 100): Promise<OrganizationSummary[]> { return this.request(`/organizations?first=${first}&max=${max}`); }
 /** An undefined organization addresses the realm's realm-wide connections. */
 listProviders(org: string | undefined, first = 0, max = 100): Promise<IdentityProviderTargetSummary[]> { return this.request(`${this.provisionPath(org)}/providers?first=${first}&max=${max}`); }
  private provisionPath(org: string | undefined): string { return org === undefined ? "/realm" : `/organizations/${encodeURIComponent(org)}`; }
  listConnections(org: string | undefined, first = 0, max = 100): Promise<ProvisioningConnection[]> { return this.request(`${this.provisionPath(org)}/connections?first=${first}&max=${max}`); }
  createConnection(org: string | undefined, body: { organizationId?: string; clientInternalId?: string; targetProviderInternalId?: string; externalIdIsBrokerSubject: boolean; usersAllowed: boolean; groupsAllowed: boolean }): Promise<ProvisioningConnection> {
    return this.request(`${this.provisionPath(org)}/connections`, "POST", body);
  }
  changeConnection(org: string | undefined, id: string, action: "activate" | "disable", expectedVersion: number): Promise<ProvisioningConnection> {
    return this.request(`${this.provisionPath(org)}/connections/${encodeURIComponent(id)}/${action}`, "POST", { expectedVersion });
  }
  listCredentials(org: string | undefined, id: string): Promise<ProvisioningCredential[]> { return this.request(`${this.provisionPath(org)}/connections/${encodeURIComponent(id)}/credentials`); }
  issueCredential(org: string | undefined, id: string, expiresAt: number): Promise<RevealedCredential> {
    return this.request(`${this.provisionPath(org)}/connections/${encodeURIComponent(id)}/credentials`, "POST", { expiresAt });
  }
  rotateCredential(org: string | undefined, id: string, credentialId: string, expiresAt: number): Promise<RevealedCredential> {
    return this.request(`${this.provisionPath(org)}/connections/${encodeURIComponent(id)}/credentials/${encodeURIComponent(credentialId)}/rotate`, "POST", { expiresAt });
  }
  revokeCredential(org: string | undefined, id: string, credentialId: string): Promise<void> {
    return this.request(`${this.provisionPath(org)}/connections/${encodeURIComponent(id)}/credentials/${encodeURIComponent(credentialId)}`, "DELETE");
  }
}
export function safeAdminError(error: unknown, fallback: string): string {
  if (!(error instanceof AdminApiError)) return fallback;
  if (error.code === "deactivation_work_limit") return "Disable exceeded the limit of 1,000 active resources or 10,000 memberships. Access remains and ownership metadata is retained. Ask a platform owner to reconcile native state or deprovision in smaller scoped operations, then retry.";
  if (error.code === "membership_conflict") return "Access ownership changed. Disable made no changes; access and ownership records remain. Ask a platform owner to reconcile organization and group membership.";
  const quotaGuidance: Record<string, string> = {
    provisioning_connection_limit: "The retained connections limit for this organization has been reached. Disabling a connection does not free its slot immediately; eligible metadata waits for retention cleanup. Ask the operator to review capacity.",
    provisioning_active_credential_limit: "The active credentials limit has been reached. Revoke an unused credential or rotate an existing credential, then retry.",
    provisioning_total_credential_limit: "The retained credentials limit has been reached. Wait for retention cleanup or ask the operator to review capacity. Your existing credential remains valid if rotation failed.",
  };
  const message = error.status === 429 ? "Too many requests. Wait 60 seconds, then retry."
    : error.status === 409 && error.code && quotaGuidance[error.code] ? quotaGuidance[error.code]
    : error.status === 403 ? "You do not have permission for this action." : error.status === 412 ? "This item changed. Refresh and try again." : fallback;
  return error.correlationId ? `${message} Support code: ${error.correlationId}` : message;
}
