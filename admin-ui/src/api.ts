import type Keycloak from "keycloak-js";
import type { WorkspaceActivity, WorkspaceActivityDetail, WorkspaceConnection, WorkspaceLink, WorkspaceOrganization, WorkspacePage, WorkspaceQuery, WorkspaceRealm } from "./types";
import type {
  PluginConfiguration, RealmNotificationState, NotificationUpdate, BrandAsset, DeliveryStatus, IntegrationEvent, OutboxStatus,
  ProfilePreview, ProfilePreviewRequest, ProfileSettings, ProfileSummary, ProfileView,
  SetupPolicy,
  CreateLinkRequest,
  IdentityProviderTargetSummary, TargetInspection, ConnectionQuery, PagedConnections, ConnectionSummary,
  OrganizationSummary,
  PagedLinks,
  RealmSummary,
  SetupLink,
  SetupStatus,
} from "./types";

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
 * Lists the realms the signed-in admin is allowed to see (all of them for a master admin, just their own for a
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

/**
 * Client for the extension's admin REST API ({@code /admin/realms/{realm}/idp-setup-links}), including its
 * permission-filtered organization and target discovery. Scoped to a single target realm; the master panel
 * creates a new instance whenever the selected realm changes.
 */
export class AdminApi {
  readonly #linksUrl: string;
  readonly #keycloak: Keycloak;
  readonly profileScope: "REALM" | "INSTANCE";

  constructor(serverBaseUrl: string, realm: string, keycloak: Keycloak, profileScope: "REALM" | "INSTANCE" = "REALM") {
    const encoded = encodeURIComponent(realm);
    this.#linksUrl = `${serverBaseUrl}/admin/realms/${encoded}/idp-setup-links`;
    this.#keycloak = keycloak;
    this.profileScope = profileScope;
  }

  getAccess(): Promise<{ platformOwner: boolean; realmWideAllowed: boolean; organizationsEnabled: boolean; provisioningAvailable?: boolean }> { return this.request("/access"); }
  async disableProvisioning(connectionId: string, directoryId?: string | null): Promise<void> {
    const path = `/connections/${encodeURIComponent(connectionId)}/provisioning/disable`;
    do {
      const query = directoryId ? `?provisioningConnectionId=${encodeURIComponent(directoryId)}` : "";
      const result = await this.request<{ state: string; connectionId: string } | undefined>(path + query, "POST");
      if (result === undefined) return;
      if (result?.state !== "DISABLING" || typeof result.connectionId !== "string" || !result.connectionId ||
          directoryId && result.connectionId !== directoryId) throw new Error("Unexpected disable response");
      directoryId = result.connectionId;
    } while (directoryId);
  }
  getConfiguration(): Promise<PluginConfiguration> { return this.request("/configuration"); }
  saveNotification(body: NotificationUpdate): Promise<{ notification: RealmNotificationState; secret: string | null }> { return this.request("/configuration/notification", "PUT", body); }

  listLinks(first = 0, max = 50, status?: SetupStatus, filters?: {
    organizationId?: string; realmOnly?: boolean; connectionId?: string; activeOnly?: boolean;
  }): Promise<PagedLinks> {
    const scope = new URLSearchParams();
    if (filters?.organizationId) scope.set("organizationId", filters.organizationId);
    if (filters?.realmOnly) scope.set("realmOnly", "true");
    if (filters?.connectionId) scope.set("connectionId", filters.connectionId);
    if (filters?.activeOnly) scope.set("activeOnly", "true");
    const scopeQuery = scope.size ? `&${scope}` : "";
    return authedFetch<PagedLinks>(
      this.#keycloak,
      `${this.#linksUrl}?first=${first}&max=${max}${status ? `&status=${encodeURIComponent(status)}` : ""}${scopeQuery}`,
      { method: "GET" },
    );
  }

  createLink(payload: CreateLinkRequest): Promise<SetupLink> {
    return authedFetch<SetupLink>(this.#keycloak, this.#linksUrl, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async revokeLink(id: string): Promise<void> {
    await authedFetch<unknown>(
      this.#keycloak,
      `${this.#linksUrl}/${encodeURIComponent(id)}`,
      { method: "DELETE" },
      true,
    );
  }

  listOrganizations(first = 0, max = 100, search?: string, after?: string): Promise<OrganizationSummary[]> {
    const params = new URLSearchParams({ first: String(first), max: String(max) });
    if (search) params.set("search", search);
    if (after) params.set("after", after);
    return authedFetch<OrganizationSummary[]>(
      this.#keycloak,
      `${this.#linksUrl}/organizations?${params}`,
      { method: "GET" },
    );
  }

  listConnections(query: ConnectionQuery = {}): Promise<PagedConnections> {
    const params = new URLSearchParams({ first: String(query.first ?? 0), max: String(query.max ?? 20) });
    if (query.organizationId) params.set("organizationId", query.organizationId);
    if (query.realmOnly) params.set("realmOnly", "true");
    if (query.search) params.set("search", query.search);
    return authedFetch<PagedConnections>(this.#keycloak, `${this.#linksUrl}/connections?${params}`, { method: "GET" });
  }

  addConnectionOrganizations(id: string, organizationIds: string[]): Promise<ConnectionSummary> {
    return this.request(`/connections/${encodeURIComponent(id)}/organizations`, "POST", { organizationIds });
  }

  listRotationTargets(
    organizationId?: string,
    first = 0,
    max = 100,
    search?: string,
    after?: string,
  ): Promise<IdentityProviderTargetSummary[]> {
    const params = new URLSearchParams();
    if (organizationId) params.set("organizationId", organizationId);
    params.set("first", String(first));
    params.set("max", String(max));
    if (search) params.set("search", search);
    if (after) params.set("after", after);
    return authedFetch<IdentityProviderTargetSummary[]>(
      this.#keycloak,
      `${this.#linksUrl}/targets?${params}`,
      { method: "GET" },
    );
  }

  getTarget(id: string, organizationId?: string): Promise<IdentityProviderTargetSummary> {
    const query = organizationId ? `?organizationId=${encodeURIComponent(organizationId)}` : "";
    return this.request(`/targets/${encodeURIComponent(id)}${query}`);
  }

  inspectTarget(id: string, organizationId?: string): Promise<TargetInspection> {
    const query = organizationId ? `?organizationId=${encodeURIComponent(organizationId)}` : "";
    return authedFetch<TargetInspection>(this.#keycloak,
      `${this.#linksUrl}/targets/${encodeURIComponent(id)}/inspection${query}`,
      { method: "GET" });
  }

  private request<T>(path: string, method = "GET", body?: unknown): Promise<T> {
    const scopedPath = this.profileScope === "INSTANCE" && /^\/profiles(?:[/?]|$)/.test(path) ? `/workspace${path}` : path;
    return authedFetch<T>(this.#keycloak, `${this.#linksUrl}${scopedPath}`, {
      method, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }, method === "DELETE" || method === "PUT" && path === "/profiles/settings");
  }

  listProfiles(organizationId?: string, includeDisabled = false, first = 0, max = 100, search?: string, after?: string): Promise<ProfileSummary[]> {
    const params = new URLSearchParams({ first: String(first), max: String(max) });
    if (organizationId) params.set("organizationId", organizationId);
    if (search) params.set("search", search);
    if (after) params.set("after", after);
    if (includeDisabled) params.set("includeDisabled", "true");
    return this.request(`/profiles?${params}`);
  }
  getProfile(id: string): Promise<ProfileView> { return this.request(`/profiles/${encodeURIComponent(id)}`); }
  createProfile(name: string, policy: SetupPolicy): Promise<ProfileView> { return this.request("/profiles", "POST", { name, policy }); }
  updateProfile(id: string, name: string, enabled: boolean, expectedVersion: number, policy: SetupPolicy): Promise<ProfileView> {
    return this.request(`/profiles/${encodeURIComponent(id)}`, "PUT", { name, enabled, expectedVersion, policy });
  }
  previewProfile(id: string, request: ProfilePreviewRequest): Promise<ProfilePreview> {
    return this.request(`/profiles/${encodeURIComponent(id)}/preview`, "POST", request);
  }
  previewDefaultProfile(request: ProfilePreviewRequest): Promise<ProfilePreview> {
    return this.request("/profiles/preview", "POST", request);
  }
  getProfileSettings(): Promise<ProfileSettings> { return this.request("/profiles/settings"); }
  saveMappingFields(approvedMappingFields: string[]): Promise<void> {
    return this.request("/profiles/settings/mapping-fields", "PUT", { approvedMappingFields });
  }
  saveProfileSettings(settings: ProfileSettings): Promise<void> {
    const { completionOrigins, defaultProfileId, defaultProfileRevision, supportUrl, returnUrl } = settings;
    return this.request("/profiles/settings", "PUT", { completionOrigins, defaultProfileId, defaultProfileRevision, supportUrl, returnUrl });
  }
  async uploadBrandAsset(file: File): Promise<BrandAsset> {
    await this.#keycloak.updateToken(30);
    const path = this.profileScope === "INSTANCE" ? "/workspace/profiles/assets" : "/brand-assets";
    const contentType = this.profileScope === "INSTANCE" ? "application/octet-stream" : file.type;
    const response = await fetch(`${this.#linksUrl}${path}`, {
      method: "POST", headers: { Accept: "application/json", Authorization: `Bearer ${this.#keycloak.token ?? ""}`, "Content-Type": contentType }, body: file,
    });
    if (!response.ok) throw new AdminApiError("Could not upload image", response.status);
    return response.json() as Promise<BrandAsset>;
  }

  private orgPath(id: string): string { return `/organizations/${encodeURIComponent(id)}`; }
  private integrationPath(org?: string): string { return org === undefined ? "/integrations" : `${this.orgPath(org)}/integrations`; }
  outboxStatus(org?: string): Promise<OutboxStatus> { return this.request(`${this.integrationPath(org)}/outbox`); }
  listIntegrationEvents(org?: string): Promise<IntegrationEvent[]> { return this.request(`${this.integrationPath(org)}/events?first=0&max=100`); }
  listDeliveries(org?: string): Promise<DeliveryStatus[]> { return this.request(`${this.integrationPath(org)}/deliveries?first=0&max=100`); }
}

export function safeAdminError(error: unknown, fallback: string): string {
  if (!(error instanceof AdminApiError)) return fallback;
  const requiredField = /^Required mapping field '([A-Za-z][A-Za-z0-9_.-]{0,127})'/.exec(error.message)?.[1];
  const quotaGuidance: Record<string, string> = {
    notification_history_limit: "The retained realm notification history limit has been reached. Retired destinations wait for unreferenced retention cleanup. Keep the current destination or ask the operator to review capacity.",
  };
  const message = error.status === 429 ? "Too many requests. Wait 60 seconds, then retry."
    : error.status === 400 && error.code === "static_certificate_verification_required" ? "This SAML provider must verify signatures with locally configured certificates. Check its signing key source in Keycloak."
    : error.status === 400 && error.code === "required_mapping_unavailable" ? `Required mapping field${requiredField ? ` "${requiredField}"` : ""} must exist in Keycloak User profile and be approved under realm Settings → Approved custom fields.`
    : error.status === 400 && error.code === "shared_domain_policy_unsupported" ? "Multiple organizations require a profile without DNS verification and no domain overrides. Choose compatible rules or one organization."
    : error.status === 400 && error.code === "shared_activation_policy_unsupported" ? "This activation policy does not support shared connections. Choose one organization or ask the realm owner to change the policy."
    : error.status === 400 && error.code === "organization_required" ? "This setup profile requires an organization for domain verification. Choose an organization or a profile without domain requirements."
    : error.status === 409 && error.code && quotaGuidance[error.code] ? quotaGuidance[error.code]
    : error.status === 403 ? "You do not have permission for this action." : error.status === 412 ? "This item changed. Refresh and try again." : fallback;
  return error.correlationId ? `${message} Support code: ${error.correlationId}` : message;
}

export class WorkspaceApi {
  readonly #url: string;
  readonly #keycloak: Keycloak;
  readonly #instanceProfilesApi: AdminApi;
  constructor(serverBaseUrl: string, loginRealm: string, keycloak: Keycloak) {
    this.#url = `${serverBaseUrl}/admin/realms/${encodeURIComponent(loginRealm)}/idp-setup-links/workspace`;
    this.#keycloak = keycloak;
    this.#instanceProfilesApi = new AdminApi(serverBaseUrl, loginRealm, keycloak, "INSTANCE");
  }
  access(): Promise<{ instanceAdmin: boolean }> { return authedFetch(this.#keycloak, `${this.#url}/access`, { method: "GET" }); }
  instanceProfilesApi(): AdminApi { return this.#instanceProfilesApi; }
  private get<T>(path: string, query: WorkspaceQuery = {}): Promise<T> {
    const params = new URLSearchParams({ first: String(query.first ?? 0), max: String(Math.min(query.max ?? 20, 100)) });
    for (const [key, value] of Object.entries(query)) if (key !== "first" && key !== "max" && value !== undefined && value !== "" && value !== false) params.set(key, String(value));
    return authedFetch<T>(this.#keycloak, `${this.#url}${path}?${params}`, { method: "GET" });
  }
  realms(query: WorkspaceQuery = {}): Promise<WorkspacePage<WorkspaceRealm>> { return this.get("/realms", query); }
  organizations(query: WorkspaceQuery = {}): Promise<WorkspacePage<WorkspaceOrganization>> { return this.get("/organizations", query); }
  links(query: WorkspaceQuery = {}): Promise<WorkspacePage<WorkspaceLink>> { return this.get("/links", query); }
  connections(query: WorkspaceQuery = {}): Promise<WorkspacePage<WorkspaceConnection>> { return this.get("/connections", query); }
  activity(query: WorkspaceQuery = {}): Promise<WorkspacePage<WorkspaceActivity>> { return this.get("/activity", query); }
  activityDetail(id: string): Promise<WorkspaceActivityDetail> {
    return authedFetch(this.#keycloak, `${this.#url}/activity/${encodeURIComponent(id)}`, { method: "GET" });
  }
}
