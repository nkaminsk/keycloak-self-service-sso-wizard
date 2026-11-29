import type { SetupEnvironment } from "./config";

export type SetupStatus =
  | "ACTIVE"
  | "DRAFT_CREATED"
  | "TEST_STARTED"
  | "TEST_SUCCEEDED"
  | "ACTIVATING"
  | "ACTIVATED"
  | "REVOKED"
  | "EXPIRED"
  | "FAILED";

/** The only public purposes emitted by the backend. */
export type SetupLinkPurpose = "CREATE" | "ROTATE_CREDENTIALS" | "MAINTAIN" | "PROVISION";

export type MaintenanceCapability = "CREDENTIAL_ROTATION" | "ENDPOINTS" | "DISPLAY_NAME" |
  "PROFILE_MAPPINGS" | "CERTIFICATE_ADD" | "CERTIFICATE_REPLACE" | "CERTIFICATE_RETIRE";
export type MaintenanceEndpoint = "authorizationUrl" | "tokenUrl" | "userInfoUrl" | "jwksUrl" |
  "logoutUrl" | "singleSignOnServiceUrl" | "singleLogoutServiceUrl";
export type TargetInspection = { providerType: "oidc" | "saml"; displayName: string; enabled: boolean;
  status: string; drift: boolean; credentialPresent: Record<string, boolean>;
  clientSecretRotationSupported: boolean; certificateChangesSupported: boolean;
  backchannelLogoutOwnerManaged?: boolean;
  certificates: { fingerprint: string; notBefore: number; notAfter: number; status: string }[];
  endpoints: Partial<Record<MaintenanceEndpoint, string>>; mappers: DraftMapper[];
  maintenanceCapabilities: MaintenanceCapability[] };
export type MaintenanceRequest = { displayName?: string; endpoints?: Partial<Record<MaintenanceEndpoint, string>>;
  keepEndpoints?: MaintenanceEndpoint[];
  mappers?: DraftMapper[]; clientSecret?: string; certificateOperation?: "ADD" | "REPLACE" | "RETIRE";
  signingCertificates?: string[] };

export type SetupContext = {
  requireTwoSuccessfulTests?: boolean;
  purpose?: SetupLinkPurpose;
  organizationScoped: boolean;
  shared?: boolean;
  organizationDisplayName?: string;
  allowedProviderTypes: string[];
  canChooseOrganization: boolean;
  canChooseExistingIdentityProvider: boolean;
  canEditAlias: boolean;
  status: SetupStatus;
  draftCreated: boolean;
  draftProviderType?: string;
  startTestUrl?: string;
  testUrl?: string;
  testReauthUrl?: string;
  redirectUri?: string;
  branding?: { name: string; logoAssetId?: string | null; accent?: string; headerColor?: string | null;
    welcomeHeading?: string | null; welcomeText?: string | null; introduction?: string | null };
  mappingRules?: MappingRule[];
  defaultMappingTargets?: string[];
  maintenanceCapabilities?: MaintenanceCapability[];
  completion?: { supportUrl?: string | null; returnUrl?: string | null };
  allowDraftCorrections?: boolean;
  allowedOidcAuthMethods?: OidcAuthMethod[];
  requiredClaimsPassed?: boolean | null;
  requiredClaimDiagnostics?: ClaimDiagnostic[];
  provisioningOffered?: boolean;
  provisioningEnabled?: boolean;
  provisioningWithdrawn?: boolean;
  /** The issuer's display name for a new connection, and whether it is a login-page button. */
  connectionDisplayName?: string | null;
  showOnLoginPage?: boolean;
  /** The SCIM token scopes offered, such as get:users. */
  provisioningScopes?: string[];
};

export type ProvisioningIssued = { connectionId: string; scimBaseUrl: string; token: string; expiresAt: number };

export type OidcAuthMethod = "client_secret_post" | "client_secret_basic" | "client_secret_jwt" | "private_key_jwt";
export type MappingRule = { id: string; label: string; target: string; required: boolean; sourceEditable: boolean;
  defaultSourceByProtocol: Partial<Record<"oidc" | "saml", { kind: "OIDC_CLAIM" | "SAML_ATTRIBUTE_NAME" | "SAML_ATTRIBUTE_FRIENDLY_NAME"; name: string }>> };
export type ClaimDiagnostic = { id: string; label: string; required: boolean; present: boolean; code: string };
export type DraftView = { draftRevision: number; status: SetupStatus; providerType: "oidc" | "saml";
  displayName?: string; configuration: Record<string, string>; credentialPresent: { clientSecret: boolean; signingCertificate: boolean };
  mappers?: DraftMapper[] | null;
  maintenance?: MaintenanceRequest | null; maintenanceClientSecretSelected?: boolean };
export type ProbeVerdict =
  | "NONE"
  | "TRANSIENT_FORMAT"
  | "STABLE_LIKELY"
  | "SUSPECT"
  | "STABLE_CONFIRMED"
  | "TRANSIENT_CONFIRMED"
  | "DIFFERENT_USER";

export type ProbeDetails = { run: number; recordedAt: number; identitySource: string; userId?: string | null;
  sources: { label: string; claims: { name: string; friendlyName?: string | null; valueJson: string }[] }[];
  truncated: boolean; verdict?: ProbeVerdict | null; messageCode?: string | null };

export type ProbeResult = {
  available: boolean;
  run: number;
  providerType?: string;
  verdict: ProbeVerdict;
  subjectStable?: boolean | null;
  sameUser?: boolean | null;
  messageCode?: string;
  recordedAt?: number;
  details?: ProbeDetails[];
};

export type DraftMapper = {
  name?: string;
  attributeName: string;
  userAttribute: string;
  sourceKind?: "OIDC_CLAIM" | "SAML_ATTRIBUTE_NAME" | "SAML_ATTRIBUTE_FRIENDLY_NAME";
};

export type RegistrationDetails = { providerType: "oidc" | "saml"; redirectUri: string; entityId: string | null; temporaryTestCallback: boolean; metadataUrl: string | null };

export type SamlConfigurationRequest = {
  requestBinding?: "HTTP_REDIRECT" | "HTTP_POST";
  entityId?: string;
  singleSignOnServiceUrl?: string;
  singleLogoutServiceUrl?: string;
  nameIdPolicyFormat?: string;
  principalType?: string;
  principalAttribute?: string;
  signAuthnRequests?: boolean;
  signingCertificates?: string[];
  metadataXml?: string;
};

export type OidcConfigurationRequest = {
  issuer?: string;
  authorizationUrl?: string;
  tokenUrl?: string;
  userInfoUrl?: string;
  jwksUrl?: string;
  clientId: string;
  clientSecret?: string;
  discoveryJson?: string;
  clientAuthMethod?: OidcAuthMethod;
  jwtAudience?: "TOKEN_ENDPOINT" | "ISSUER";
};

export type CredentialRotationRequest = {
  clientSecret?: string;
  signingCertificates?: string[];
};

/** Explicit public boundary; arbitrary Keycloak configuration keys are not representable. */
export type DraftRequest = {
  providerType: "saml" | "oidc";
  saml?: SamlConfigurationRequest;
  oidc?: OidcConfigurationRequest;
  rotation?: CredentialRotationRequest;
  maintenance?: MaintenanceRequest;
  mappers?: DraftMapper[];
};

export type DraftResult = {
  aliasDisplayName?: string;
  testAvailable: boolean;
  startTestUrl?: string;
  redirectUri?: string;
  status: SetupStatus;
};

export type TestResult = {
  testUrl?: string;
  testReauthUrl?: string;
  revision?: number;
  status: SetupStatus;
};

export type ActivationRequest = {
  acceptUntestedRisk: boolean;
};

export type ActivationResult = {
  activated: boolean;
  linkedToOrganization: boolean;
  status: SetupStatus;
};

export type SetupSession = {
  csrfToken: string;
  expiresAt: number;
  contextId?: string;
};

function retryAfterSeconds(header: string | null, now: number): number | undefined {
  if (header && /^\d+$/.test(header)) {
    const seconds = Number(header);
    if (Number.isSafeInteger(seconds)) return seconds;
  }
  // HTTP dates start with a weekday. Date.parse also accepts invalid delays such as "-1".
  if (header && /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)/i.test(header)) {
    const date = Date.parse(header);
    if (Number.isFinite(date)) return Math.max(0, Math.ceil((date - now) / 1000));
  }
  return undefined;
}

export function rateLimitMessage(seconds: number): string {
  return seconds > 0
    ? `Too many requests. Wait ${seconds} ${seconds === 1 ? "second" : "seconds"}, then retry.`
    : "Too many requests. You can try again now.";
}

export class SetupApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly correlationId?: string,
    readonly code?: string,
    readonly retryAfterSeconds?: number,
  ) {
    super(message);
  }

  static async fromResponse(response: Response): Promise<SetupApiError> {
    let body: Record<string, unknown> = {};
    try {
      const value: unknown = await response.json();
      if (value !== null && typeof value === "object") body = value as Record<string, unknown>;
    } catch {
      // Public errors can intentionally have empty bodies.
    }
    const description = [
      body.errorDescription,
      body.error_description,
      body.errorMessage,
    ].find(
      (value): value is string =>
        typeof value === "string" && value.length > 0,
    );
    const correlationId =
      typeof body.correlationId === "string" ? body.correlationId : undefined;
    const serverDelay = retryAfterSeconds(response.headers.get("Retry-After"), Date.now());
    const delay = response.status === 429 ? serverDelay ?? 60 : response.status === 503 ? serverDelay : undefined;
    return new SetupApiError(
      response.status === 429 && delay !== undefined ? rateLimitMessage(delay) : description ?? defaultErrorMessage(response.status),
      response.status,
      correlationId,
      typeof body.error === "string" ? body.error : undefined,
      delay,
    );
  }
}

const CAPABILITY_PATTERN = /^[A-Za-z0-9_-]+$/;
const CONTEXT_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const CONTEXT_HEADER = "X-IDP-Setup-Context";

function selectedContext(): string | undefined {
  const values = new URLSearchParams(window.location.search).getAll("setup");
  if (values.length === 0) return undefined;
  if (values.length !== 1 || !CONTEXT_PATTERN.test(values[0])) {
    throw new SetupApiError("The setup context is invalid. Reopen your original setup link.", 404);
  }
  return values[0];
}

function rememberContext(result: Partial<SetupSession>, expected?: string): SetupSession {
  if (typeof result.csrfToken !== "string" || !result.csrfToken || typeof result.expiresAt !== "number" ||
    (result.contextId !== undefined && (typeof result.contextId !== "string" || !CONTEXT_PATTERN.test(result.contextId))) ||
    (expected !== undefined && result.contextId !== expected)) {
    throw new SetupApiError("The setup session response was invalid.", 502);
  }
  if (result.contextId) {
    const url = new URL(window.location.href);
    url.searchParams.set("setup", result.contextId);
    // This is a nonsecret selector. The session bearer remains exclusively in its HttpOnly cookie.
    window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}`);
  }
  return { csrfToken: result.csrfToken, expiresAt: result.expiresAt,
    ...(result.contextId ? { contextId: result.contextId } : {}) };
}

function fragmentCapability(): string | undefined {
  const params = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const values = params.getAll("ticket");
  return values.length === 1 && CAPABILITY_PATTERN.test(values[0])
    ? values[0]
    : undefined;
}

function clearFragment(): void {
  window.history.replaceState(
    window.history.state,
    "",
    `${window.location.pathname}${window.location.search}`,
  );
}

/** Opens an invitation without persisting its ticket or session secrets in browser storage. */
export async function exchangeCapability(
  env: SetupEnvironment,
): Promise<SetupSession> {
  const ticket = fragmentCapability();
  try {
    if (!ticket) {
      throw new SetupApiError("This setup link is missing or invalid.", 404);
    }
    const response = await fetch(`${env.apiBase}/exchange`, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ticket }),
    });
    if (!response.ok) {
      throw await SetupApiError.fromResponse(response);
    }
    const result = (await response.json()) as Partial<SetupSession>;
    return rememberContext(result);
  } finally {
    clearFragment();
  }
}

/** Restores the in-memory CSRF value using only the existing HttpOnly session cookie. */
async function recoverSession(env: SetupEnvironment): Promise<SetupSession> {
  const contextId = selectedContext();
  const response = await fetch(`${env.apiBase}/session/bootstrap`, {
    method: "GET",
    credentials: "same-origin",
    mode: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json", "X-IDP-Setup-Recover": "1",
      ...(contextId ? { [CONTEXT_HEADER]: contextId } : {}) },
  });
  if (!response.ok) throw await SetupApiError.fromResponse(response);
  const result = (await response.json()) as Partial<SetupSession>;
  return rememberContext(result, contextId);
}

/** Sends a session-cookie request with the CSRF value held only by this JavaScript object. */
export async function sessionFetch<T>(
  env: SetupEnvironment,
  session: SetupSession,
  path: string,
  init: RequestInit,
): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (session.contextId) headers.set(CONTEXT_HEADER, session.contextId);
  if (init.body) headers.set("Content-Type", "application/json");
  if (method !== "GET" && method !== "HEAD") {
    headers.set("X-IDP-Setup-CSRF", session.csrfToken);
  }
  const response = await fetch(`${env.apiBase}/session${path}`, {
    ...init,
    method,
    headers,
    credentials: "same-origin",
  });
  if (!response.ok) {
    throw await SetupApiError.fromResponse(response);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export class IdpSetupClient {
  readonly #env: SetupEnvironment;
  #sessionPromise?: Promise<SetupSession>;

  constructor(env: SetupEnvironment) {
    this.#env = env;
  }

  hasTicket(): boolean {
    return Boolean(fragmentCapability());
  }

  getContext(): Promise<SetupContext> {
    return this.#request<SetupContext>("", { method: "GET" });
  }

  async keepAlive(): Promise<void> {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10_000);
    try {
      await this.#request<void>("/activity", { method: "POST", signal: controller.signal });
    } finally {
      window.clearTimeout(timeout);
    }
  }

  getRegistration(providerType: "oidc" | "saml"): Promise<RegistrationDetails> {
    return this.#request(`/registration/${providerType}`, { method: "GET" });
  }

  importMetadata(providerType: "oidc" | "saml", url: string): Promise<{ document: string }> {
    return this.#request("/import-metadata", { method: "POST", body: JSON.stringify({ providerType, url }) });
  }

  createDraft(payload: DraftRequest): Promise<DraftResult> {
    return this.#request<DraftResult>("/draft", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getDraft(): Promise<DraftView> { return this.#request("/draft", { method: "GET" }); }
  inspectTarget(): Promise<TargetInspection> { return this.#request("/target-inspection", { method: "GET" }); }
  correctDraft(expectedDraftRevision: number, credentialAction: "KEEP" | "REPLACE", draft: DraftRequest): Promise<DraftView> {
    return this.#request("/draft", { method: "PUT", body: JSON.stringify({ expectedDraftRevision, credentialAction, draft }) });
  }
  startTest(): Promise<TestResult> {
    return this.#request<TestResult>("/test", { method: "POST" });
  }

  getProbeResult(): Promise<ProbeResult> {
    return this.#request<ProbeResult>("/probe-result", { method: "GET" });
  }

  activate(payload: ActivationRequest): Promise<ActivationResult> {
    return this.#request<ActivationResult>("/activate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  turnOnProvisioning(): Promise<ProvisioningIssued> {
    return this.#request<ProvisioningIssued>("/provisioning", { method: "POST", cache: "no-store" });
  }

  async cancel(): Promise<void> {
    await this.#request<void>("/cancel", { method: "POST" });
  }

  async #request<T>(path: string, init: RequestInit): Promise<T> {
    this.#sessionPromise ??= new URLSearchParams(window.location.hash.replace(/^#/, "")).has("ticket")
      ? exchangeCapability(this.#env)
      : recoverSession(this.#env);
    const session = await this.#sessionPromise;
    return sessionFetch<T>(this.#env, session, path, init);
  }
}

function defaultErrorMessage(status: number): string {
  if (status === 404) return "This setup link is invalid or has expired.";
  if (status >= 500) return "The setup service is temporarily unavailable.";
  return "The setup request could not be completed.";
}
