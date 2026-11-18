/** Mirrors the backend IdentityProviderSetupStatus enum. */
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

export type SetupLinkPurpose = "CREATE" | "ROTATE_CREDENTIALS" | "MAINTAIN" | "PROVISION";
export type WorkspacePage<T> = { items: T[]; total: number; first: number; max: number };
export type WorkspaceRealm = { id: string; name: string; displayName: string | null };
export type WorkspaceOrganization = { id: string; name: string | null; alias: string | null; realm: WorkspaceRealm };
export type WorkspaceLink = { link: SetupLink; realm: WorkspaceRealm; organizations: WorkspaceOrganization[] };
export type WorkspaceConnection = { connection: ConnectionSummary; realm: WorkspaceRealm; organizations: WorkspaceOrganization[]; organizationsEnabled: boolean };
export type WorkspaceActivity = {
  id: string; realm: WorkspaceRealm; organization: WorkspaceOrganization | null;
  setupLinkId: string | null; connectionId: string | null; connectionAlias: string | null;
  actorId: string | null; eventType: string; outcome: "SUCCESS" | "DENIED" | "FAILED";
  errorCategory: string | null; createdAt: number; linkOrganizations: WorkspaceOrganization[] | null;
};
export type WorkspaceDelivery = {
  id: string; eventId: string; webhookId: string; state: string; attempts: number;
  lastHttpStatus: number | null; nextAttemptAt: number; completedAt: number | null;
  destinationUrl?: string | null;
};
export type WorkspaceActivityDetail = { event: WorkspaceActivity; deliveries: WorkspaceDelivery[]; deliveryCorrelationAvailable: boolean };
export type WorkspaceQuery = {
  search?: string; first?: number; max?: number; realmId?: string; organizationId?: string;
  realmOnly?: boolean; status?: SetupStatus | "ALL" | "OPEN" | "ATTENTION"; outcome?: WorkspaceActivity["outcome"]; setupLinkId?: string;
};
export const MAINTENANCE_CAPABILITIES = ["CREDENTIAL_ROTATION", "ENDPOINTS", "DISPLAY_NAME", "PROFILE_MAPPINGS", "CERTIFICATE_ADD", "CERTIFICATE_REPLACE", "CERTIFICATE_RETIRE"] as const;
export type MaintenanceCapability = (typeof MAINTENANCE_CAPABILITIES)[number];
export type TargetInspection = {
  providerType: string;
  displayName: string | null;
  enabled: boolean;
  status: string;
  drift: boolean;
  credentialPresent: Record<string, boolean>;
  clientSecretRotationSupported: boolean;
  certificateChangesSupported: boolean;
  certificates: { fingerprint: string; notBefore: number; notAfter: number; status: string }[];
  endpoints: Record<string, string>;
  mappers: { name: string; userAttribute: string; sourceKind: string; attributeName: string }[];
  maintenanceCapabilities: MaintenanceCapability[];
};

/** Redacted link representation. The raw URL appears only in the create response. */
export type SetupLink = {
  id: string;
  provisioningOffered?: boolean;
  provisioningEnabled?: boolean;
  provisioningWithdrawn?: boolean;
  /** Offered SCIM token scopes, such as get:users. */
  provisioningScopes?: string[];
  connectionDisplayName?: string | null;
  showOnLoginPage?: boolean;
  profileId?: string;
  profileRevision?: number;
  requireTwoSuccessfulTests?: boolean;
  purpose?: SetupLinkPurpose;
  targetIdentityProviderAlias?: string;
  connectionId?: string;
  organizationId?: string;
  organizationIds?: string[];
  organizationDisplayName?: string;
  allowedProviderTypes: string[];
  pendingIdentityProviderAlias?: string;
  createdByUserId?: string;
  createdByUsername?: string;
  createdAt: number;
  expiresAt: number;
  usedAt?: number;
  revokedAt?: number;
  status: SetupStatus;
  lastError?: string;
  ticket?: string;
  setupUrl?: string;
};

/** Public link-creation boundary; aliases never carry target authority. */
/** Auth0-style token scopes (get|post|put|patch|delete : users|groups) and a lifetime of 1 to 366 days. */
export type ProvisioningOffer = { scopes: string[]; tokenLifetimeDays: number };
export type CreateLinkRequest = {
  provisioning?: ProvisioningOffer;
  /** New connections: the issuer's display name (defaults to the single organization's name). */
  connectionDisplayName?: string;
  /** New connections: show as a login-page button (default off, like Auth0). */
  showOnLoginPage?: boolean;
  profileId?: string;
  profileRevision?: number;
  requireTwoSuccessfulTests?: boolean;
  purpose?: SetupLinkPurpose;
  targetIdentityProviderId?: string;
  organizationId?: string;
  organizationIds?: string[];
  allowedProviderTypes?: string[];
  expirationSeconds?: number;
};

export type OrganizationSummary = {
  id: string;
  name: string;
  alias?: string;
  domains: string[];
};

export type IdentityProviderTargetSummary = {
  id: string;
  alias: string;
  displayName?: string;
  providerType: string;
  organizationId?: string;
  organizationIds?: string[];
  /** Provisioning is already on (or being set up) for this connection. */
  provisioned?: boolean;
};

export type ConnectionSummary = {
  id: string; alias: string; displayName?: string; providerType: string;
  organizationIds: string[]; shared: boolean; updateAllowed: boolean; enabled: boolean; linkOrganizationsAllowed?: boolean;
  provisioningState?: string | null; provisioningTokenExpiresAt?: number | null; provisioningConnectionId?: string | null;
};
export type ConnectionQuery = { organizationId?: string; realmOnly?: boolean; search?: string; first?: number; max?: number };
export type PagedConnections = { items: ConnectionSummary[]; total: number; first: number; max: number };

export type PagedLinks = {
  items: SetupLink[];
  total: number;
  first: number;
  max: number;
};

export type RealmSummary = {
  realm: string;
  displayName?: string;
  enabled: boolean;
};

export const ALL_PROVIDER_TYPES = ["saml", "oidc"] as const;
export type ProviderType = (typeof ALL_PROVIDER_TYPES)[number];

export type Protocol = "saml" | "oidc";
export type MappingSource = { kind: "OIDC_CLAIM" | "SAML_ATTRIBUTE_NAME" | "SAML_ATTRIBUTE_FRIENDLY_NAME"; name: string };
export type MappingRule = { id: string; label: string; target: string; required: boolean; sourceEditable: boolean; defaultSourceByProtocol: Partial<Record<Protocol, MappingSource>> };
export type SetupPolicy = {
  schemaVersion: 1 | 2;
  allowedProtocols: Protocol[];
  allowedProviderIds: string[];
  allowedOidcAuthMethods: ("client_secret_post" | "client_secret_basic" | "client_secret_jwt" | "private_key_jwt")[];
  defaultTtlSeconds: number;
  maxTtlSeconds: number;
  requireTwoSuccessfulTests: boolean;
  allowDraftCorrections: boolean;
  mappings: MappingRule[];
  additionalMappings?: MappingRule[];
  branding: {
    name: string;
    logoAssetId: string | null;
    accent: string;
    headerColor?: string | null;
    welcomeHeading?: string | null;
    welcomeText?: string | null;
    /** Optional plain text shown before setup starts. */
    introduction?: string | null;
  };
  completion: { supportUrl: string | null; returnUrl: string | null };
  maintenanceCapabilities: MaintenanceCapability[];
  domains: { verificationRequired: boolean; routingPublicationAllowed: boolean };
};
export type ProfileSummary = { id: string; name: string; enabled: boolean; revision: number; version: number; scope?: "REALM" | "INSTANCE" };
export type ProfileView = ProfileSummary & { policy: SetupPolicy; policyHash: string };
export type ProfilePreview = { profileId: string | null; profileRevision: number; policy: SetupPolicy; policyHash: string; ttlSeconds: number };
export type ProfilePreviewRequest = { purpose?: "CREATE" | "MAINTAIN"; organizationId?: string; organizationIds?: string[]; revision?: number; protocols?: Protocol[]; ttlSeconds?: number; requireTwoSuccessfulTests?: boolean };
export type ProfileSettings = {
  completionOrigins: string[]; defaultProfileId: string | null; defaultProfileRevision: number | null;
  supportUrl?: string | null; returnUrl?: string | null;
  inheritedSupportUrl?: string | null; inheritedReturnUrl?: string | null;
  effectiveCompletionOrigins?: string[];
  inheritedDefaultProfileId?: string | null; inheritedDefaultProfileRevision?: number | null; inheritedDefaultProfileName?: string | null;
  approvedMappingFields?: string[]; availableMappingFields?: string[];
};
export type BrandAsset = { id: string; mimeType: string; width: number; height: number; hash: string };
export type OutboxStatus = {
  pending: number; retrying: number; leased: number; delivered: number; failed: number; expired: number;
  oldestOutstandingAt: number | null; oldestOutstandingAgeSeconds: number;
  enabledDestinations: number; totalDestinations: number;
  policy: { historyDays: number; expiryDays: number; enabledTargetLimit: number; totalTargetLimit: number;
    workers: number; cleanupBatch: number; maxAttemptsPerRun: number; runBudgetSeconds: number;
    cleanupIntervalSeconds: number; dispatchIntervalSeconds: number };
};
export type IntegrationEvent = { id: string; realmId: string; organizationId: string | null; resourceId: string; category: string; status: string; revision: number; policyRevision: number; occurredAt: number };
export type DeliveryStatus = { id: string; eventId: string; organizationId: string | null; webhookId: string; state: string; attempts: number; occurredAt: number; nextAttemptAt: number; lastHttpStatus: number | null };


export type RealmNotificationState = { configured: boolean; id: string | null; revision: number; url: string | null; available: boolean };
export type NotificationUpdate = { expectedId: string | null; expectedRevision: number; url: string | null };
export type OutboxPolicy = OutboxStatus["policy"];
export type DeploymentConfiguration = {
  developmentMode: boolean; organizationsEnabled: boolean; publicHttps: boolean;
  sharedRateKeyConfigured: boolean; webhookEncryptionKeyConfigured: boolean; approvedNotificationOrigins: string[];
  rates: { exchangePerMinute: number; sessionPerMinute: number };
  outbox: OutboxPolicy;
};
export type PluginConfiguration = { schemaVersion: 1; keycloakVersion: string; pluginVersion: string; realmName: string; setupBaseUrl: string; profileSettings: ProfileSettings; notification: RealmNotificationState; deployment: DeploymentConfiguration };
