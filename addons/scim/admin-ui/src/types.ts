export type OrganizationSummary = { id: string; name: string };
export type RealmSummary = { id: string; realm: string; displayName?: string };
export type IdentityProviderTargetSummary = { id: string; alias: string; displayName?: string | null };
export type ProvisioningConnection = { id: string; organizationId: string; targetProviderId: string | null; clientId: string | null; state: string; usersAllowed: boolean; groupsAllowed: boolean; externalIdIsBrokerSubject: boolean; version: number };
export type ProvisioningCredential = { id: string; expiresAt: number; revoked: boolean };
export type RevealedCredential = { id: string; secret: string; expiresAt: number };
