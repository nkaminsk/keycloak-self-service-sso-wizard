/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.models.invitations;

import java.util.List;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;

/**
 * Storage-neutral model of a self-service identity provider setup link. Only the {@link #tokenHash hash} of
 * the opaque setup token is ever stored; the raw token is never persisted.
 */
public class IdentityProviderSetupLink {
    /** Marks a provider as an invitation-owned draft, including when the value is empty. */
    public static final String SETUP_LINK_ID_CONFIG_KEY = "kc.setup.link.id";
    public static final String NETWORK_GUARD_CONFIG_KEY = "idp.setup.networkGuard";
    /**
     * Marks a live connection whose trust was established through a setup link. Organization issuers without
     * native identity-provider authority may issue update links only for connections carrying this marker.
     * Realm owners can add or remove it natively to opt a connection in or out of delegated updates.
     */
    public static final String DELEGATED_UPDATES_CONFIG_KEY = "kc.setup.delegated-updates";

    private String id;
    private String realmId;
    private String tokenHash;
    private String sessionTokenHash;
    private String csrfTokenHash;
    private Integer exchangedAt;
    private Integer sessionExpiresAt;
    private SetupLinkPurpose purpose = SetupLinkPurpose.CREATE;
    private boolean requireTwoSuccessfulTests;
    private String profileId;
    private Integer profileRevision;
    private String policySnapshotJson;
    private String maintenancePlanJson;
    private Long targetUpdateRevision;
    public Long getTargetUpdateRevision() { return targetUpdateRevision; }
    public void setTargetUpdateRevision(Long value) { targetUpdateRevision = value; }
    public String getMaintenancePlanJson() { return maintenancePlanJson; }
    public void setMaintenancePlanJson(String value) { maintenancePlanJson = value; }
    private String policyHash;
    public String getProfileId() { return profileId; }
    public void setProfileId(String value) { profileId = value; }
    public Integer getProfileRevision() { return profileRevision; }
    public void setProfileRevision(Integer value) { profileRevision = value; }
    public String getPolicySnapshotJson() { return policySnapshotJson; }
    public void setPolicySnapshotJson(String value) { policySnapshotJson = value; }
    public String getPolicyHash() { return policyHash; }
    public void setPolicyHash(String value) { policyHash = value; }
    private String activationPolicyJson;
    public String getActivationPolicyJson(){return activationPolicyJson;}
    public void setActivationPolicyJson(String value){activationPolicyJson=value;}
    private String targetProviderInternalId;
    /** Display alias frozen when an existing-provider link is issued; never used for authorization. */
    private String targetProviderAliasSnapshot;
    private String targetProviderFingerprint;
    private String targetProviderOrganizationId;
    private long version;
    private String organizationId;
    private java.util.Set<String> organizationIds = java.util.Set.of();
    public java.util.Set<String> getOrganizationIds() {
        return organizationIds.isEmpty() && organizationId != null && !organizationId.isBlank()
                ? java.util.Set.of(organizationId) : organizationIds;
    }
    public void setOrganizationIds(java.util.Set<String> ids) {
        organizationIds = java.util.Set.copyOf(ids);
        organizationId = ids.size() == 1 ? ids.iterator().next() : null;
    }
    public boolean isShared() { return getOrganizationIds().size() > 1; }
    private List<String> allowedProviderTypes;
    private List<String> allowedDomains;
    private String pendingIdentityProviderAlias;
    private String pendingProviderInternalId;
    private long draftRevision;
    private String probeGeneration;
    private String testConfigurationDigest;
    public String getPendingProviderInternalId() { return pendingProviderInternalId; }
    public void setPendingProviderInternalId(String value) { pendingProviderInternalId = value; }
    public long getDraftRevision() { return draftRevision; }
    public void setDraftRevision(long value) { draftRevision = value; }
    public String getProbeGeneration() { return probeGeneration; }
    public void setProbeGeneration(String value) { probeGeneration = value; }
    public String getTestConfigurationDigest() { return testConfigurationDigest; }
    public void setTestConfigurationDigest(String value) { testConfigurationDigest = value; }
    private String createdByUserId;
    private int createdAt;
    private int expiresAt;
    private Integer usedAt;
    private Integer revokedAt;
    private IdentityProviderSetupStatus status;
    private String lastError;
    private String completionResult;
    private IdentityProviderSetupStatus activationPredecessor;
    private Integer activatingAt;

    public String getId() {
        return id;
    }

    private boolean provisioningOffered;
    private Integer provisioningWithdrawnAt;
    private String provisioningScopes;
    private Integer provisioningTokenDays;
    private String provisioningConnectionId;
    public boolean isProvisioningOffered() { return provisioningOffered; }
    public void setProvisioningOffered(boolean value) { provisioningOffered = value; }
    public Integer getProvisioningWithdrawnAt() { return provisioningWithdrawnAt; }
    public void setProvisioningWithdrawnAt(Integer value) { provisioningWithdrawnAt = value; }
    private String connectionDisplayName;
    private boolean showOnLogin;
    /** The issuer's display name for a new connection (Auth0 ticket display name); null leaves Keycloak's default. */
    public String getConnectionDisplayName() { return connectionDisplayName; }
    public void setConnectionDisplayName(String value) { connectionDisplayName = value; }
    /** Whether the issuer shows the new connection as a login-page button (Auth0 default: off). */
    public boolean isShowOnLogin() { return showOnLogin; }
    public void setShowOnLogin(boolean value) { showOnLogin = value; }
    /** Canonical SCIM token scopes the link offers (see ProvisioningScopes). */
    public String getProvisioningScopes() { return provisioningScopes; }
    public void setProvisioningScopes(String value) { provisioningScopes = value; }
    public Integer getProvisioningTokenDays() { return provisioningTokenDays; }
    public void setProvisioningTokenDays(Integer value) { provisioningTokenDays = value; }
    public String getProvisioningConnectionId() { return provisioningConnectionId; }
    public void setProvisioningConnectionId(String value) { provisioningConnectionId = value; }
    public boolean isRequireTwoSuccessfulTests() { return requireTwoSuccessfulTests; }
    public void setRequireTwoSuccessfulTests(boolean value) { requireTwoSuccessfulTests = value; }

    public void setId(String id) {
        this.id = id;
    }

    public String getRealmId() {
        return realmId;
    }

    public void setRealmId(String realmId) {
        this.realmId = realmId;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public void setTokenHash(String tokenHash) {
        this.tokenHash = tokenHash;
    }

    public String getSessionTokenHash() {
        return sessionTokenHash;
    }

    public void setSessionTokenHash(String sessionTokenHash) {
        this.sessionTokenHash = sessionTokenHash;
    }

    public String getCsrfTokenHash() {
        return csrfTokenHash;
    }

    public void setCsrfTokenHash(String csrfTokenHash) {
        this.csrfTokenHash = csrfTokenHash;
    }

    public Integer getExchangedAt() {
        return exchangedAt;
    }

    public void setExchangedAt(Integer exchangedAt) {
        this.exchangedAt = exchangedAt;
    }

    public Integer getSessionExpiresAt() {
        return sessionExpiresAt;
    }

    public void setSessionExpiresAt(Integer sessionExpiresAt) {
        this.sessionExpiresAt = sessionExpiresAt;
    }

    public SetupLinkPurpose getPurpose() {
        return purpose;
    }

    public void setPurpose(SetupLinkPurpose purpose) {
        this.purpose = purpose;
    }

    public String getTargetProviderInternalId() {
        return targetProviderInternalId;
    }

    public void setTargetProviderInternalId(String targetProviderInternalId) {
        this.targetProviderInternalId = targetProviderInternalId;
    }

    public String getTargetProviderAliasSnapshot() {
        return targetProviderAliasSnapshot;
    }

    public void setTargetProviderAliasSnapshot(String targetProviderAliasSnapshot) {
        this.targetProviderAliasSnapshot = targetProviderAliasSnapshot;
    }

    public String getTargetProviderFingerprint() {
        return targetProviderFingerprint;
    }

    public void setTargetProviderFingerprint(String targetProviderFingerprint) {
        this.targetProviderFingerprint = targetProviderFingerprint;
    }

    public String getTargetProviderOrganizationId() {
        return targetProviderOrganizationId;
    }

    public void setTargetProviderOrganizationId(String targetProviderOrganizationId) {
        this.targetProviderOrganizationId = targetProviderOrganizationId;
    }

    public long getVersion() {
        return version;
    }

    public void setVersion(long version) {
        this.version = version;
    }

    public String getOrganizationId() {
        return organizationId;
    }

    public void setOrganizationId(String organizationId) {
        this.organizationId = organizationId;
        organizationIds = organizationId == null || organizationId.isBlank()
                ? java.util.Set.of() : java.util.Set.of(organizationId);
    }

    public List<String> getAllowedProviderTypes() {
        return allowedProviderTypes;
    }

    public void setAllowedProviderTypes(List<String> allowedProviderTypes) {
        this.allowedProviderTypes = allowedProviderTypes;
    }

    public List<String> getAllowedDomains() {
        return allowedDomains;
    }

    public void setAllowedDomains(List<String> allowedDomains) {
        this.allowedDomains = allowedDomains;
    }

    public String getPendingIdentityProviderAlias() {
        return pendingIdentityProviderAlias;
    }

    public void setPendingIdentityProviderAlias(String pendingIdentityProviderAlias) {
        this.pendingIdentityProviderAlias = pendingIdentityProviderAlias;
    }

    public String getCreatedByUserId() {
        return createdByUserId;
    }

    public void setCreatedByUserId(String createdByUserId) {
        this.createdByUserId = createdByUserId;
    }

    public int getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(int createdAt) {
        this.createdAt = createdAt;
    }

    public int getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(int expiresAt) {
        this.expiresAt = expiresAt;
    }

    public Integer getUsedAt() {
        return usedAt;
    }

    public void setUsedAt(Integer usedAt) {
        this.usedAt = usedAt;
    }

    public Integer getRevokedAt() {
        return revokedAt;
    }

    public void setRevokedAt(Integer revokedAt) {
        this.revokedAt = revokedAt;
    }

    public IdentityProviderSetupStatus getStatus() {
        return status;
    }

    public void setStatus(IdentityProviderSetupStatus status) {
        this.status = status;
    }

    public String getLastError() {
        return lastError;
    }

    public void setLastError(String lastError) {
        this.lastError = lastError;
    }

    public String getCompletionResult() {
        return completionResult;
    }

    public void setCompletionResult(String completionResult) {
        this.completionResult = completionResult;
    }

    public IdentityProviderSetupStatus getActivationPredecessor() {
        return activationPredecessor;
    }

    public void setActivationPredecessor(IdentityProviderSetupStatus activationPredecessor) {
        this.activationPredecessor = activationPredecessor;
    }

    public Integer getActivatingAt() {
        return activatingAt;
    }

    public void setActivatingAt(Integer activatingAt) {
        this.activatingAt = activatingAt;
    }

    /**
     * @return {@code true} if this link is scoped to a single organization.
     */
    public boolean isOrganizationScoped() {
        return !getOrganizationIds().isEmpty();
    }

    /**
     * @return {@code true} if this link rotates the security material of an existing provider rather than
     * creating a new one.
     */
    public boolean isSecurityUpdate() {
        return purpose == SetupLinkPurpose.ROTATE_CREDENTIALS || purpose == SetupLinkPurpose.MAINTAIN;
    }
}
