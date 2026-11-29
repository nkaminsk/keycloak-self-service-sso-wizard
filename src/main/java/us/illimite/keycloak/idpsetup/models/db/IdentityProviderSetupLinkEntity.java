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
package us.illimite.keycloak.idpsetup.models.db;

import jakarta.persistence.Access;
import jakarta.persistence.AccessType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.NamedQueries;
import jakarta.persistence.NamedQuery;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

/**
 * Persistent representation of a self-service identity provider setup link.
 * <p>
 * Only the {@code TOKEN_HASH} of the opaque setup token is stored - never the raw token. Existing-provider
 * maintenance is bound to an immutable internal provider ID and structural fingerprint; aliases are retained
 * only as display data.
 */
@Entity
@Table(name = "IDENTITY_PROVIDER_SETUP_LINK")
@NamedQueries({
        @NamedQuery(name = "findIdpSetupLinkByTokenHash", query = "select l from IdentityProviderSetupLinkEntity l where l.realmId = :realmId and l.tokenHash = :tokenHash"),
        @NamedQuery(name = "findIdpSetupLinkBySessionHash", query = "select l from IdentityProviderSetupLinkEntity l where l.realmId = :realmId and l.sessionTokenHash = :sessionTokenHash"),
        @NamedQuery(name = "deleteIdpSetupLinksByRealm", query = "delete from IdentityProviderSetupLinkEntity l where l.realmId = :realmId"),
        @NamedQuery(name = "startIdpSetupLinkDraft", query = "update IdentityProviderSetupLinkEntity l set l.status = :draft, l.pendingIdentityProviderAlias = :alias, l.version = l.version + 1 where l.id = :id and l.status = :active")
})
public class IdentityProviderSetupLinkEntity {

    @Id
    @Column(name = "ID", length = 36)
    @Access(AccessType.PROPERTY)
    private String id;

    @Column(name = "REALM_ID", length = 36, nullable = false)
    private String realmId;

    @Column(name = "TOKEN_HASH", length = 160)
    private String tokenHash;

    @Column(name = "SESSION_TOKEN_HASH", length = 160)
    private String sessionTokenHash;

    @Column(name = "CSRF_TOKEN_HASH", length = 160)
    private String csrfTokenHash;

    @Column(name = "EXCHANGED_AT")
    private Integer exchangedAt;

    @Column(name = "SESSION_EXPIRES_AT")
    private Integer sessionExpiresAt;

    @Column(name = "PURPOSE", length = 32)
    private String purpose = "CREATE";

    @Column(name = "REQUIRE_TWO_SUCCESSFUL_TESTS", nullable = false)
    private boolean requireTwoSuccessfulTests;
    @Column(name = "PROVISIONING_OFFERED", nullable = false)
    private boolean provisioningOffered;
    @Column(name = "PROVISIONING_WITHDRAWN_AT")
    private Integer provisioningWithdrawnAt;
    /** The offered SCIM token scopes, canonical; empty unless provisioning is offered. */
    @Column(name = "PROVISIONING_SCOPES", length = 160)
    private String provisioningScopes;
    @Column(name = "PROVISIONING_TOKEN_DAYS")
    private Integer provisioningTokenDays;
    @Column(name = "PROVISIONING_CONNECTION_ID", length = 36)
    private String provisioningConnectionId;
    public boolean isProvisioningOffered() { return provisioningOffered; }
    public void setProvisioningOffered(boolean value) { provisioningOffered = value; }
    public Integer getProvisioningWithdrawnAt() { return provisioningWithdrawnAt; }
    public void setProvisioningWithdrawnAt(Integer value) { provisioningWithdrawnAt = value; }
    @Column(name = "CONNECTION_DISPLAY_NAME", length = 80)
    private String connectionDisplayName;
    @Column(name = "SHOW_ON_LOGIN", nullable = false)
    private boolean showOnLogin;
    public String getConnectionDisplayName() { return connectionDisplayName; }
    public void setConnectionDisplayName(String value) { connectionDisplayName = value; }
    public boolean isShowOnLogin() { return showOnLogin; }
    public void setShowOnLogin(boolean value) { showOnLogin = value; }
    public String getProvisioningScopes() { return provisioningScopes; }
    public void setProvisioningScopes(String value) { provisioningScopes = value; }
    public Integer getProvisioningTokenDays() { return provisioningTokenDays; }
    public void setProvisioningTokenDays(Integer value) { provisioningTokenDays = value; }
    public String getProvisioningConnectionId() { return provisioningConnectionId; }
    public void setProvisioningConnectionId(String value) { provisioningConnectionId = value; }
    @Column(name = "PROFILE_ID", length = 36)
    private String profileId;
    @Column(name = "PROFILE_REVISION")
    private Integer profileRevision;
    @Column(name = "POLICY_SNAPSHOT_JSON", columnDefinition = "TEXT")
    private String policySnapshotJson;
    @Column(name = "MAINTENANCE_PLAN_JSON", columnDefinition = "TEXT")
    private String maintenancePlanJson;
    @Column(name = "TARGET_UPDATE_REVISION")
    private Long targetUpdateRevision;
    public Long getTargetUpdateRevision() { return targetUpdateRevision; }
    public void setTargetUpdateRevision(Long value) { targetUpdateRevision = value; }
    public String getMaintenancePlanJson() { return maintenancePlanJson; }
    public void setMaintenancePlanJson(String value) { maintenancePlanJson = value; }
    @Column(name = "POLICY_HASH", length = 64)
    private String policyHash;
    public String getProfileId() { return profileId; }
    public void setProfileId(String value) { profileId = value; }
    public Integer getProfileRevision() { return profileRevision; }
    public void setProfileRevision(Integer value) { profileRevision = value; }
    public String getPolicySnapshotJson() { return policySnapshotJson; }
    public void setPolicySnapshotJson(String value) { policySnapshotJson = value; }
    public String getPolicyHash() { return policyHash; }
    public void setPolicyHash(String value) { policyHash = value; }
    @Column(name = "ACTIVATION_POLICY", columnDefinition = "TEXT")
    private String activationPolicyJson;
    public String getActivationPolicyJson(){return activationPolicyJson;}
    public void setActivationPolicyJson(String value){activationPolicyJson=value;}

    public boolean isRequireTwoSuccessfulTests() { return requireTwoSuccessfulTests; }
    public void setRequireTwoSuccessfulTests(boolean value) { requireTwoSuccessfulTests = value; }

    @Column(name = "TARGET_IDP_INTERNAL_ID", length = 36)
    private String targetProviderInternalId;

    @Column(name = "TARGET_IDP_ALIAS_SNAPSHOT", length = 255)
    private String targetProviderAliasSnapshot;

    @Column(name = "TARGET_IDP_FINGERPRINT", length = 128)
    private String targetProviderFingerprint;

    @Column(name = "TARGET_IDP_ORG_ID", length = 255)
    private String targetProviderOrganizationId;

    @Version
    @Column(name = "ROW_VERSION", nullable = false)
    private long version;

    @Column(name = "ORGANIZATION_ID", length = 255)
    private String organizationId;

    @jakarta.persistence.ElementCollection
    @org.hibernate.annotations.BatchSize(size = 100)
    @jakarta.persistence.CollectionTable(name = "IDP_SETUP_LINK_ORG",
            joinColumns = @jakarta.persistence.JoinColumn(name = "LINK_ID"))
    @Column(name = "ORGANIZATION_ID", length = 255, nullable = false)
    private java.util.Set<String> organizationIds = new java.util.HashSet<>();
    public java.util.Set<String> getOrganizationIds() { return organizationIds; }
    public void setOrganizationIds(java.util.Set<String> value) {
        organizationIds.clear();
        organizationIds.addAll(value);
    }

    @Column(name = "ALLOWED_PROVIDER_TYPES", columnDefinition = "TEXT")
    private String allowedProviderTypesJson;

    @Column(name = "ALLOWED_DOMAINS", columnDefinition = "TEXT")
    private String allowedDomainsJson;

    @Column(name = "PENDING_IDP_ALIAS", length = 255)
    private String pendingIdentityProviderAlias;
    @Column(name = "PENDING_IDP_INTERNAL_ID", length = 36)
    private String pendingProviderInternalId;
    @Column(name = "DRAFT_REVISION", nullable = false)
    private long draftRevision;
    @Column(name = "PROBE_GENERATION", length = 128)
    private String probeGeneration;
    @Column(name = "TEST_CONFIG_DIGEST", length = 64)
    private String testConfigurationDigest;
    public String getPendingProviderInternalId() { return pendingProviderInternalId; }
    public void setPendingProviderInternalId(String value) { pendingProviderInternalId = value; }
    public long getDraftRevision() { return draftRevision; }
    public void setDraftRevision(long value) { draftRevision = value; }
    public String getProbeGeneration() { return probeGeneration; }
    public void setProbeGeneration(String value) { probeGeneration = value; }
    public String getTestConfigurationDigest() { return testConfigurationDigest; }
    public void setTestConfigurationDigest(String value) { testConfigurationDigest = value; }

    @Column(name = "CREATED_BY_USER_ID", length = 255)
    private String createdByUserId;

    @Column(name = "CREATED_AT", nullable = false)
    private int createdAt;

    @Column(name = "EXPIRES_AT", nullable = false)
    private int expiresAt;

    @Column(name = "USED_AT")
    private Integer usedAt;

    @Column(name = "REVOKED_AT")
    private Integer revokedAt;

    @Column(name = "STATUS", length = 32, nullable = false)
    private String status;

    @Column(name = "LAST_ERROR", columnDefinition = "TEXT")
    private String lastError;

    @Column(name = "COMPLETION_RESULT", length = 1024)
    private String completionResult;

    @Column(name = "ACTIVATION_PREDECESSOR", length = 32)
    private String activationPredecessor;

    @Column(name = "ACTIVATING_AT")
    private Integer activatingAt;

    public String getId() {
        return id;
    }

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

    public String getPurpose() {
        return purpose;
    }

    public void setPurpose(String purpose) {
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
        organizationIds.clear();
        if (organizationId != null && !organizationId.isBlank()) organizationIds.add(organizationId);
    }

    public String getAllowedProviderTypesJson() {
        return allowedProviderTypesJson;
    }

    public void setAllowedProviderTypesJson(String allowedProviderTypesJson) {
        this.allowedProviderTypesJson = allowedProviderTypesJson;
    }

    public String getAllowedDomainsJson() {
        return allowedDomainsJson;
    }

    public void setAllowedDomainsJson(String allowedDomainsJson) {
        this.allowedDomainsJson = allowedDomainsJson;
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

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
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

    public String getActivationPredecessor() {
        return activationPredecessor;
    }

    public void setActivationPredecessor(String activationPredecessor) {
        this.activationPredecessor = activationPredecessor;
    }

    public Integer getActivatingAt() {
        return activatingAt;
    }

    public void setActivatingAt(Integer activatingAt) {
        this.activatingAt = activatingAt;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof IdentityProviderSetupLinkEntity)) return false;

        IdentityProviderSetupLinkEntity that = (IdentityProviderSetupLinkEntity) o;
        return id != null && id.equals(that.id);
    }

    @Override
    public int hashCode() {
        return id == null ? 0 : id.hashCode();
    }
}
