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
package us.illimite.keycloak.idpsetup.representations;

import java.util.List;

/**
 * Admin-facing representation of a self-service identity provider setup link.
 * <p>
 * The opaque setup token is never returned by list/get operations - only its hash is persisted. The raw
 * {@link #ticket} and ready-to-share {@link #setupUrl} are populated exactly once, in the response to the
 * creation request, and are not recoverable afterwards.
 */
public class IdentityProviderSetupLinkRepresentation {

    private String id;
    private SetupLinkPurpose purpose;
    private boolean requireTwoSuccessfulTests;
    private String profileId;
    private Integer profileRevision;
    public String getProfileId() { return profileId; }
    public void setProfileId(String value) { profileId = value; }
    public Integer getProfileRevision() { return profileRevision; }
    public void setProfileRevision(Integer value) { profileRevision = value; }

    private boolean provisioningOffered;
    private boolean provisioningWithdrawn;
    private java.util.List<String> provisioningScopes;
    private String connectionDisplayName;
    private boolean showOnLoginPage;
    public String getConnectionDisplayName() { return connectionDisplayName; }
    public void setConnectionDisplayName(String value) { connectionDisplayName = value; }
    public boolean isShowOnLoginPage() { return showOnLoginPage; }
    public void setShowOnLoginPage(boolean value) { showOnLoginPage = value; }
    private boolean provisioningEnabled;
    public boolean isProvisioningOffered() { return provisioningOffered; }
    public void setProvisioningOffered(boolean value) { provisioningOffered = value; }
    public boolean isProvisioningWithdrawn() { return provisioningWithdrawn; }
    public void setProvisioningWithdrawn(boolean value) { provisioningWithdrawn = value; }
    public java.util.List<String> getProvisioningScopes() { return provisioningScopes; }
    public void setProvisioningScopes(java.util.List<String> value) { provisioningScopes = value; }
    public boolean isProvisioningEnabled() { return provisioningEnabled; }
    public void setProvisioningEnabled(boolean value) { provisioningEnabled = value; }
    public boolean isRequireTwoSuccessfulTests() { return requireTwoSuccessfulTests; }
    public void setRequireTwoSuccessfulTests(boolean value) { requireTwoSuccessfulTests = value; }
    /** For a {@link SetupLinkPurpose#ROTATE_CREDENTIALS} link, the display alias of the provider it rotates. */
    private String targetIdentityProviderAlias;
    /** Immutable native connection identity: the existing target for updates, or the created provider for CREATE. */
    private String connectionId;
    private String organizationId;
    private java.util.List<String> organizationIds = java.util.List.of();
    public java.util.List<String> getOrganizationIds() { return organizationIds; }
    public void setOrganizationIds(java.util.List<String> value) { organizationIds = java.util.List.copyOf(value); }
    private String organizationDisplayName;
    private List<String> allowedProviderTypes;
    private String pendingIdentityProviderAlias;
    private String createdByUserId;
    /** Username of the creating admin, resolved from {@link #createdByUserId} for display. May be null. */
    private String createdByUsername;
    private int createdAt;
    private int expiresAt;
    private Integer usedAt;
    private Integer revokedAt;
    private IdentityProviderSetupStatus status;
    private String lastError;

    /** Raw opaque token. Only set on the creation response. */
    private String ticket;
    /** Full URL the setup user should open. Only set on the creation response. */
    private String setupUrl;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public SetupLinkPurpose getPurpose() {
        return purpose;
    }

    public void setPurpose(SetupLinkPurpose purpose) {
        this.purpose = purpose;
    }

    public String getTargetIdentityProviderAlias() {
        return targetIdentityProviderAlias;
    }

    public void setTargetIdentityProviderAlias(String targetIdentityProviderAlias) {
        this.targetIdentityProviderAlias = targetIdentityProviderAlias;
    }

    public String getConnectionId() {
        return connectionId;
    }

    public void setConnectionId(String connectionId) {
        this.connectionId = connectionId;
    }

    public String getOrganizationId() {
        return organizationId;
    }

    public void setOrganizationId(String organizationId) {
        this.organizationId = organizationId;
    }

    public String getOrganizationDisplayName() {
        return organizationDisplayName;
    }

    public void setOrganizationDisplayName(String organizationDisplayName) {
        this.organizationDisplayName = organizationDisplayName;
    }

    public List<String> getAllowedProviderTypes() {
        return allowedProviderTypes;
    }

    public void setAllowedProviderTypes(List<String> allowedProviderTypes) {
        this.allowedProviderTypes = allowedProviderTypes;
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

    public String getCreatedByUsername() {
        return createdByUsername;
    }

    public void setCreatedByUsername(String createdByUsername) {
        this.createdByUsername = createdByUsername;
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

    public String getTicket() {
        return ticket;
    }

    public void setTicket(String ticket) {
        this.ticket = ticket;
    }

    public String getSetupUrl() {
        return setupUrl;
    }

    public void setSetupUrl(String setupUrl) {
        this.setupUrl = setupUrl;
    }
}
