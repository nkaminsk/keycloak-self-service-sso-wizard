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
import java.util.LinkedHashMap;
import java.util.Map;
import com.fasterxml.jackson.annotation.JsonAnySetter;

/**
 * Admin request payload used to create a self-service identity provider setup link.
 */
public class CreateIdentityProviderSetupLinkRequest {

    /**
     * What the link lets the setup user do: {@code CREATE} a new provider (default) or {@code ROTATE_CREDENTIALS}
     * to rotate the security material of an existing provider. When {@code null}/blank, defaults to {@code CREATE}.
     */
    private String purpose;
    /** Issuer-controlled activation requirement, for either purpose. Omitted values remain optional. */
    private boolean requireTwoSuccessfulTests;

    public boolean isRequireTwoSuccessfulTests() { return requireTwoSuccessfulTests; }
    public void setRequireTwoSuccessfulTests(boolean value) { requireTwoSuccessfulTests = value; }

    /**
     * For a {@code ROTATE_CREDENTIALS} link, the immutable internal ID of the existing provider the setup user may
     * rotate. Required for update links and rejected for create links. Aliases are never authorization inputs.
     */
    private String targetIdentityProviderId;

    /**
     * Optional organization id to which the resulting identity provider must be linked on activation.
     * When {@code null}, the link is unscoped and the setup user cannot link the provider to any organization.
     */
    private String organizationId;
    private List<String> organizationIds;
    public List<String> getOrganizationIds() { return organizationIds; }
    public void setOrganizationIds(List<String> value) { organizationIds = value; }

    /**
     * The provider types (e.g. {@code saml}) the setup user is allowed to configure. For CREATE links an empty
     * list defaults to SAML and OIDC; rotation links are always locked to their target's protocol.
     */
    private List<String> allowedProviderTypes;

    /**
     * Optional lifetime, in seconds, for the generated link. When {@code null}, a server default is used.
     */
    private Integer expirationSeconds;
    /** Optional published owner profile. Omission resolves the owner's default revision. */
    private String profileId;
    private Integer profileRevision;
    public String getProfileId() { return profileId; }
    public void setProfileId(String value) { profileId = value; }
    public Integer getProfileRevision() { return profileRevision; }
    public void setProfileRevision(Integer value) { profileRevision = value; }
    /** Optional SCIM provisioning offer for a new single-organization connection. */
    private ProvisioningOffer provisioning;
    /** New connections only: the display name the issuer gives the connection (plain text, up to 80 characters). */
    private String connectionDisplayName;
    /** New connections only: show the connection as a login-page button (default off, like Auth0). */
    private Boolean showOnLoginPage;
    public String getConnectionDisplayName() { return connectionDisplayName; }
    public void setConnectionDisplayName(String value) { connectionDisplayName = value; }
    public Boolean getShowOnLoginPage() { return showOnLoginPage; }
    public void setShowOnLoginPage(Boolean value) { showOnLoginPage = value; }
    public ProvisioningOffer getProvisioning() { return provisioning; }
    public void setProvisioning(ProvisioningOffer value) { provisioning = value; }

    public static class ProvisioningOffer {
        /** Auth0-style scopes such as {@code get:users}; null means every user operation. */
        private List<String> scopes;
        private Integer tokenLifetimeDays;
        private final Map<String, Object> unknown = new LinkedHashMap<>();
        public List<String> getScopes() { return scopes; }
        public void setScopes(List<String> value) { scopes = value; }
        public Integer getTokenLifetimeDays() { return tokenLifetimeDays; }
        public void setTokenLifetimeDays(Integer value) { tokenLifetimeDays = value; }
        @JsonAnySetter public void captureUnknown(String name, Object value) { unknown.put(name, value); }
        public boolean hasUnknownFields() { return !unknown.isEmpty(); }
    }

    private final Map<String, Object> unknown = new LinkedHashMap<>();
    @JsonAnySetter public void captureUnknown(String name, Object value) { unknown.put(name, value); }
    public void validateNoUnknownFields() {
        if (!unknown.isEmpty() || provisioning != null && provisioning.hasUnknownFields())
            throw new IllegalArgumentException("Unknown setup-link request field");
    }

    public String getPurpose() {
        return purpose;
    }

    public void setPurpose(String purpose) {
        this.purpose = purpose;
    }

    public String getTargetIdentityProviderId() {
        return targetIdentityProviderId;
    }

    public void setTargetIdentityProviderId(String targetIdentityProviderId) {
        this.targetIdentityProviderId = targetIdentityProviderId;
    }

    public String getOrganizationId() {
        return organizationId;
    }

    public void setOrganizationId(String organizationId) {
        this.organizationId = organizationId;
    }

    public List<String> getAllowedProviderTypes() {
        return allowedProviderTypes;
    }

    public void setAllowedProviderTypes(List<String> allowedProviderTypes) {
        this.allowedProviderTypes = allowedProviderTypes;
    }


    public Integer getExpirationSeconds() {
        return expirationSeconds;
    }

    public void setExpirationSeconds(Integer expirationSeconds) {
        this.expirationSeconds = expirationSeconds;
    }
}
