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
import java.util.Set;
import us.illimite.keycloak.idpsetup.profile.SetupPolicy;
import us.illimite.keycloak.idpsetup.profile.RequiredClaimEvaluator;

/**
 * Public, ticket-scoped context returned to the external setup user. By design this representation never
 * exposes internal identifiers such as the organization id, the realm IdP list, or the generated provider alias.
 */
public class IdentityProviderSetupContextRepresentation {

    /** Whether the link creates a new provider or rotates the security of an existing one. */
    private SetupLinkPurpose purpose;
    private boolean requireTwoSuccessfulTests;
    private List<String> defaultMappingTargets;
    public List<String> getDefaultMappingTargets() { return defaultMappingTargets; }
    public void setDefaultMappingTargets(List<String> targets) { defaultMappingTargets = targets; }

    public boolean isRequireTwoSuccessfulTests() { return requireTwoSuccessfulTests; }
    public void setRequireTwoSuccessfulTests(boolean value) { requireTwoSuccessfulTests = value; }
    private boolean organizationScoped;
    private boolean shared;
    public boolean isShared() { return shared; }
    public void setShared(boolean value) { shared = value; }
    private String organizationDisplayName;
    private List<String> allowedProviderTypes;
    private boolean canChooseOrganization;
    private boolean canChooseExistingIdentityProvider;
    private boolean canEditAlias;

    /** Current lifecycle status, so the wizard can resume at the right step. */
    private IdentityProviderSetupStatus status;
    /** Whether a draft provider has already been created for this link. */
    private boolean draftCreated;
    /** The provider type of the draft, if one exists. */
    private String draftProviderType;
    /** Session endpoint for the POST that starts or restarts testing. */
    private String startTestUrl;
    public String getStartTestUrl() { return startTestUrl; }
    public void setStartTestUrl(String url) { startTestUrl = url; }
    /** First sign-in URL once testing has started. */
    private String testUrl;
    /**
     * Test URL that forces re-authentication at the identity provider. Used for the second probe login so that a
     * fresh identity-provider session is established - otherwise a transient identifier could be replayed from an
     * existing SSO session and look stable.
     */
    private String testReauthUrl;
    /** Broker callback URL (SAML ACS / OIDC redirect URI) for the pending draft provider, if one exists. */
    private String redirectUri;
    private SetupPolicy.Branding branding;
    private List<SetupPolicy.MappingRule> mappingRules;
    private Set<SetupPolicy.MaintenanceCapability> maintenanceCapabilities;
    private SetupPolicy.Completion completion;
    private boolean allowDraftCorrections;
    private Set<SetupPolicy.OidcAuthMethod> allowedOidcAuthMethods;
    private boolean provisioningOffered;
    private boolean provisioningWithdrawn;
    private boolean provisioningEnabled;
    private List<String> provisioningScopes;
    private String connectionDisplayName;
    private boolean showOnLoginPage;
    public String getConnectionDisplayName() { return connectionDisplayName; }
    public void setConnectionDisplayName(String value) { connectionDisplayName = value; }
    public boolean isShowOnLoginPage() { return showOnLoginPage; }
    public void setShowOnLoginPage(boolean value) { showOnLoginPage = value; }
    public boolean isProvisioningOffered() { return provisioningOffered; }
    public void setProvisioningOffered(boolean value) { provisioningOffered = value; }
    public boolean isProvisioningWithdrawn() { return provisioningWithdrawn; }
    public void setProvisioningWithdrawn(boolean value) { provisioningWithdrawn = value; }
    public boolean isProvisioningEnabled() { return provisioningEnabled; }
    public void setProvisioningEnabled(boolean value) { provisioningEnabled = value; }
    public List<String> getProvisioningScopes() { return provisioningScopes; }
    public void setProvisioningScopes(List<String> value) { provisioningScopes = value; }
    private Boolean requiredClaimsPassed;
    private List<RequiredClaimEvaluator.Diagnostic> requiredClaimDiagnostics;
    public boolean isAllowDraftCorrections() { return allowDraftCorrections; }
    public void setAllowDraftCorrections(boolean value) { allowDraftCorrections = value; }
    public Set<SetupPolicy.OidcAuthMethod> getAllowedOidcAuthMethods() { return allowedOidcAuthMethods; }
    public void setAllowedOidcAuthMethods(Set<SetupPolicy.OidcAuthMethod> value) { allowedOidcAuthMethods = value; }
    public Boolean getRequiredClaimsPassed() { return requiredClaimsPassed; }
    public void setRequiredClaimsPassed(Boolean value) { requiredClaimsPassed = value; }
    public List<RequiredClaimEvaluator.Diagnostic> getRequiredClaimDiagnostics() { return requiredClaimDiagnostics; }
    public void setRequiredClaimDiagnostics(List<RequiredClaimEvaluator.Diagnostic> value) { requiredClaimDiagnostics = value; }
    public SetupPolicy.Branding getBranding() { return branding; }
    public void setBranding(SetupPolicy.Branding value) { branding = value; }
    public List<SetupPolicy.MappingRule> getMappingRules() { return mappingRules; }
    public void setMappingRules(List<SetupPolicy.MappingRule> value) { mappingRules = value; }
    public Set<SetupPolicy.MaintenanceCapability> getMaintenanceCapabilities() { return maintenanceCapabilities; }
    public void setMaintenanceCapabilities(Set<SetupPolicy.MaintenanceCapability> value) { maintenanceCapabilities = value; }
    public SetupPolicy.Completion getCompletion() { return completion; }
    public void setCompletion(SetupPolicy.Completion value) { completion = value; }

    public SetupLinkPurpose getPurpose() {
        return purpose;
    }

    public void setPurpose(SetupLinkPurpose purpose) {
        this.purpose = purpose;
    }

    public boolean isOrganizationScoped() {
        return organizationScoped;
    }

    public void setOrganizationScoped(boolean organizationScoped) {
        this.organizationScoped = organizationScoped;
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


    public boolean isCanChooseOrganization() {
        return canChooseOrganization;
    }

    public void setCanChooseOrganization(boolean canChooseOrganization) {
        this.canChooseOrganization = canChooseOrganization;
    }

    public boolean isCanChooseExistingIdentityProvider() {
        return canChooseExistingIdentityProvider;
    }

    public void setCanChooseExistingIdentityProvider(boolean canChooseExistingIdentityProvider) {
        this.canChooseExistingIdentityProvider = canChooseExistingIdentityProvider;
    }

    public boolean isCanEditAlias() {
        return canEditAlias;
    }

    public void setCanEditAlias(boolean canEditAlias) {
        this.canEditAlias = canEditAlias;
    }

    public IdentityProviderSetupStatus getStatus() {
        return status;
    }

    public void setStatus(IdentityProviderSetupStatus status) {
        this.status = status;
    }

    public boolean isDraftCreated() {
        return draftCreated;
    }

    public void setDraftCreated(boolean draftCreated) {
        this.draftCreated = draftCreated;
    }

    public String getDraftProviderType() {
        return draftProviderType;
    }

    public void setDraftProviderType(String draftProviderType) {
        this.draftProviderType = draftProviderType;
    }

    public String getTestUrl() {
        return testUrl;
    }

    public void setTestUrl(String testUrl) {
        this.testUrl = testUrl;
    }

    public String getTestReauthUrl() {
        return testReauthUrl;
    }

    public void setTestReauthUrl(String testReauthUrl) {
        this.testReauthUrl = testReauthUrl;
    }

    public String getRedirectUri() {
        return redirectUri;
    }

    public void setRedirectUri(String redirectUri) {
        this.redirectUri = redirectUri;
    }
}
