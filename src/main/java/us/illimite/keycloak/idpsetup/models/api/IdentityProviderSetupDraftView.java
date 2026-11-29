package us.illimite.keycloak.idpsetup.models.api;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.List;

/** Owned draft readback. Public verification certificates may be returned for maintenance editing;
 * client secrets, private keys, aliases and internal probe scopes are never serialized. */
public final class IdentityProviderSetupDraftView {
    public static final String REQUEST_SIGNING_REQUIRED_CONFIG_KEY = "kc.setup.saml.signing.required";
    private static final Set<String> OIDC_FIELDS = Set.of("issuer", "authorizationUrl", "tokenUrl",
            "userInfoUrl", "jwksUrl", "clientId", "clientAuthMethod");
    private static final Set<String> SAML_FIELDS = Set.of("idpEntityId", "singleSignOnServiceUrl",
            "singleLogoutServiceUrl", "nameIDPolicyFormat", "principalType", "principalAttribute",
            "wantAuthnRequestsSigned", "postBindingAuthnRequest");

    private long draftRevision;
    private IdentityProviderSetupStatus status;
    private String providerType;
    private String displayName;
    private Map<String, String> configuration;
    private Map<String, Boolean> credentialPresent;
    private List<IdentityProviderSetupDraftRequest.SetupMapper> mappers;
    private us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest maintenance;
    private boolean maintenanceClientSecretSelected;
    public boolean isMaintenanceClientSecretSelected() { return maintenanceClientSecretSelected; }
    public void setMaintenanceClientSecretSelected(boolean value) { maintenanceClientSecretSelected=value; }
    public us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest getMaintenance() { return maintenance; }
    public void setMaintenance(us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest value) { maintenance=value; }

    public static IdentityProviderSetupDraftView from(String providerType, String displayName, Map<String,String> configuration, long revision,
            IdentityProviderSetupStatus status, SetupLinkPurpose purpose) {
        var view = new IdentityProviderSetupDraftView();
        view.draftRevision = revision;
        view.status = status;
        view.providerType = providerType;
        view.displayName = displayName;
        Map<String, String> config = configuration == null ? Map.of() : configuration;
        view.configuration = purpose == SetupLinkPurpose.CREATE ? createConfiguration(providerType, config) : Map.of();
        view.credentialPresent = Map.of("clientSecret", hasText(config.get("clientSecret")),
                "signingCertificate", hasText(config.get("signingCertificate")));
        return view;
    }

    private static Map<String,String> createConfiguration(String providerType, Map<String,String> config) {
        Set<String> safe = "oidc".equals(providerType) ? OIDC_FIELDS : SAML_FIELDS;
        Map<String, String> redacted = new LinkedHashMap<>();
        for (String key : safe) {
            if (config.get(key) != null) redacted.put(key, config.get(key));
        }
        if ("saml".equals(providerType)
                && "true".equals(config.get(REQUEST_SIGNING_REQUIRED_CONFIG_KEY))) {
            redacted.put("authnRequestSigningRequired", "true");
        }
        if ("oidc".equals(providerType) && "client_secret_jwt".equals(config.get("clientAuthMethod"))) {
            String audience = config.get("clientAssertionAudience");
            if (audience != null && audience.equals(config.get("issuer"))) redacted.put("jwtAudience", "ISSUER");
            else if (audience != null && audience.equals(config.get("tokenUrl")))
                redacted.put("jwtAudience", "TOKEN_ENDPOINT");
            else throw new IllegalArgumentException("Invalid draft JWT audience");
        }
        return Map.copyOf(redacted);
    }

    private static boolean hasText(String value) { return value != null && !value.isBlank(); }

    public long getDraftRevision() { return draftRevision; }
    public IdentityProviderSetupStatus getStatus() { return status; }
    public String getProviderType() { return providerType; }
    public String getDisplayName() { return displayName; }
    public Map<String, String> getConfiguration() { return configuration; }
    public Map<String, Boolean> getCredentialPresent() { return credentialPresent; }
    public List<IdentityProviderSetupDraftRequest.SetupMapper> getMappers() { return mappers; }
    public void setMappers(List<IdentityProviderSetupDraftRequest.SetupMapper> value) { mappers = value; }

}
