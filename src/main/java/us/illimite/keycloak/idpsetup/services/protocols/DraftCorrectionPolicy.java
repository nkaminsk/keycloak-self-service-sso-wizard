package us.illimite.keycloak.idpsetup.services.protocols;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftView;
import us.illimite.keycloak.idpsetup.models.api.OidcConfigurationRequest;
import us.illimite.keycloak.idpsetup.models.api.SamlConfigurationRequest;

/** Applies explicit credential intent before rebuilding a typed, allowlisted protocol configuration. */
public final class DraftCorrectionPolicy {
    private DraftCorrectionPolicy() { }

    public static Map<String, String> oidc(OidcConfigurationPolicy policy, Map<String, String> existing,
            OidcConfigurationRequest request, String action) {
        requireAction(action);
        if (existing != null) OidcConfigurationPolicy.authMethod(existing.get("clientAuthMethod"));
        if (request == null) throw ProtocolValidationException.invalid("oidc");
        var effectiveRequest = new OidcConfigurationRequest(request);
        if (effectiveRequest.getClientAuthMethod() == null) throw ProtocolValidationException.invalid("clientAuthMethod");
        String method = OidcConfigurationPolicy.authMethod(effectiveRequest.getClientAuthMethod());
        if (OidcConfigurationPolicy.SECRET_JWT.equals(method)
                && effectiveRequest.getJwtAudience() == null && existing != null
                && existing.get("issuer") != null
                && existing.get("issuer").equals(existing.get("clientAssertionAudience"))) {
            effectiveRequest.setJwtAudience(OidcConfigurationPolicy.ISSUER_AUDIENCE);
        }
        if ("KEEP".equals(action)) {
            if (effectiveRequest.getClientSecret() != null) throw ProtocolValidationException.invalid("credentialAction");
            String retained = existing == null ? null : existing.get("clientSecret");
            effectiveRequest.setClientSecret(ProtocolConfigurationPolicy.requireLiteralOidcSecret(retained));
        }
        return policy.create(effectiveRequest);
    }

    public static Map<String, String> saml(SamlConfigurationPolicy policy, Map<String, String> existing,
            SamlConfigurationRequest request, String action) {
        requireAction(action);
        if (request == null) throw ProtocolValidationException.invalid("saml");
        var effectiveRequest = new SamlConfigurationRequest(request);
        boolean signingRequired = existing != null
                && "true".equals(existing.get(IdentityProviderSetupDraftView.REQUEST_SIGNING_REQUIRED_CONFIG_KEY));
        if (signingRequired || (effectiveRequest.getSignAuthnRequests() == null && existing != null)) {
            effectiveRequest.setSignAuthnRequests(signingRequired || Boolean.parseBoolean(existing.get("wantAuthnRequestsSigned")));
        }
        if ("KEEP".equals(action)) {
            if (effectiveRequest.getSigningCertificates() != null || effectiveRequest.getMetadataXml() != null) {
                throw ProtocolValidationException.invalid("credentialAction");
            }
            String retained = existing == null ? null : existing.get("signingCertificate");
            if (retained == null || retained.isBlank()) throw ProtocolValidationException.invalid("signingCertificate");
            effectiveRequest.setSigningCertificates(Arrays.asList(retained.split(",")));
        }
        Map<String, String> corrected = new LinkedHashMap<>(policy.create(effectiveRequest));
        if (signingRequired) corrected.put(IdentityProviderSetupDraftView.REQUEST_SIGNING_REQUIRED_CONFIG_KEY, "true");
        if (effectiveRequest.getMetadataXml() != null && !effectiveRequest.getMetadataXml().isBlank()) return Map.copyOf(corrected);
        if (effectiveRequest.getRequestBinding() == null) preserveSamlBinding(existing, corrected, "postBindingAuthnRequest");
        preserveSamlBinding(existing, corrected, "postBindingLogout");
        if ("true".equals(corrected.get("postBindingLogout"))
                && !corrected.containsKey("singleLogoutServiceUrl")) {
            throw ProtocolValidationException.invalid("samlBinding");
        }
        return Map.copyOf(corrected);
    }

    private static void preserveSamlBinding(Map<String, String> existing, Map<String, String> corrected, String key) {
        String value = existing == null ? null : existing.get(key);
        if (value == null) return;
        if (!"true".equals(value) && !"false".equals(value))
            throw ProtocolValidationException.invalid("samlBinding");
        corrected.put(key, value);
    }

    private static void requireAction(String action) {
        if (!"KEEP".equals(action) && !"REPLACE".equals(action)) {
            throw ProtocolValidationException.invalid("credentialAction");
        }
    }
}
