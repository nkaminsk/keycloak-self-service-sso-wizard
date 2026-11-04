package us.illimite.keycloak.idpsetup.protocol;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/** Applies explicit credential intent before rebuilding a typed, allowlisted protocol configuration. */
public final class DraftCorrectionPolicy {
    private DraftCorrectionPolicy() { }

    public static Map<String, String> oidc(OidcConfigurationPolicy policy, Map<String, String> existing,
            OidcConfigurationRequest request, String action) {
        requireAction(action);
        if (existing != null) OidcConfigurationPolicy.authMethod(existing.get("clientAuthMethod"));
        if (request == null) throw ProtocolValidationException.invalid("oidc");
        if (request.getClientAuthMethod() == null) throw ProtocolValidationException.invalid("clientAuthMethod");
        String method = OidcConfigurationPolicy.authMethod(request.getClientAuthMethod());
        if (OidcConfigurationPolicy.SECRET_JWT.equals(method)
                && request.getJwtAudience() == null && existing != null
                && existing.get("issuer") != null
                && existing.get("issuer").equals(existing.get("clientAssertionAudience"))) {
            request.setJwtAudience(OidcConfigurationPolicy.ISSUER_AUDIENCE);
        }
        if ("KEEP".equals(action)) {
            if (request.getClientSecret() != null) throw ProtocolValidationException.invalid("credentialAction");
            String retained = existing == null ? null : existing.get("clientSecret");
            request.setClientSecret(ProtocolConfigurationPolicy.requireLiteralOidcSecret(retained));
        }
        return policy.create(request);
    }

    public static Map<String, String> saml(SamlConfigurationPolicy policy, Map<String, String> existing,
            SamlConfigurationRequest request, String action) {
        requireAction(action);
        if (request == null) throw ProtocolValidationException.invalid("saml");
        boolean signingRequired = existing != null
                && "true".equals(existing.get(SamlConfigurationPolicy.REQUEST_SIGNING_REQUIRED_CONFIG_KEY));
        if (signingRequired || (request.getSignAuthnRequests() == null && existing != null)) {
            request.setSignAuthnRequests(signingRequired || Boolean.parseBoolean(existing.get("wantAuthnRequestsSigned")));
        }
        if ("KEEP".equals(action)) {
            if (request.getSigningCertificates() != null || request.getMetadataXml() != null) {
                throw ProtocolValidationException.invalid("credentialAction");
            }
            String retained = existing == null ? null : existing.get("signingCertificate");
            if (retained == null || retained.isBlank()) throw ProtocolValidationException.invalid("signingCertificate");
            request.setSigningCertificates(Arrays.asList(retained.split(",")));
        }
        Map<String, String> corrected = new LinkedHashMap<>(policy.create(request));
        if (signingRequired) corrected.put(SamlConfigurationPolicy.REQUEST_SIGNING_REQUIRED_CONFIG_KEY, "true");
        if (request.getMetadataXml() != null && !request.getMetadataXml().isBlank()) return Map.copyOf(corrected);
        if (request.getRequestBinding() == null) preserveSamlBinding(existing, corrected, "postBindingAuthnRequest");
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
