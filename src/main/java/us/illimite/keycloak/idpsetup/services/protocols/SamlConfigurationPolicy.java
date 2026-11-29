/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.services.protocols;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.utils.StringUtil;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftView;
import us.illimite.keycloak.idpsetup.models.api.SamlConfigurationRequest;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** Production-safe SAML configuration allowlist. */
public final class SamlConfigurationPolicy implements ProtocolConfigurationPolicy {


    /** Match the native broker's key locator when deciding whether a probe can test static certificates. */
    public static boolean verifiesWithStaticCertificates(IdentityProviderModel provider) {
        if (!"saml".equals(provider.getProviderId())) return false;
        var config = new SAMLIdentityProviderConfig(provider);
        return config.isValidateSignature()
                && !(config.isUseMetadataDescriptorUrl() && StringUtil.isNotBlank(config.getMetadataDescriptorUrl()));
    }

    public static void requireStaticCertificateVerification(IdentityProviderModel provider) {
        if (!verifiesWithStaticCertificates(provider))
            throw ProtocolValidationException.code("static_certificate_verification_required",
                    "Certificate changes require SAML signature validation with locally configured signing certificates.");
    }

    public static boolean backchannelLogoutOwnerManaged(IdentityProviderModel provider) {
        return "saml".equals(provider.getProviderId()) && new SAMLIdentityProviderConfig(provider).isBackchannelSupported();
    }

    private static final Set<String> NAME_ID_FORMATS = Set.of(
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient");
    private static final Set<String> PRINCIPAL_TYPES = Set.of("SUBJECT", "ATTRIBUTE", "FRIENDLY_ATTRIBUTE");

    private final OutboundNetworkPolicy networkPolicy;

    public SamlConfigurationPolicy() {
        this(new OutboundNetworkPolicy());
    }

    public SamlConfigurationPolicy(OutboundNetworkPolicy networkPolicy) {
        this.networkPolicy = java.util.Objects.requireNonNull(networkPolicy, "networkPolicy");
    }

    public Map<String, String> create(SamlConfigurationRequest request) {
        if (request == null) {
            throw ProtocolValidationException.invalid("saml");
        }
        request.validateNoUnknownFields();

        String requestBinding = request.getRequestBinding();
        if (requestBinding != null && !Set.of("HTTP_REDIRECT", "HTTP_POST").contains(requestBinding))
            throw ProtocolValidationException.invalid("requestBinding");

        SecureMetadataParser.SamlMetadata metadata = null;
        if (request.getMetadataXml() != null && !request.getMetadataXml().isBlank()) {
            String preferredBinding = requestBinding == null ? null
                    : "urn:oasis:names:tc:SAML:2.0:bindings:" + ("HTTP_POST".equals(requestBinding) ? "HTTP-POST" : "HTTP-Redirect");
            metadata = SecureMetadataParser.parseSaml(request.getMetadataXml(), preferredBinding);
        }

        String configuredNameId = request.getNameIdPolicyFormat();
        String metadataNameId = metadata == null ? null : metadata.nameIdPolicyFormat();
        // Metadata advertises supported/preferred formats, rather than fixing our AuthnRequest policy.
        String nameId = configuredNameId != null && !configuredNameId.isBlank()
                ? ProtocolConfigurationPolicy.requireText(configuredNameId, "nameIdPolicyFormat", 256)
                : metadataNameId == null || metadataNameId.isBlank()
                        ? "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" : metadataNameId;
        if (!NAME_ID_FORMATS.contains(nameId)) {
            throw ProtocolValidationException.invalid("nameIdPolicyFormat");
        }
        String principalType = request.getPrincipalType() == null || request.getPrincipalType().isBlank()
                ? "SUBJECT" : request.getPrincipalType().trim().toUpperCase(java.util.Locale.ROOT);
        if (!PRINCIPAL_TYPES.contains(principalType)) {
            throw ProtocolValidationException.invalid("principalType");
        }
        if ("SUBJECT".equals(principalType)
                && "urn:oasis:names:tc:SAML:2.0:nameid-format:transient".equals(nameId)) {
            throw ProtocolValidationException.code("unstable_principal", "Transient NameID cannot identify a user");
        }

        Map<String, String> config = new LinkedHashMap<>();
        config.put("idpEntityId", reconcile(request.getEntityId(),
                metadata == null ? null : metadata.entityId(), "entityId", 2048));
        config.put("singleSignOnServiceUrl", endpoint(reconcile(request.getSingleSignOnServiceUrl(),
                metadata == null ? null : metadata.singleSignOnServiceUrl(), "singleSignOnServiceUrl", 2048)));
        String logout = reconcileOptional(request.getSingleLogoutServiceUrl(),
                metadata == null ? null : metadata.singleLogoutServiceUrl());
        if (logout != null) {
            config.put("singleLogoutServiceUrl", endpoint(logout));
        }
        boolean metadataPost = metadata != null
                && "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".equals(metadata.singleSignOnServiceBinding());
        if (metadata != null && requestBinding != null && metadataPost != "HTTP_POST".equals(requestBinding))
            throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
        config.put("postBindingAuthnRequest", Boolean.toString(requestBinding == null ? metadataPost : "HTTP_POST".equals(requestBinding)));
        config.put("postBindingLogout", Boolean.toString(metadata != null
                && "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".equals(metadata.singleLogoutServiceBinding())));
        // Request POST responses independently of request and logout transport.
        config.put("postBindingResponse", "true");
        if (metadata != null && metadata.wantAuthnRequestsSigned()) {
            config.put(IdentityProviderSetupDraftView.REQUEST_SIGNING_REQUIRED_CONFIG_KEY, "true");
        }
        if (Boolean.TRUE.equals(request.getSignAuthnRequests())
                || (metadata != null && metadata.wantAuthnRequestsSigned())) {
            // Keycloak signs with the realm-managed key; recipients never supply private key material.
            config.put("wantAuthnRequestsSigned", "true");
            config.put("signatureAlgorithm", "RSA_SHA256");
        }
        config.put("nameIDPolicyFormat", nameId);
        config.put("principalType", principalType);
        if (!"SUBJECT".equals(principalType)) {
            config.put("principalAttribute", ProtocolConfigurationPolicy.requireText(
                    request.getPrincipalAttribute(), "principalAttribute", 256));
        } else if (request.getPrincipalAttribute() != null && !request.getPrincipalAttribute().isBlank()) {
            throw ProtocolValidationException.invalid("principalAttribute");
        }
        config.put("validateSignature", "true");
        List<String> certificates = request.getSigningCertificates();
        if (metadata != null) {
            if (certificates != null && !certificates.isEmpty()
                    && !normalizeCertificates(certificates).equals(normalizeCertificates(metadata.signingCertificates()))) {
                throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
            }
            certificates = metadata.signingCertificates();
        }
        config.put("signingCertificate", normalizeCertificates(certificates));
        return Map.copyOf(config);
    }

    @Override
    public Map<String, String> createConfiguration(IdentityProviderSetupDraftRequest request) {
        if (request.getOidc() != null) {
            throw ProtocolValidationException.invalid("oidc");
        }
        return create(request.getSaml());
    }

    private static String normalizeCertificates(List<String> certificates) {
        if (certificates == null || certificates.isEmpty() || certificates.size() > 5) {
            throw ProtocolValidationException.invalid("signingCertificate");
        }
        return certificates.stream().map(SamlConfigurationPolicy::normalizeCertificate)
                .reduce((left, right) -> left + "," + right)
                .orElseThrow(() -> ProtocolValidationException.invalid("signingCertificate"));
    }

    private static String normalizeCertificate(String value) {
        if (value == null || value.isBlank() || value.length() > 64 * 1024) {
            throw ProtocolValidationException.invalid("signingCertificate");
        }
        try {
            String base64 = value.replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "").replaceAll("\\s", "");
            byte[] der = Base64.getDecoder().decode(base64);
            X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(der));
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (Exception e) {
            throw ProtocolValidationException.invalid("signingCertificate");
        }
    }

    private String endpoint(String value) {
        return networkPolicy.validateHttpsEndpoint(value).uri().toASCIIString();
    }

    private static String reconcile(String explicit, String parsed, String field, int maxLength) {
        if (explicit != null && !explicit.isBlank() && parsed != null && !parsed.equals(explicit.trim())) {
            throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
        }
        return ProtocolConfigurationPolicy.requireText(
                explicit == null || explicit.isBlank() ? parsed : explicit, field, maxLength);
    }

    private static String reconcileOptional(String explicit, String parsed) {
        if (explicit != null && !explicit.isBlank() && parsed != null && !parsed.equals(explicit.trim())) {
            throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
        }
        String selected = explicit == null || explicit.isBlank() ? parsed : explicit.trim();
        return selected == null || selected.isBlank() ? null : selected;
    }
}
