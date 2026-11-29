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
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.keycloak.models.IdentityProviderModel;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.CredentialRotationRequest;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** An audited allowlist of credential values that may change on an existing provider. */
public record CredentialDelta(Map<String, String> replacements) {

    private static final Set<String> ALLOWED_KEYS = Set.of(
            "clientSecret", "signingCertificate", "validatingX509Certs");

    public CredentialDelta {
        if (replacements == null || replacements.isEmpty()
                || !ALLOWED_KEYS.containsAll(replacements.keySet())
                || replacements.values().stream().anyMatch(value -> value == null || value.isBlank())) {
            throw new IllegalArgumentException("Credential delta contains a prohibited key or value");
        }
        if (replacements.containsKey("clientSecret")) {
            Map<String, String> normalized = new HashMap<>(replacements);
            normalized.put("clientSecret", ProtocolConfigurationPolicy.requireLiteralOidcSecret(
                    replacements.get("clientSecret")));
            replacements = normalized;
        }
        replacements = Map.copyOf(replacements);
    }

    public Map<String, String> applyTo(Map<String, String> original) {
        Map<String, String> copy = new HashMap<>(original == null ? Map.of() : original);
        replacements.forEach(copy::put);
        return copy;
    }

    public Set<String> changedKeys() {
        return replacements.keySet();
    }

    public static CredentialDelta oidcClientSecret(String value) {
        return new CredentialDelta(Map.of("clientSecret", ProtocolConfigurationPolicy.requireLiteralOidcSecret(value)));
    }

    public static CredentialDelta forTarget(IdentityProviderModel target, CredentialRotationRequest request) {
        return forTarget(target, request, new OutboundNetworkPolicy());
    }

    public static CredentialDelta forTarget(
            IdentityProviderModel target,
            CredentialRotationRequest request,
            OutboundNetworkPolicy networkPolicy) {
        if (target == null || request == null) {
            throw ProtocolValidationException.invalid("rotation");
        }
        request.validateNoUnknownFields();
        if ("oidc".equals(target.getProviderId())) OidcConfigurationPolicy.authMethod(target.getConfig().get("clientAuthMethod"));
        return switch (target.getProviderId()) {
            case "oidc" -> forOidc(request);
            case "saml" -> forSaml(target, request, networkPolicy);
            default -> throw ProtocolValidationException.invalid("providerType");
        };
    }

    public static CredentialDelta fromOwnedDraft(IdentityProviderModel target, IdentityProviderModel draft) {
        if (target == null || draft == null || draft.getConfig() == null) {
            throw ProtocolValidationException.invalid("rotation");
        }
        CredentialRotationRequest request = new CredentialRotationRequest();
        if ("oidc".equals(target.getProviderId())) {
            request.setClientSecret(draft.getConfig().get("clientSecret"));
        } else if ("saml".equals(target.getProviderId())) {
            SamlConfigurationPolicy.requireStaticCertificateVerification(draft);
            String certificates = draft.getConfig().get("signingCertificate");
            request.setSigningCertificates(certificates == null ? List.of() : List.of(certificates.split(",")));
        }
        return forTarget(target, request);
    }

    private static CredentialDelta forOidc(CredentialRotationRequest request) {
        CredentialDelta delta = oidcClientSecret(request.getClientSecret());
        if (request.getSigningCertificates() != null || hasText(request.getMetadataXml())) {
            throw ProtocolValidationException.invalid("signingCertificate");
        }
        return delta;
    }

    private static CredentialDelta forSaml(
            IdentityProviderModel target,
            CredentialRotationRequest request,
            OutboundNetworkPolicy networkPolicy) {
        SamlConfigurationPolicy.requireStaticCertificateVerification(target);
        if (hasText(request.getClientSecret())) {
            throw ProtocolValidationException.invalid("clientSecret");
        }
        List<String> certificateValues = request.getSigningCertificates();
        if (hasText(request.getMetadataXml())) {
            String binding = "urn:oasis:names:tc:SAML:2.0:bindings:"
                    + (Boolean.parseBoolean(target.getConfig().get("postBindingAuthnRequest")) ? "HTTP-POST" : "HTTP-Redirect");
            SecureMetadataParser.SamlMetadata metadata = SecureMetadataParser.parseSaml(request.getMetadataXml(), binding);
            requireUnchangedMetadata(target, metadata, networkPolicy);
            if (certificateValues != null && !certificateValues.isEmpty()
                    && !normalizeCurrentlyUsableCertificates(certificateValues)
                            .equals(normalizeCurrentlyUsableCertificates(metadata.signingCertificates()))) {
                throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
            }
            certificateValues = metadata.signingCertificates();
        }
        String normalized = normalizeCurrentlyUsableCertificates(certificateValues);
        Map<String, String> replacements = new LinkedHashMap<>();
        replacements.put("signingCertificate", normalized);
        if (target.getConfig() != null && target.getConfig().containsKey("validatingX509Certs")) {
            replacements.put("validatingX509Certs", normalized);
        }
        return new CredentialDelta(replacements);
    }

    private static void requireUnchangedMetadata(
            IdentityProviderModel target,
            SecureMetadataParser.SamlMetadata metadata,
            OutboundNetworkPolicy networkPolicy) {
        Map<String, String> config = target.getConfig() == null ? Map.of() : target.getConfig();
        String targetEntityId = config.getOrDefault("idpEntityId", config.get("entityId"));
        String metadataSso = networkPolicy.validateHttpsEndpoint(metadata.singleSignOnServiceUrl())
                .uri().toASCIIString();
        String targetSso = networkPolicy.validateHttpsEndpoint(config.get("singleSignOnServiceUrl"))
                .uri().toASCIIString();
        String metadataSlo = normalizedOptionalEndpoint(metadata.singleLogoutServiceUrl(), networkPolicy);
        String targetSlo = normalizedOptionalEndpoint(config.get("singleLogoutServiceUrl"), networkPolicy);
        if (!Objects.equals(trimmed(targetEntityId), trimmed(metadata.entityId()))
                || !Objects.equals(targetSso, metadataSso)
                || !Objects.equals(targetSlo, metadataSlo)) {
            throw ProtocolValidationException.code("metadata_mismatch", "Metadata does not match the target provider");
        }
    }

    private static String normalizedOptionalEndpoint(String value, OutboundNetworkPolicy networkPolicy) {
        return hasText(value) ? networkPolicy.validateHttpsEndpoint(value).uri().toASCIIString() : null;
    }

    private static String trimmed(String value) {
        return value == null ? null : value.trim();
    }

    private static String normalizeCurrentlyUsableCertificates(List<String> values) {
        if (values == null || values.isEmpty() || values.size() > 5) {
            throw ProtocolValidationException.invalid("signingCertificate");
        }
        List<String> normalized = new ArrayList<>();
        boolean currentlyValid = false;
        Date now = Date.from(Instant.now());
        for (String value : values) {
            X509Certificate certificate = parseCertificate(value);
            try {
                certificate.checkValidity(now);
                currentlyValid = true;
            } catch (Exception ignored) {
                // Expired/future certificates are allowed only as part of an overlap set containing a valid cert.
            }
            try {
                normalized.add(Base64.getEncoder().encodeToString(certificate.getEncoded()));
            } catch (Exception e) {
                throw ProtocolValidationException.invalid("signingCertificate");
            }
        }
        if (!currentlyValid) {
            throw ProtocolValidationException.code(
                    "certificate_not_currently_valid", "At least one verification certificate must be valid now");
        }
        return String.join(",", normalized);
    }

    private static X509Certificate parseCertificate(String value) {
        if (value == null || value.isBlank() || value.length() > 64 * 1024) {
            throw ProtocolValidationException.invalid("signingCertificate");
        }
        try {
            String base64 = value.replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "").replaceAll("\\s", "");
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(base64)));
        } catch (Exception e) {
            throw ProtocolValidationException.invalid("signingCertificate");
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
