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

import java.util.LinkedHashMap;
import java.util.Map;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest;
import us.illimite.keycloak.idpsetup.models.api.OidcConfigurationRequest;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** Production-safe OIDC configuration allowlist. */
public final class OidcConfigurationPolicy implements ProtocolConfigurationPolicy {

    public static final String POST = "client_secret_post";
    public static final String BASIC = "client_secret_basic";
    public static final String SECRET_JWT = "client_secret_jwt";
    public static final String TOKEN_ENDPOINT_AUDIENCE = "TOKEN_ENDPOINT";
    public static final String ISSUER_AUDIENCE = "ISSUER";

    private final OutboundNetworkPolicy networkPolicy;

    public OidcConfigurationPolicy() {
        this(new OutboundNetworkPolicy());
    }

    public OidcConfigurationPolicy(OutboundNetworkPolicy networkPolicy) {
        this.networkPolicy = java.util.Objects.requireNonNull(networkPolicy, "networkPolicy");
    }

    public Map<String, String> create(OidcConfigurationRequest request) {
        if (request == null) {
            throw ProtocolValidationException.invalid("oidc");
        }
        request.validateNoUnknownFields();

        SecureMetadataParser.OidcDiscovery discovery = null;
        if (request.getDiscoveryJson() != null && !request.getDiscoveryJson().isBlank()) {
            discovery = SecureMetadataParser.parseOidcDiscovery(request.getDiscoveryJson());
        }

        Map<String, String> config = new LinkedHashMap<>();
        String issuer = reconcile(request.getIssuer(), discovery == null ? null : discovery.issuer(), "issuer");
        // The broker compares iss literally and treats a literal comma as a list separator.
        if (networkPolicy.validateHttpsEndpoint(issuer).uri().getRawQuery() != null || issuer.contains(",")) {
            throw ProtocolValidationException.invalid("issuer");
        }
        config.put("issuer", issuer);
        config.put("authorizationUrl", endpoint(reconcile(request.getAuthorizationUrl(),
                discovery == null ? null : discovery.authorizationUrl(), "authorizationUrl")));
        config.put("tokenUrl", endpoint(reconcile(request.getTokenUrl(),
                discovery == null ? null : discovery.tokenUrl(), "tokenUrl")));
        String userInfo = reconcileOptional(request.getUserInfoUrl(), discovery == null ? null : discovery.userInfoUrl());
        if (userInfo != null) config.put("userInfoUrl", endpoint(userInfo));
        config.put("jwksUrl", endpoint(reconcile(request.getJwksUrl(),
                discovery == null ? null : discovery.jwksUrl(), "jwksUrl")));
        config.put("validateSignature", "true");
        config.put("useJwksUrl", "true");
        config.put("clientId", ProtocolConfigurationPolicy.requireText(request.getClientId(), "clientId", 512));
        String method = authMethod(request.getClientAuthMethod());
        String jwtAudience = request.getJwtAudience();
        if (SECRET_JWT.equals(method)) {
            if (jwtAudience == null) jwtAudience = TOKEN_ENDPOINT_AUDIENCE;
            if (!TOKEN_ENDPOINT_AUDIENCE.equals(jwtAudience) && !ISSUER_AUDIENCE.equals(jwtAudience))
                throw ProtocolValidationException.invalid("jwtAudience");
        } else if (jwtAudience != null) {
            throw ProtocolValidationException.invalid("jwtAudience");
        }
        String secret = ProtocolConfigurationPolicy.requireLiteralOidcSecret(request.getClientSecret());
        if (SECRET_JWT.equals(method) && secret.getBytes(java.nio.charset.StandardCharsets.UTF_8).length < 32) {
            throw ProtocolValidationException.invalid("clientSecret");
        }
        config.put("clientSecret", secret);
        config.put("defaultScope", "openid email profile");
        config.put("clientAuthMethod", method);
        if (SECRET_JWT.equals(method)) {
            // Both recipients are validated by the same outbound policy; callers select only this enum.
            config.put("clientAssertionAudience", ISSUER_AUDIENCE.equals(jwtAudience)
                    ? config.get("issuer") : config.get("tokenUrl"));
            config.put("clientAssertionSigningAlg", "HS256");
        }
        return Map.copyOf(config);
    }

    public static String authMethod(String value) {
        String method = value == null ? POST : value;
        if (!java.util.Set.of(POST, BASIC, SECRET_JWT).contains(method)) {
            throw ProtocolValidationException.invalid("clientAuthMethod");
        }
        return method;
    }

    private static String reconcileOptional(String explicit, String parsed) {
        if (explicit != null && !explicit.isBlank() && parsed != null && !parsed.equals(explicit.trim()))
            throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
        String value = explicit == null || explicit.isBlank() ? parsed : explicit.trim();
        return value == null || value.isBlank() ? null : value;
    }

    private String endpoint(String value) {
        return networkPolicy.validateHttpsEndpoint(value).uri().toASCIIString();
    }

    private static String reconcile(String explicit, String discovered, String field) {
        if (explicit != null && !explicit.isBlank() && discovered != null && !discovered.equals(explicit.trim())) {
            throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
        }
        return ProtocolConfigurationPolicy.requireText(
                explicit == null || explicit.isBlank() ? discovered : explicit, field, 2048);
    }

    @Override
    public Map<String, String> createConfiguration(IdentityProviderSetupDraftRequest request) {
        if (request.getSaml() != null) {
            throw ProtocolValidationException.invalid("saml");
        }
        return create(request.getOidc());
    }
}
