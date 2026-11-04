/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.protocol;

import java.util.Map;

import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupDraftRequest;

/** Turns typed public requests into an allowlisted Keycloak identity-provider configuration. */
public interface ProtocolConfigurationPolicy {

    Map<String, String> createConfiguration(IdentityProviderSetupDraftRequest request);

    static ProtocolConfigurationPolicy forProvider(String providerType) {
        return switch (providerType == null ? "" : providerType) {
            case "saml" -> new SamlConfigurationPolicy();
            case "oidc" -> new OidcConfigurationPolicy();
            default -> throw ProtocolValidationException.invalid("providerType");
        };
    }

    static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength) {
            throw ProtocolValidationException.invalid(field);
        }
        return value.trim();
    }

    /** Recipient credentials must be literals, never instructions to Keycloak's native Vault resolver. */
    static String requireLiteralOidcSecret(String value) {
        String secret = requireText(value, "clientSecret", 8192);
        // Match the whole-string grammar used by Keycloak's DefaultVaultTranscriber, after normalization.
        if (isOidcVaultReference(secret)) {
            throw ProtocolValidationException.invalid("clientSecret");
        }
        return secret;
    }

    static boolean isOidcVaultReference(String value) {
        return value != null && value.trim().matches("^\\$\\{vault\\.(.+?)}$");
    }

}
