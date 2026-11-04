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

    int MAX_DISPLAY_NAME_LENGTH = 100;

    /**
     * Recipient-chosen login button text. Control and invisible formatting characters (including bidirectional
     * overrides and zero-width characters) are rejected so the rendered name cannot disguise its real text.
     */
    static String requireDisplayName(String value) {
        if (value == null || value.isBlank() || value.length() > MAX_DISPLAY_NAME_LENGTH
                || value.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT)) {
            throw ProtocolValidationException.invalid("displayName");
        }
        return value;
    }

    /** Recipient credentials must be literals, never instructions to Keycloak's native Vault resolver. */
    static String requireLiteralOidcSecret(String value) {
        // Validate the literal without changing the bytes sent to the identity provider.
        if (value == null || value.isBlank() || value.length() > 8192 || isOidcVaultReference(value)) {
            throw ProtocolValidationException.invalid("clientSecret");
        }
        return value;
    }

    static boolean isOidcVaultReference(String value) {
        return value != null && value.trim().matches("^\\$\\{vault\\.(.+?)}$");
    }

}
