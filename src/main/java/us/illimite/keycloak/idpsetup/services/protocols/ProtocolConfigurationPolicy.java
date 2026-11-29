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

import java.util.Map;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest;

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
