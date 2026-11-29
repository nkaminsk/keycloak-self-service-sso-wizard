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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.Map;
import java.util.Set;
import java.net.InetAddress;

import org.junit.Test;
import org.keycloak.broker.oidc.OIDCIdentityProviderConfig;
import org.keycloak.models.IdentityProviderModel;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.OidcConfigurationRequest;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class OidcConfigurationPolicyTest {

    @Test
    public void discoveryWithoutUserinfoKeepsVerifiedJwtClaimsAvailableToNativeBroker() throws Exception {
        OidcConfigurationRequest request = validOidc(); request.setUserInfoUrl(null);
        Map<String, String> config = policy().create(request);
        assertFalse(config.containsKey("userInfoUrl"));
        IdentityProviderModel model = new IdentityProviderModel(); model.setAlias("jwt-only"); model.setEnabled(true); model.setConfig(config);
        var nativeConfig = new OIDCIdentityProviderConfig(model);
        var jwt = org.keycloak.util.JsonSerialization.readValue(
                "{\"sub\":\"immutable-subject\",\"email\":\"person@example.com\",\"preferred_username\":\"person\",\"given_name\":\"Test\",\"family_name\":\"Person\"}",
                org.keycloak.representations.JsonWebToken.class);
        var broker = new org.keycloak.broker.oidc.OIDCIdentityProvider(null, nativeConfig) {
            public org.keycloak.broker.provider.BrokeredIdentityContext fromJwt() throws Exception {
                return extractIdentity(new org.keycloak.representations.AccessTokenResponse(), "access", jwt);
            }
        };
        var identity = broker.fromJwt();
        assertEquals("immutable-subject", identity.getId()); assertEquals("person@example.com", identity.getEmail());
        assertEquals("person", identity.getUsername()); assertEquals("Test", identity.getFirstName());
        assertTrue(nativeConfig.isValidateSignature()); assertEquals("https://issuer.example", nativeConfig.getIssuer());
    }

    @Test
    public void effectiveKeycloakProviderMustVerifyTokenSignaturesUsingJwks() {
        IdentityProviderModel model = new IdentityProviderModel();
        model.setConfig(policy().create(validOidc()));
        OIDCIdentityProviderConfig effective = new OIDCIdentityProviderConfig(model);
        assertTrue("OIDC tokens must be cryptographically verified", effective.isValidateSignature());
        assertTrue("The validated JWKS endpoint must supply verification keys", effective.isUseJwksUrl());
    }

    @Test
    public void buildsOnlySupportedKeys() {
        Map<String, String> config = policy().create(validOidc());

        assertEquals(Set.of("issuer", "authorizationUrl", "tokenUrl", "userInfoUrl", "jwksUrl",
                "clientId", "clientSecret", "defaultScope", "clientAuthMethod", "validateSignature", "useJwksUrl"), config.keySet());
        assertEquals("client_secret_post", config.get("clientAuthMethod"));
        assertEquals("openid email profile", config.get("defaultScope"));
    }

    @Test
    public void chosenNativeAuthenticationMethodIsPinnedWithoutDowngrade() {
        for (String method : java.util.List.of("client_secret_post", "client_secret_basic", "client_secret_jwt")) {
            OidcConfigurationRequest request = validOidc();
            request.setClientAuthMethod(method);
            if (method.equals("client_secret_jwt")) request.setClientSecret("0123456789abcdef0123456789abcdef");
            Map<String, String> config = policy().create(request);
            assertEquals(method, config.get("clientAuthMethod"));
            IdentityProviderModel nativeModel = new IdentityProviderModel();
            nativeModel.setConfig(config);
            OIDCIdentityProviderConfig effective = new OIDCIdentityProviderConfig(nativeModel);
            assertEquals(method, effective.getClientAuthMethod());
            assertEquals(method.equals("client_secret_basic"), effective.isBasicAuthentication());
            assertEquals(method.equals("client_secret_jwt"), effective.isJWTAuthentication());
            if (method.equals("client_secret_jwt")) {
                assertEquals("HS256", config.get("clientAssertionSigningAlg"));
                assertEquals("https://issuer.example/token", effective.getClientAssertionAudience());
            }
        }
        OidcConfigurationRequest unknown = validOidc();
        unknown.setClientAuthMethod("client_secret_basic_unencoded");
        assertEquals("invalid_client_auth_method", assertThrows(ProtocolValidationException.class,
                () -> policy().create(unknown)).getCode());
    }

    @Test
    public void secretJwtRequiresAdequateHmacKey() {
        OidcConfigurationRequest request = validOidc();
        request.setClientAuthMethod("client_secret_jwt");
        assertEquals("invalid_client_secret", assertThrows(ProtocolValidationException.class,
                () -> policy().create(request)).getCode());
        request.setClientSecret("0123456789abcdef0123456789abcdef");
        assertEquals("HS256", policy().create(request).get("clientAssertionSigningAlg"));
    }


    @Test public void privateKeyJwtNeverGrantsRealmSigningAuthority() {
        for (String secret : java.util.Arrays.asList(null, "0123456789abcdef0123456789abcdef")) {
            var request = validOidc(); request.setClientAuthMethod("private_key_jwt"); request.setClientSecret(secret);
            assertEquals("invalid_client_auth_method", assertThrows(ProtocolValidationException.class,
                    () -> policy().create(request)).getCode());
        }
    }

    @Test
    public void jwtAudienceIsLimitedToValidatedTokenEndpointOrIssuer() {
        OidcConfigurationRequest request = validOidc();
        request.setClientAuthMethod("client_secret_jwt");
        request.setClientSecret("0123456789abcdef0123456789abcdef");
        request.setJwtAudience("ISSUER");
        assertEquals("https://issuer.example", policy().create(request).get("clientAssertionAudience"));
        request.setJwtAudience("https://attacker.example/token");
        assertEquals("invalid_jwt_audience", assertThrows(ProtocolValidationException.class,
                () -> policy().create(request)).getCode());
        request.setClientAuthMethod("client_secret_post");
        assertEquals("invalid_jwt_audience", assertThrows(ProtocolValidationException.class,
                () -> policy().create(request)).getCode());
    }

    @Test
    public void rejectsUnknownOrDangerousFields() {
        OidcConfigurationRequest request = validOidc();
        request.captureUnknown("backchannelSupported", true);

        ProtocolValidationException error = assertThrows(ProtocolValidationException.class,
                () -> policy().create(request));
        assertEquals("unknown_fields", error.getCode());
    }

    @Test
    public void rejectsMissingSecretAndNonHttpsEndpoints() {
        OidcConfigurationRequest missingSecret = validOidc();
        missingSecret.setClientSecret("  ");
        assertEquals("invalid_client_secret", assertThrows(ProtocolValidationException.class,
                () -> policy().create(missingSecret)).getCode());

        OidcConfigurationRequest insecure = validOidc();
        insecure.setTokenUrl("http://issuer.example/token");
        assertEquals("invalid_scheme", assertThrows(us.illimite.keycloak.idpsetup.errors.NetworkPolicyException.class,
                () -> policy().create(insecure)).getCode());
    }

    @Test
    public void recipientSecretsCannotResolveNativeVaultEntries() throws Exception {
        for (String secret : java.util.List.of("${vault.other_connection}", " \t${vault.realm_secret}\r\n",
                "${vault.nested}key}", "${vault.odd key}")) {
            OidcConfigurationRequest request = validOidc();
            request.setClientSecret(secret);
            assertEquals("invalid_client_secret", assertThrows(ProtocolValidationException.class,
                    () -> policy().create(request)).getCode());
        }
        // JSON escapes must be checked after deserialization, at the same boundary as UI input.
        OidcConfigurationRequest escaped = new com.fasterxml.jackson.databind.ObjectMapper().readValue(
                "{\"clientSecret\":\"\\u0024{vault.other_connection} \"}", OidcConfigurationRequest.class);
        OidcConfigurationRequest request = validOidc();
        request.setClientSecret(escaped.getClientSecret());
        assertThrows(ProtocolValidationException.class, () -> policy().create(request));
    }

    @Test
    public void ordinaryLiteralSecretsPreserveTheirExactValue() {
        for (String secret : java.util.List.of("a-long-random-secret", "prefix-${vault.key}", "${vault.}",
                "%24%7Bvault.key%7D", "${VAULT.key}", "${vault.line\nbreak}")) {
            OidcConfigurationRequest request = validOidc();
            request.setClientSecret(" " + secret + " ");
            assertEquals(" " + secret + " ", policy().create(request).get("clientSecret"));
        }
    }

    @Test
    public void jwtSecretLengthUsesTheSameLiteralBytesAsTheRecipient() {
        var request = validOidc();
        request.setClientAuthMethod("client_secret_jwt");
        request.setClientSecret(" " + "a".repeat(30) + " ");
        assertEquals(request.getClientSecret(), policy().create(request).get("clientSecret"));
    }

    @Test
    public void actualNativeVaultResolverIsNeverReachedWithARecipientReference() {
        var lookups = new java.util.ArrayList<String>();
        var vault = new org.keycloak.vault.DefaultVaultTranscriber(new org.keycloak.vault.VaultProvider() {
            public org.keycloak.vault.VaultRawSecret obtainSecret(String key) {
                lookups.add(key);
                return org.keycloak.vault.DefaultVaultRawSecret.forBuffer(java.util.Optional.of(
                        java.nio.ByteBuffer.wrap("synthetic-canary-only".getBytes(java.nio.charset.StandardCharsets.UTF_8))));
            }
            public void close() { }
        });
        // Positive native control establishes that this exact grammar would read the synthetic Vault.
        try (var resolved = vault.getStringSecret("${vault.other_connection}")) {
            assertEquals("synthetic-canary-only", resolved.get().orElseThrow());
        }
        assertEquals(java.util.List.of("other_connection"), lookups);
        lookups.clear();
        var request = validOidc();
        request.setClientSecret("${vault.other_connection}");
        assertThrows(ProtocolValidationException.class, () -> policy().create(request));
        assertTrue(lookups.isEmpty());
        try (var literal = vault.getStringSecret(policy().create(validOidc()).get("clientSecret"))) {
            assertEquals("a-long-random-secret", literal.get().orElseThrow());
        }
        assertTrue(lookups.isEmpty());
    }

    @Test public void discoveryPreservesTheExactSingleIssuerForTokensAndClientAssertions() {
        var request = validOidc();
        String issuer = "https://Issuer.Example/Customers/%7EAcme";
        request.setIssuer(issuer);
        request.setDiscoveryJson("""
                {"issuer":"https://Issuer.Example/Customers/%7EAcme","authorization_endpoint":"https://issuer.example/authorize",
                 "token_endpoint":"https://issuer.example/token","jwks_uri":"https://issuer.example/jwks"}
                """);
        request.setClientAuthMethod("client_secret_jwt");
        request.setClientSecret("x".repeat(32));
        request.setJwtAudience("ISSUER");
        var config = policy().create(request);
        assertEquals(issuer, config.get("issuer"));
        assertEquals(issuer, config.get("clientAssertionAudience"));
        request.setIssuer(issuer.toLowerCase(java.util.Locale.ROOT));
        assertThrows(ProtocolValidationException.class, () -> policy().create(request));
        request.setDiscoveryJson(null);
        for (String invalid : java.util.List.of("https://issuer.example/one,two", "https://issuer.example/?query=x")) {
            request.setIssuer(invalid);
            assertThrows(ProtocolValidationException.class, () -> policy().create(request));
        }
    }

    static OidcConfigurationRequest validOidc() {
        OidcConfigurationRequest request = new OidcConfigurationRequest();
        request.setIssuer("https://issuer.example");
        request.setAuthorizationUrl("https://issuer.example/authorize");
        request.setTokenUrl("https://issuer.example/token");
        request.setUserInfoUrl("https://issuer.example/userinfo");
        request.setJwksUrl("https://issuer.example/jwks");
        request.setClientId("keycloak-client");
        request.setClientSecret("a-long-random-secret");
        return request;
    }

    private static OidcConfigurationPolicy policy() {
        return new OidcConfigurationPolicy(new OutboundNetworkPolicy(Set.of(), java.util.List.of(), false,
                host -> new InetAddress[] {InetAddress.getByName("93.184.216.34")}));
    }
}
