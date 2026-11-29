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
import static org.junit.Assert.assertThrows;

import java.util.Base64;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;

public class SecureMetadataParserTest {

    @Test
    public void rejectsDtdBeforeParsingSamlMetadata() {
        String xml = "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]>"
                + "<EntityDescriptor>&e;</EntityDescriptor>";

        assertEquals("invalid_saml_metadata", assertThrows(ProtocolValidationException.class,
                () -> SecureMetadataParser.parseSaml(xml)).getCode());
    }

    @Test
    public void parsesOnlyBoundedSamlIdentityProviderFields() {
        String certificate = SamlConfigurationPolicyTest.CERTIFICATE
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s", "");
        String xml = """
                <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                    xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example/saml">
                  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>
                      <ds:X509Certificate>%s</ds:X509Certificate>
                    </ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
                    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
                    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                        Location="https://idp.example/sso"/>
                    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                        Location="https://idp.example/slo"/>
                  </md:IDPSSODescriptor>
                </md:EntityDescriptor>
                """.formatted(certificate);

        SecureMetadataParser.SamlMetadata metadata = SecureMetadataParser.parseSaml(xml);

        assertEquals("https://idp.example/saml", metadata.entityId());
        assertEquals("https://idp.example/sso", metadata.singleSignOnServiceUrl());
        assertEquals("https://idp.example/slo", metadata.singleLogoutServiceUrl());
        assertEquals(1, metadata.signingCertificates().size());
        Base64.getDecoder().decode(metadata.signingCertificates().get(0));
    }

    @Test
    public void rejectsOversizedAndAmbiguousSamlMetadata() {
        assertEquals("metadata_too_large", assertThrows(ProtocolValidationException.class,
                () -> SecureMetadataParser.parseSaml("x".repeat(128 * 1024 + 1))).getCode());

        String ambiguous = """
                <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="one">
                  <IDPSSODescriptor><SingleSignOnService Location="https://one.example"/>
                  <SingleSignOnService Location="https://two.example"/></IDPSSODescriptor>
                </EntityDescriptor>
                """;
        assertEquals("invalid_saml_metadata", assertThrows(ProtocolValidationException.class,
                () -> SecureMetadataParser.parseSaml(ambiguous)).getCode());
    }

    @Test
    public void parsesBoundedOidcDiscoveryAndRejectsDuplicateSecurityFields() {
        String discovery = """
                {"issuer":"https://issuer.example",
                 "authorization_endpoint":"https://issuer.example/authorize",
                 "token_endpoint":"https://issuer.example/token",
                 "userinfo_endpoint":"https://issuer.example/userinfo",
                 "jwks_uri":"https://issuer.example/jwks"}
                """;
        SecureMetadataParser.OidcDiscovery parsed = SecureMetadataParser.parseOidcDiscovery(discovery);
        assertEquals("https://issuer.example/token", parsed.tokenUrl());

        String duplicate = "{\"issuer\":\"https://one.example\",\"issuer\":\"https://two.example\"}";
        assertEquals("invalid_oidc_discovery", assertThrows(ProtocolValidationException.class,
                () -> SecureMetadataParser.parseOidcDiscovery(duplicate)).getCode());
    }
}
