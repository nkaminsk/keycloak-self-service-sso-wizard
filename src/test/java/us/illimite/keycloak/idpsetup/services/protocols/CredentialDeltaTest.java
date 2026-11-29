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

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.net.InetAddress;

import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.CredentialRotationRequest;
import us.illimite.keycloak.idpsetup.models.api.SamlConfigurationRequest;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class CredentialDeltaTest {

    @Test
    public void oidcDeltaChangesOnlyClientSecret() {
        Map<String, String> before = new HashMap<>(Map.of(
                "issuer", "https://issuer.example",
                "tokenUrl", "https://issuer.example/token",
                "clientId", "fixed",
                "clientSecret", "old"));

        Map<String, String> after = CredentialDelta.oidcClientSecret("new").applyTo(before);

        assertEquals("new", after.get("clientSecret"));
        assertEquals("https://issuer.example/token", after.get("tokenUrl"));
        assertEquals("fixed", after.get("clientId"));
        assertEquals(Set.of("clientSecret"), CredentialDelta.oidcClientSecret("new").changedKeys());
        assertEquals("old", before.get("clientSecret"));
    }

    @Test
    public void oidcRotationRejectsStructuralOrUnknownInput() {
        CredentialRotationRequest request = new CredentialRotationRequest();
        request.setClientSecret("new");
        request.captureUnknown("tokenUrl", "https://evil.example/token");

        assertEquals("unknown_fields", assertThrows(ProtocolValidationException.class,
                () -> CredentialDelta.forTarget(target("oidc", Map.of("clientSecret", "old")), request)).getCode());
    }

    @Test
    public void vaultReferencesAreRejectedForRotationAndOwnedDraftRevalidation() {
        IdentityProviderModel target = target("oidc", Map.of("clientSecret", "${vault.owner_managed}"));
        for (String value : List.of("${vault.other_connection}", " \t${vault.secret}\r\n")) {
            assertThrows(ProtocolValidationException.class,
                    () -> new CredentialDelta(Map.of("clientSecret", value)));
            CredentialRotationRequest request = new CredentialRotationRequest();
            request.setClientSecret(value);
            assertEquals("invalid_client_secret", assertThrows(ProtocolValidationException.class,
                    () -> CredentialDelta.forTarget(target, request)).getCode());
            assertThrows(ProtocolValidationException.class, () -> CredentialDelta.fromOwnedDraft(
                    target, target("oidc", Map.of("clientSecret", value))));
        }
        // An owner-managed reference on the old live provider does not prevent replacing it with a literal.
        assertEquals(" replacement ", CredentialDelta.oidcClientSecret(" replacement ")
                .applyTo(target.getConfig()).get("clientSecret"));
        assertEquals("${vault.owner_managed}", target.getConfig().get("clientSecret"));
    }

    @Test
    public void rotationRequiresTheLiveAndTestedProvidersToVerifyWithStaticCertificates() {
        var request = new CredentialRotationRequest();
        request.setSigningCertificates(List.of(SamlConfigurationPolicyTest.CERTIFICATE));
        var staticTarget = target("saml", Map.of("validateSignature", "true"));
        for (Map<String, String> settings : List.of(Map.<String, String>of(),
                Map.of("validateSignature", "false"),
                Map.of("validateSignature", "true", "useMetadataDescriptorUrl", "true",
                        "metadataDescriptorUrl", "https://idp.example/metadata"))) {
            var unsupported = target("saml", settings);
            unsupported.getConfig().put("signingCertificate", SamlConfigurationPolicyTest.CERTIFICATE);
            assertThrows(ProtocolValidationException.class, () -> CredentialDelta.forTarget(unsupported, request));
            assertThrows(ProtocolValidationException.class, () -> CredentialDelta.fromOwnedDraft(staticTarget, unsupported));
            var staticDraft = target("saml", Map.of("validateSignature", "true",
                    "signingCertificate", SamlConfigurationPolicyTest.CERTIFICATE));
            assertThrows(ProtocolValidationException.class, () -> CredentialDelta.fromOwnedDraft(unsupported, staticDraft));
        }
    }

    @Test
    public void samlDeltaChangesOnlyVerificationCertificates() {
        CredentialRotationRequest request = new CredentialRotationRequest();
        request.setSigningCertificates(List.of(SamlConfigurationPolicyTest.CERTIFICATE));
        IdentityProviderModel target = target("saml", Map.of(
                "validateSignature", "true",
                "idpEntityId", "https://idp.example/saml",
                "singleSignOnServiceUrl", "https://idp.example/sso",
                "signingCertificate", "old"));

        CredentialDelta delta = CredentialDelta.forTarget(target, request);
        Map<String, String> after = delta.applyTo(target.getConfig());

        assertEquals("https://idp.example/saml", after.get("idpEntityId"));
        assertEquals("https://idp.example/sso", after.get("singleSignOnServiceUrl"));
        assertFalse("old".equals(after.get("signingCertificate")));
        assertEquals(Set.of("signingCertificate"), delta.changedKeys());
    }

    @Test
    public void rejectsWrongCredentialKindAndArbitraryDeltaKeys() {
        CredentialRotationRequest oidcWithCertificate = new CredentialRotationRequest();
        oidcWithCertificate.setSigningCertificates(List.of(SamlConfigurationPolicyTest.CERTIFICATE));
        assertEquals("invalid_client_secret", assertThrows(ProtocolValidationException.class,
                () -> CredentialDelta.forTarget(target("oidc", Map.of()), oidcWithCertificate)).getCode());

        assertThrows(IllegalArgumentException.class,
                () -> new CredentialDelta(Map.of("tokenUrl", "https://evil.example")));
    }

    @Test
    public void metadataRotationKeepsTheAdvertisedPostEndpointSelectedDuringCreation() {
        String metadata = samlMetadata("https://idp.example/saml", "https://idp.example/redirect-sso")
                .replace("</IDPSSODescriptor>", """
                        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                            Location="https://idp.example/post-sso"/>
                        </IDPSSODescriptor>
                        """);
        var create = new SamlConfigurationRequest();
        create.setMetadataXml(metadata);
        create.setRequestBinding("HTTP_POST");
        var target = target("saml", new SamlConfigurationPolicy(publicNetwork()).create(create));
        var rotation = new CredentialRotationRequest();
        rotation.setMetadataXml(metadata);
        assertEquals(Set.of("signingCertificate"), CredentialDelta.forTarget(target, rotation, publicNetwork()).changedKeys());
        rotation.setMetadataXml(metadata.replace("post-sso", "different-sso"));
        assertEquals("metadata_mismatch", assertThrows(ProtocolValidationException.class,
                () -> CredentialDelta.forTarget(target, rotation, publicNetwork())).getCode());
    }

    @Test
    public void samlMetadataRotationRequiresExactStructuralMatch() {
        IdentityProviderModel target = target("saml", Map.of(
                "validateSignature", "true",
                "idpEntityId", "https://idp.example/saml",
                "singleSignOnServiceUrl", "https://idp.example/sso",
                "singleLogoutServiceUrl", "https://idp.example/slo",
                "signingCertificate", "old"));
        CredentialRotationRequest matching = new CredentialRotationRequest();
        matching.setMetadataXml(samlMetadata("https://idp.example/saml", "https://idp.example/sso"));

        CredentialDelta delta = CredentialDelta.forTarget(target, matching, publicNetwork());
        assertEquals(Set.of("signingCertificate"), delta.changedKeys());

        CredentialRotationRequest drift = new CredentialRotationRequest();
        drift.setMetadataXml(samlMetadata("https://idp.example/saml", "https://evil.example/sso"));
        assertEquals("metadata_mismatch", assertThrows(ProtocolValidationException.class,
                () -> CredentialDelta.forTarget(target, drift, publicNetwork())).getCode());
    }

    @Test
    public void samlCertificateRotationPreservesNativeResponseBindingIncludingUnsetDefault() {
        for (String binding : List.of("unset", "false", "true")) {
            Map<String, String> original = new HashMap<>(Map.of(
                    "validateSignature", "true",
                    "idpEntityId", "https://idp.example/saml",
                    "singleSignOnServiceUrl", "https://idp.example/sso",
                    "singleLogoutServiceUrl", "https://idp.example/slo",
                    "postBindingAuthnRequest", "false",
                    "postBindingLogout", "true",
                    "signingCertificate", "old"));
            if (!"unset".equals(binding)) original.put("postBindingResponse", binding);
            IdentityProviderModel target = target("saml", original);
            for (boolean metadata : List.of(false, true)) {
                CredentialRotationRequest request = new CredentialRotationRequest();
                if (metadata) request.setMetadataXml(samlMetadata("https://idp.example/saml", "https://idp.example/sso"));
                else request.setSigningCertificates(List.of(SamlConfigurationPolicyTest.CERTIFICATE));
                CredentialDelta delta = CredentialDelta.forTarget(target, request, publicNetwork());
                Map<String, String> after = delta.applyTo(original);
                assertEquals(Set.of("signingCertificate"), delta.changedKeys());
                Map<String, String> expected = new HashMap<>(original);
                expected.put("signingCertificate", delta.replacements().get("signingCertificate"));
                assertEquals(expected, after);
                assertEquals(original, target.getConfig());
            }
        }
    }

    private static IdentityProviderModel target(String providerId, Map<String, String> config) {
        IdentityProviderModel target = new IdentityProviderModel();
        target.setProviderId(providerId);
        target.setConfig(new HashMap<>(config));
        return target;
    }

    private static OutboundNetworkPolicy publicNetwork() {
        return new OutboundNetworkPolicy(Set.of(), List.of(), false,
                host -> new InetAddress[] {InetAddress.getByName("93.184.216.34")});
    }

    private static String samlMetadata(String entityId, String sso) {
        String certificate = SamlConfigurationPolicyTest.CERTIFICATE
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s", "");
        return """
                <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
                    xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s">
                  <IDPSSODescriptor>
                    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>
                      <ds:X509Certificate>%s</ds:X509Certificate>
                    </ds:X509Data></ds:KeyInfo></KeyDescriptor>
                    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                        Location="%s"/>
                    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                        Location="https://idp.example/slo"/>
                  </IDPSSODescriptor>
                </EntityDescriptor>
                """.formatted(entityId, certificate, sso);
    }
}
