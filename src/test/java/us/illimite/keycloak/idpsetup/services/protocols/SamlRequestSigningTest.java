/*
 * Copyright 2026 illimité
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.services.protocols;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.Test;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.models.IdentityProviderModel;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.CredentialRotationRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftView;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.SamlConfigurationRequest;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** Public JSON -> production policy -> native signing configuration, including real readback. */
public class SamlRequestSigningTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    public void manualPublicRequestEnablesNativeRealmKeySigningWithSha256() throws Exception {
        SAMLIdentityProviderConfig config = nativeConfig(policy().create(request(true, null)));
        assertTrue(config.isWantAuthnRequestsSigned());
        assertEquals("RSA_SHA256", config.getSignatureAlgorithm());
        assertTrue(config.isValidateSignature());
        assertTrue(config.isPostBindingResponse());
    }

    @Test
    public void unsignedManualRequestsRemainUnsigned() throws Exception {
        for (Boolean choice : new Boolean[] { null, false }) {
            assertFalse(nativeConfig(policy().create(request(choice, null))).isWantAuthnRequestsSigned());
        }
    }

    @Test
    public void metadataRequirementsCannotBeDowngradedByFalseInput() throws Exception {
        for (String lexical : List.of("true", "1", " true ")) {
            SAMLIdentityProviderConfig config = nativeConfig(policy().create(request(false, lexical)));
            assertTrue("Metadata requires signed requests: " + lexical, config.isWantAuthnRequestsSigned());
            assertEquals("RSA_SHA256", config.getSignatureAlgorithm());
        }
        for (String lexical : List.of("false", "0")) {
            assertFalse(nativeConfig(policy().create(request(null, lexical))).isWantAuthnRequestsSigned());
            assertTrue(nativeConfig(policy().create(request(true, lexical))).isWantAuthnRequestsSigned());
        }
    }

    @Test
    public void malformedMetadataSigningRequirementIsRejectedInsteadOfIgnored() {
        for (String lexical : List.of("", "yes", "TRUE", "2")) {
            assertEquals("invalid_saml_metadata", assertThrows(ProtocolValidationException.class,
                    () -> policy().create(request(null, lexical))).getCode());
        }
    }

    @Test
    public void ownedDraftReadbackAndBothCorrectionModesRetainSigning() throws Exception {
        Map<String, String> existing = policy().create(request(true, null));
        IdentityProviderSetupDraftView view = IdentityProviderSetupDraftView.from("saml", "Fixture", existing,
                3, IdentityProviderSetupStatus.DRAFT_CREATED, SetupLinkPurpose.CREATE);
        assertEquals("true", view.getConfiguration().get("wantAuthnRequestsSigned"));
        assertFalse(view.getConfiguration().containsKey("signingCertificate"));
        for (String action : List.of("KEEP", "REPLACE")) {
            SamlConfigurationRequest edit = request(null, null);
            if ("KEEP".equals(action)) edit.setSigningCertificates(null);
            Map<String, String> corrected = DraftCorrectionPolicy.saml(policy(), existing, edit, action);
            assertTrue(nativeConfig(corrected).isWantAuthnRequestsSigned());
            assertEquals("RSA_SHA256", corrected.get("signatureAlgorithm"));
        }
    }

    @Test
    public void explicitCorrectionCanDisableElectiveSigningWithoutChangingResponseBinding() throws Exception {
        Map<String, String> existing = policy().create(request(true, null));
        SamlConfigurationRequest edit = request(false, null);
        edit.setSigningCertificates(null);
        SAMLIdentityProviderConfig config = nativeConfig(DraftCorrectionPolicy.saml(policy(), existing, edit, "KEEP"));
        assertFalse(config.isWantAuthnRequestsSigned());
        assertTrue(config.isPostBindingResponse());
    }

    @Test
    public void metadataRequiredSigningSurvivesFalseCorrectionWithoutReupload() throws Exception {
        Map<String, String> existing = policy().create(request(false, "1"));
        IdentityProviderSetupDraftView view = IdentityProviderSetupDraftView.from("saml", "Required", existing,
                3, IdentityProviderSetupStatus.DRAFT_CREATED, SetupLinkPurpose.CREATE);
        for (String action : List.of("KEEP", "REPLACE")) {
            SamlConfigurationRequest edit = request(false, null);
            if ("KEEP".equals(action)) edit.setSigningCertificates(null);
            Map<String, String> corrected = DraftCorrectionPolicy.saml(policy(), existing, edit, action);
            assertTrue(nativeConfig(corrected).isWantAuthnRequestsSigned());
            IdentityProviderSetupDraftView next = IdentityProviderSetupDraftView.from("saml", "Required", corrected,
                    4, IdentityProviderSetupStatus.DRAFT_CREATED, SetupLinkPurpose.CREATE);
            assertEquals("true", next.getConfiguration().get("authnRequestSigningRequired"));
        }
        assertEquals("true", view.getConfiguration().get("authnRequestSigningRequired"));
    }

    @Test
    public void credentialRotationPreservesNativeSigningPolicyAndAlgorithm() {
        for (String signed : List.of("true", "false", "unset")) {
            Map<String, String> original = new HashMap<>(Map.of("idpEntityId", "https://idp.example/saml",
                    "singleSignOnServiceUrl", "https://idp.example/saml/sso", "signatureAlgorithm", "RSA_SHA512",
                    "validateSignature", "true"));
            if (!"unset".equals(signed)) original.put("wantAuthnRequestsSigned", signed);
            IdentityProviderModel target = new IdentityProviderModel();
            target.setProviderId("saml");
            target.setConfig(original);
            CredentialRotationRequest request = new CredentialRotationRequest();
            request.setSigningCertificates(List.of(SamlConfigurationPolicyTest.CERTIFICATE));
            Map<String, String> rotated = CredentialDelta.forTarget(target, request, network()).applyTo(original);
            assertEquals(original.get("wantAuthnRequestsSigned"), rotated.get("wantAuthnRequestsSigned"));
            assertEquals("RSA_SHA512", rotated.get("signatureAlgorithm"));
            assertEquals(Set.of("signingCertificate"), CredentialDelta.forTarget(target, request, network()).changedKeys());
        }
    }

    private static SamlConfigurationRequest request(Boolean signed, String lexical) throws Exception {
        ObjectNode json = JSON.valueToTree(SamlConfigurationPolicyTest.validSaml());
        if (signed != null) json.put("signAuthnRequests", signed);
        if (lexical != null) {
            json.put("metadataXml", """
                    <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/saml">
                      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="%s">
                        <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
                        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/saml/slo"/>
                        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/saml/sso"/>
                      </IDPSSODescriptor>
                    </EntityDescriptor>
                    """.formatted(lexical, SamlConfigurationPolicyTest.CERTIFICATE
                            .replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "")
                            .replaceAll("\\s", "")));
        }
        return JSON.treeToValue(json, SamlConfigurationRequest.class);
    }

    private static SAMLIdentityProviderConfig nativeConfig(Map<String, String> values) {
        SAMLIdentityProviderConfig config = new SAMLIdentityProviderConfig();
        config.setConfig(new HashMap<>(values));
        return config;
    }

    private static SamlConfigurationPolicy policy() { return new SamlConfigurationPolicy(network()); }

    private static OutboundNetworkPolicy network() {
        return new OutboundNetworkPolicy(Set.of(), List.of(), false,
                host -> new InetAddress[] { InetAddress.getByName("93.184.216.34") });
    }
}
