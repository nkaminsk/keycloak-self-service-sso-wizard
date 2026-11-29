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

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.net.InetAddress;

import org.junit.Test;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.SamlConfigurationRequest;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class SamlConfigurationPolicyTest {

    @Test
    public void principalTypeNormalizationDoesNotDependOnDefaultLocale() {
        var previous = java.util.Locale.getDefault();
        var display = java.util.Locale.getDefault(java.util.Locale.Category.DISPLAY);
        var format = java.util.Locale.getDefault(java.util.Locale.Category.FORMAT);
        try {
            java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
            var request = validSaml(); request.setPrincipalType("friendly_attribute"); request.setPrincipalAttribute("userId");
            assertEquals("FRIENDLY_ATTRIBUTE", policy().create(request).get("principalType"));
        } finally {
            java.util.Locale.setDefault(previous);
            java.util.Locale.setDefault(java.util.Locale.Category.DISPLAY, display);
            java.util.Locale.setDefault(java.util.Locale.Category.FORMAT, format);
        }
    }

    @Test
    public void manualBindingIsTypedAndCorrectionsKeepItUnlessExplicitlyChanged() throws Exception {
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        SamlConfigurationRequest request = validSaml();
        mapper.readerForUpdating(request).readValue("{\"requestBinding\":\"HTTP_POST\"}");
        Map<String,String> config = policy().create(request);
        assertEquals("true", config.get("postBindingAuthnRequest")); assertEquals("true", config.get("postBindingResponse"));
        SamlConfigurationRequest corrected = validSaml(); corrected.setSigningCertificates(null);
        assertEquals("true", DraftCorrectionPolicy.saml(policy(), config, corrected, "KEEP").get("postBindingAuthnRequest"));
        corrected.setSigningCertificates(null);
        mapper.readerForUpdating(corrected).readValue("{\"requestBinding\":\"HTTP_REDIRECT\"}");
        assertEquals("false", DraftCorrectionPolicy.saml(policy(), config, corrected, "KEEP").get("postBindingAuthnRequest"));
        mapper.readerForUpdating(request).readValue("{\"requestBinding\":\"ARTIFACT\"}");
        assertEquals("invalid_request_binding", assertThrows(ProtocolValidationException.class,
                () -> policy().create(request)).getCode());
    }

    @Test
    public void postOnlyMetadataConfiguresNativePostAuthnRequestAndLogout() {
        SAMLIdentityProviderConfig nativeConfig = nativeMetadataConfig(
                service("SingleSignOnService", "HTTP-POST", "https://idp.example/post-sso"),
                service("SingleLogoutService", "HTTP-POST", "https://idp.example/post-slo"));
        assertEquals("https://idp.example/post-sso", nativeConfig.getSingleSignOnServiceUrl());
        assertTrue(nativeConfig.isPostBindingAuthnRequest());
        assertEquals("https://idp.example/post-slo", nativeConfig.getSingleLogoutServiceUrl());
        assertTrue(nativeConfig.isPostBindingLogout());
        assertTrue(nativeConfig.isPostBindingResponse());
    }

    @Test
    public void redirectOnlyMetadataConfiguresNativeRedirectAuthnRequestAndLogout() {
        SAMLIdentityProviderConfig nativeConfig = nativeMetadataConfig(
                service("SingleSignOnService", "HTTP-Redirect", "https://idp.example/redirect-sso"),
                service("SingleLogoutService", "HTTP-Redirect", "https://idp.example/redirect-slo"));
        assertEquals("https://idp.example/redirect-sso", nativeConfig.getSingleSignOnServiceUrl());
        assertFalse(nativeConfig.isPostBindingAuthnRequest());
        assertEquals("https://idp.example/redirect-slo", nativeConfig.getSingleLogoutServiceUrl());
        assertFalse(nativeConfig.isPostBindingLogout());
        assertTrue(nativeConfig.isPostBindingResponse());
        assertEquals("false", nativeConfig.getConfig().get("postBindingAuthnRequest"));
        assertEquals("false", nativeConfig.getConfig().get("postBindingLogout"));
    }

    @Test
    public void distinctMetadataEndpointsPreferRedirectRegardlessOfDocumentOrder() {
        String post = service("SingleSignOnService", "HTTP-POST", "https://idp.example/post-sso");
        String redirect = service("SingleSignOnService", "HTTP-Redirect", "https://idp.example/redirect-sso");
        for (String endpoints : List.of(post + redirect, redirect + post)) {
            SAMLIdentityProviderConfig nativeConfig = nativeMetadataConfig(endpoints,
                    service("SingleLogoutService", "HTTP-POST", "https://idp.example/post-slo"));
            assertEquals("https://idp.example/redirect-sso", nativeConfig.getSingleSignOnServiceUrl());
            assertFalse(nativeConfig.isPostBindingAuthnRequest());
            assertEquals("https://idp.example/post-slo", nativeConfig.getSingleLogoutServiceUrl());
            assertTrue(nativeConfig.isPostBindingLogout());
        }
    }

    @Test
    public void explicitMetadataBindingSelectsItsAdvertisedEndpointInEitherOrder() {
        String post = service("SingleSignOnService", "HTTP-POST", "https://idp.example/post-sso");
        String redirect = service("SingleSignOnService", "HTTP-Redirect", "https://idp.example/redirect-sso");
        for (String endpoints : List.of(post + redirect, redirect + post)) {
            for (String binding : List.of("HTTP_POST", "HTTP_REDIRECT")) {
                var nativeConfig = nativeMetadataConfig(endpoints, "", binding);
                boolean selectedPost = "HTTP_POST".equals(binding);
                assertEquals(selectedPost ? "https://idp.example/post-sso" : "https://idp.example/redirect-sso",
                        nativeConfig.getSingleSignOnServiceUrl());
                assertEquals(selectedPost, nativeConfig.isPostBindingAuthnRequest());
            }
        }
    }

    @Test
    public void explicitMetadataBindingCannotSelectAnUnadvertisedTransport() {
        assertEquals("metadata_mismatch", assertThrows(ProtocolValidationException.class,
                () -> nativeMetadataConfig(service("SingleSignOnService", "HTTP-Redirect",
                        "https://idp.example/redirect-sso"), "", "HTTP_POST")).getCode());
        assertEquals("metadata_mismatch", assertThrows(ProtocolValidationException.class,
                () -> nativeMetadataConfig(service("SingleSignOnService", "HTTP-POST",
                        "https://idp.example/post-sso"), "", "HTTP_REDIRECT")).getCode());
    }

    @Test
    public void rejectsMissingOrUnsupportedMetadataBindingsAndAmbiguousBindingEndpoints() {
        for (String binding : List.of("", "SOAP")) {
            assertEquals("invalid_saml_metadata", assertThrows(ProtocolValidationException.class,
                    () -> nativeMetadataConfig(service("SingleSignOnService", binding,
                            "https://idp.example/sso"), "")).getCode());
            assertEquals("invalid_saml_metadata", assertThrows(ProtocolValidationException.class,
                    () -> nativeMetadataConfig(service("SingleSignOnService", "HTTP-POST",
                            "https://idp.example/sso"), service("SingleLogoutService", binding,
                                    "https://idp.example/slo"))).getCode());
        }
        assertEquals("invalid_saml_metadata", assertThrows(ProtocolValidationException.class,
                () -> nativeMetadataConfig(
                        service("SingleSignOnService", "HTTP-POST", "https://idp.example/one")
                        + service("SingleSignOnService", "HTTP-POST", "https://idp.example/two"), "")).getCode());
    }

    @Test
    public void logoutWithBothDistinctEndpointsUsesItsOwnRedirectSelection() {
        SAMLIdentityProviderConfig nativeConfig = nativeMetadataConfig(
                service("SingleSignOnService", "HTTP-POST", "https://idp.example/post-sso"),
                service("SingleLogoutService", "HTTP-POST", "https://idp.example/post-slo")
                        + service("SingleLogoutService", "HTTP-Redirect", "https://idp.example/redirect-slo"));
        assertTrue(nativeConfig.isPostBindingAuthnRequest());
        assertEquals("https://idp.example/redirect-slo", nativeConfig.getSingleLogoutServiceUrl());
        assertFalse(nativeConfig.isPostBindingLogout());
    }

    private static String service(String kind, String binding, String location) {
        return "<%s Binding=\"%s\" Location=\"%s\"/>".formatted(kind,
                binding.isEmpty() ? "" : "urn:oasis:names:tc:SAML:2.0:bindings:" + binding, location);
    }

    private static SAMLIdentityProviderConfig nativeMetadataConfig(String sso, String slo) {
        return nativeMetadataConfig(sso, slo, null);
    }

    private static SAMLIdentityProviderConfig nativeMetadataConfig(String sso, String slo, String requestBinding) {
        return nativeMetadataConfig(sso, slo, requestBinding, null);
    }

    @Test public void explicitLogoutCompletesMetadataAndMustMatchAnAdvertisedEndpoint() {
        String logout = "https://idp.example/logout";
        String sso = service("SingleSignOnService", "HTTP-POST", "https://idp.example/sso");
        assertEquals(logout, nativeMetadataConfig(sso, "", null, logout).getSingleLogoutServiceUrl());
        String advertised = service("SingleLogoutService", "HTTP-POST", logout);
        assertTrue(nativeMetadataConfig(sso, advertised, null, logout).isPostBindingLogout());
        assertEquals("metadata_mismatch", assertThrows(ProtocolValidationException.class,
                () -> nativeMetadataConfig(sso, advertised, null, "https://idp.example/other")).getCode());
    }

    private static SAMLIdentityProviderConfig nativeMetadataConfig(String sso, String slo, String requestBinding, String explicitLogout) {
        SamlConfigurationRequest request = validSaml();
        request.setRequestBinding(requestBinding);
        request.setSingleSignOnServiceUrl(null);
        request.setSingleLogoutServiceUrl(explicitLogout);
        request.setMetadataXml("""
                <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/saml">
                  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
                    %s%s
                  </IDPSSODescriptor>
                </EntityDescriptor>
                """.formatted(CERTIFICATE.replace("-----BEGIN CERTIFICATE-----", "")
                        .replace("-----END CERTIFICATE-----", "").replaceAll("\\s", ""), sso, slo));
        SAMLIdentityProviderConfig nativeConfig = new SAMLIdentityProviderConfig();
        nativeConfig.setConfig(new java.util.HashMap<>(policy().create(request)));
        return nativeConfig;
    }

    static final String CERTIFICATE = """
            -----BEGIN CERTIFICATE-----
            MIICzzCCAbegAwIBAgIIJ3/+CQe2RE8wDQYJKoZIhvcNAQEMBQAwFjEUMBIGA1UE
            AxMLUG9saWN5IFRlc3QwHhcNMjYwODIyMDExODI5WhcNMzYwODE5MDExODI5WjAW
            MRQwEgYDVQQDEwtQb2xpY3kgVGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
            AQoCggEBAPu+vyCND2N1Sijz06ojhM69THA+8Q5YxMUNrDUJPZv15Lf005RRAhlj
            evUVxMnfVPS0mpWNVcMFcr6msAoJyAOIKV+Rv8NOv0X9gcAIsjZvHVb1tJgwYjLA
            MP4+eUu/5lksQQTTHNn2jpx9AQ/0QXVRtopNeRKYnRZ/yJGAkeWFhaxs1YvBCJ20
            0lKAAYO5BBCjFUJR33m7TlV4yYk1Lt0J8HsDMhw62dvcauY9DxEtcgjoXUAVSmPT
            hUrq9fjkSbKCQL3rOJM9IaCN48YTK9tOhOQq38I/HcP02sagy0t7urS5Q611+Sll
            vkRhOxL2DC2r5DqDNyFKYB89pIn+wckCAwEAAaMhMB8wHQYDVR0OBBYEFGWqT69R
            yXF/pdwYAJo9MJNqphoMMA0GCSqGSIb3DQEBDAUAA4IBAQAhWjtvMolbtNaXbODu
            5h4pPC/ZKRyN3GQt9hZQZnRoYErU+hvBGqVN5zicd5aPH1ppDyTZtHPW1Ox9YIMx
            wa1CXXAXReEH3dT7vfKa+4y54b+XIe6ybi3MdwybehIV/z1GaXtEOq3bbe/qBIKX
            twYBXb916cKYfmRMi/nYfkTE+kjF/dg/1P9SDlOOSP7bfsGXqQgRkvvNPUjCAWmS
            1uNxxf27wOXsQQajj63KB+XQoZGuoCK5kut3dCWd7BRM+OJ9a0OeEe8uXICfAF2d
            xcZ4Q2DXdYAZm781LPvLS9TC17Y55vJntIxtsG1r32h2M1SrNgvtRaI+ISq2HLqD
            /jaH
            -----END CERTIFICATE-----
            """;

    @Test
    public void explicitNameIdRequestCanChooseAnotherAdvertisedMetadataFormat() {
        SamlConfigurationRequest request = validSaml();
        String certificate = CERTIFICATE.replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "").replaceAll("\\s", "");
        request.setMetadataXml("""
                <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/saml">
                  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
                    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</NameIDFormat>
                    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</NameIDFormat>
                    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/saml/sso"/>
                  </IDPSSODescriptor>
                </EntityDescriptor>
                """.formatted(certificate));
        assertEquals("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", policy().create(request).get("nameIDPolicyFormat"));
    }

    @Test
    public void missingNameIdPolicyUsesPersistentWhileIdentityCanUseAnAttribute() {
        SamlConfigurationRequest request = validSaml();
        request.setNameIdPolicyFormat(null);
        assertEquals("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", policy().create(request).get("nameIDPolicyFormat"));
    }

    @Test
    public void buildsOnlySupportedKeysAndNormalizesCertificate() {
        Map<String, String> config = policy().create(validSaml());

        assertEquals(Set.of("idpEntityId", "singleSignOnServiceUrl", "singleLogoutServiceUrl",
                "nameIDPolicyFormat", "principalType", "principalAttribute", "validateSignature",
                "signingCertificate", "postBindingAuthnRequest", "postBindingLogout",
                "postBindingResponse"), config.keySet());
        assertEquals("true", config.get("postBindingResponse"));
        assertEquals("true", config.get("validateSignature"));
        assertFalse(config.get("signingCertificate").contains("BEGIN CERTIFICATE"));
        assertFalse(config.get("signingCertificate").contains("\n"));
    }

    @Test
    public void rejectsUnknownFieldsAndMalformedCertificates() {
        SamlConfigurationRequest unknown = validSaml();
        unknown.captureUnknown("wantAuthnRequestsSigned", true);
        assertEquals("unknown_fields", assertThrows(ProtocolValidationException.class,
                () -> policy().create(unknown)).getCode());

        SamlConfigurationRequest malformed = validSaml();
        malformed.setSigningCertificates(List.of("not-a-certificate"));
        assertEquals("invalid_signing_certificate", assertThrows(ProtocolValidationException.class,
                () -> policy().create(malformed)).getCode());
    }

    @Test
    public void rejectsUnsafeEnumsAndOversizedMetadata() {
        SamlConfigurationRequest unsafePrincipal = validSaml();
        unsafePrincipal.setPrincipalType("EXPRESSION");
        assertEquals("invalid_principal_type", assertThrows(ProtocolValidationException.class,
                () -> policy().create(unsafePrincipal)).getCode());

        SamlConfigurationRequest oversized = validSaml();
        oversized.setMetadataXml("x".repeat(128 * 1024 + 1));
        assertEquals("metadata_too_large", assertThrows(ProtocolValidationException.class,
                () -> policy().create(oversized)).getCode());
        assertTrue(oversized.getMetadataXml().length() > 128 * 1024);
    }

    static SamlConfigurationRequest validSaml() {
        SamlConfigurationRequest request = new SamlConfigurationRequest();
        request.setEntityId("https://idp.example/saml");
        request.setSingleSignOnServiceUrl("https://idp.example/saml/sso");
        request.setSingleLogoutServiceUrl("https://idp.example/saml/slo");
        request.setNameIdPolicyFormat("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
        request.setPrincipalType("ATTRIBUTE");
        request.setPrincipalAttribute("email");
        request.setSigningCertificates(List.of(CERTIFICATE));
        return request;
    }

    private static SamlConfigurationPolicy policy() {
        return new SamlConfigurationPolicy(new OutboundNetworkPolicy(Set.of(), List.of(), false,
                host -> new InetAddress[] {InetAddress.getByName("93.184.216.34")}));
    }
}
