package us.illimite.keycloak.idpsetup.services.protocols;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.net.InetAddress;
import java.util.Map;
import java.util.Set;
import java.util.List;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftView;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.OidcConfigurationRequest;
import us.illimite.keycloak.idpsetup.models.api.SamlConfigurationRequest;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class DraftCorrectionPolicyTest {
    private final OidcConfigurationPolicy policy = new OidcConfigurationPolicy(new OutboundNetworkPolicy(
            Set.of(), java.util.List.of(), false,
            host -> new InetAddress[] { InetAddress.getByName("93.184.216.34") }));
    private final SamlConfigurationPolicy samlPolicy = new SamlConfigurationPolicy(new OutboundNetworkPolicy(
            Set.of(), java.util.List.of(), false,
            host -> new InetAddress[] { InetAddress.getByName("93.184.216.34") }));

    @Test
    public void keepAndReplacePreserveLiteralSecretWhitespace() {
        var request = OidcConfigurationPolicyTest.validOidc();
        request.setClientAuthMethod("client_secret_post");
        request.setClientSecret(null);
        assertEquals(" kept-secret ", DraftCorrectionPolicy.oidc(policy,
                Map.of("clientSecret", " kept-secret ", "clientAuthMethod", "client_secret_post"),
                request, "KEEP").get("clientSecret"));
        request.setClientSecret(" replacement-secret ");
        assertEquals(" replacement-secret ", DraftCorrectionPolicy.oidc(policy,
                Map.of("clientSecret", "old", "clientAuthMethod", "client_secret_post"),
                request, "REPLACE").get("clientSecret"));
    }

    @Test
    public void keepUsesExistingSecretWithoutAcceptingSubmittedReplacement() {
        OidcConfigurationRequest request = OidcConfigurationPolicyTest.validOidc();
        request.setClientAuthMethod("client_secret_post");
        request.setClientSecret(null);
        request.setTokenUrl("https://issuer.example/new-token");
        Map<String, String> result = DraftCorrectionPolicy.oidc(policy, Map.of(
                "clientSecret", "kept-secret", "clientAuthMethod", "client_secret_post"), request, "KEEP");
        assertEquals("kept-secret", result.get("clientSecret"));
        assertEquals("https://issuer.example/new-token", result.get("tokenUrl"));
        request.setClientSecret("injected-secret");
        assertEquals("invalid_credential_action", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.oidc(policy, Map.of("clientSecret", "kept-secret"), request, "KEEP"))
                .getCode());
    }

    @Test
    public void replaceRequiresNewSecretAndNeverFallsBackToOld() {
        OidcConfigurationRequest request = OidcConfigurationPolicyTest.validOidc();
        request.setClientAuthMethod("client_secret_post");
        request.setClientSecret(null);
        assertEquals("invalid_client_secret", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.oidc(policy, Map.of("clientSecret", "old"), request, "REPLACE"))
                .getCode());
        request.setClientSecret("new-secret");
        assertEquals("new-secret", DraftCorrectionPolicy.oidc(policy,
                Map.of("clientSecret", "old"), request, "REPLACE").get("clientSecret"));
    }

    @Test
    public void unknownOrMissingActionFailsClosed() {
        OidcConfigurationRequest request = OidcConfigurationPolicyTest.validOidc();
        request.setClientAuthMethod("client_secret_post");
        assertEquals("invalid_credential_action", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.oidc(policy, Map.of(), request, null)).getCode());
        assertEquals("invalid_credential_action", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.oidc(policy, Map.of(), request, "ROTATE_LATER")).getCode());
    }

    @Test
    public void correctionCannotImplicitlyDowngradeAuthenticationMethod() {
        OidcConfigurationRequest request = OidcConfigurationPolicyTest.validOidc();
        request.setClientSecret(null);
        assertEquals("invalid_client_auth_method", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.oidc(policy,
                        Map.of("clientSecret", "existing", "clientAuthMethod", "client_secret_basic"),
                        request, "KEEP")).getCode());
    }

    @Test
    public void correctionKeepsIssuerJwtAudienceWhenRecipientChoiceIsOmitted() {
        OidcConfigurationRequest request = OidcConfigurationPolicyTest.validOidc();
        request.setClientAuthMethod("client_secret_jwt");
        request.setClientSecret(null);
        Map<String, String> existing = Map.of("clientSecret", "0123456789abcdef0123456789abcdef",
                "issuer", "https://issuer.example", "clientAssertionAudience", "https://issuer.example");
        assertEquals("https://issuer.example", DraftCorrectionPolicy.oidc(policy, existing,
                request, "KEEP").get("clientAssertionAudience"));
    }

    @Test
    public void samlKeepPreservesPostBindingsFromMetadataWithoutCopyingUnapprovedNativeFlags() {
        Map<String, String> existing = new java.util.HashMap<>(postOnlyMetadataConfig());
        existing.put("backchannelSupported", "true");
        SamlConfigurationRequest corrected = samlReadbackWithoutCredential(existing);
        Map<String, String> result = DraftCorrectionPolicy.saml(samlPolicy, existing, corrected, "KEEP");
        assertEquals("true", result.get("postBindingAuthnRequest"));
        assertEquals("true", result.get("postBindingLogout"));
        assertEquals("true", result.get("postBindingResponse"));
        assertEquals(existing.get("signingCertificate"), result.get("signingCertificate"));
        org.junit.Assert.assertFalse(result.containsKey("backchannelSupported"));
    }

    @Test
    public void samlLiteralCertificateReplacePreservesPostBindingsWithoutMetadata() {
        Map<String, String> existing = postOnlyMetadataConfig();
        SamlConfigurationRequest corrected = samlReadbackWithoutCredential(existing);
        corrected.setSigningCertificates(List.of(SamlConfigurationPolicyTest.CERTIFICATE));
        Map<String, String> result = DraftCorrectionPolicy.saml(samlPolicy, existing, corrected, "REPLACE");
        assertEquals("true", result.get("postBindingAuthnRequest"));
        assertEquals("true", result.get("postBindingLogout"));
        assertEquals("true", result.get("postBindingResponse"));
    }

    @Test
    public void explicitRedirectMetadataReplacesPriorPostBindings() {
        Map<String, String> existing = postOnlyMetadataConfig();
        SamlConfigurationRequest corrected = samlReadbackWithoutCredential(existing);
        corrected.setMetadataXml(samlMetadata("HTTP-Redirect"));
        Map<String, String> result = DraftCorrectionPolicy.saml(samlPolicy, existing, corrected, "REPLACE");
        assertEquals("false", result.get("postBindingAuthnRequest"));
        assertEquals("false", result.get("postBindingLogout"));
        assertEquals("true", result.get("postBindingResponse"));
    }

    @Test
    public void samlCorrectionRejectsUnsupportedStoredBindingValue() {
        Map<String, String> existing = new java.util.HashMap<>(postOnlyMetadataConfig());
        existing.put("postBindingAuthnRequest", "on");
        assertEquals("invalid_saml_binding", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.saml(samlPolicy, existing,
                        samlReadbackWithoutCredential(existing), "KEEP")).getCode());
    }

    @Test
    public void oidcKeepDoesNotChangeSubmittedFieldsOnSuccessOrFailure() {
        for (boolean valid : new boolean[] {true, false}) {
            var request = OidcConfigurationPolicyTest.validOidc();
            request.setClientAuthMethod("client_secret_jwt"); request.setClientSecret(null);
            if (!valid) request.setIssuer(null);
            var existing = Map.of("clientSecret", "0123456789abcdef0123456789abcdef",
                    "issuer", "https://issuer.example", "clientAssertionAudience", "https://issuer.example");
            if (valid) {
                var result = DraftCorrectionPolicy.oidc(policy, existing, request, "KEEP");
                assertEquals("https://issuer.example", result.get("clientAssertionAudience"));
                org.junit.Assert.assertNull(request.getClientSecret());
                org.junit.Assert.assertNull(request.getJwtAudience());
                assertEquals(result, DraftCorrectionPolicy.oidc(policy, existing, request, "KEEP"));
            } else {
                assertEquals("invalid_issuer", assertThrows(ProtocolValidationException.class,
                        () -> DraftCorrectionPolicy.oidc(policy, existing, request, "KEEP")).getCode());
            }
            org.junit.Assert.assertNull(request.getClientSecret());
            org.junit.Assert.assertNull(request.getJwtAudience());
        }
    }

    @Test
    public void samlKeepDoesNotChangeSubmittedFieldsOnSuccessOrFailure() {
        for (boolean valid : new boolean[] {true, false}) {
            var existing = new java.util.HashMap<>(postOnlyMetadataConfig());
            existing.put(IdentityProviderSetupDraftView.REQUEST_SIGNING_REQUIRED_CONFIG_KEY, "true");
            var request = samlReadbackWithoutCredential(existing);
            if (!valid) request.setEntityId(null);
            if (valid) {
                var result = DraftCorrectionPolicy.saml(samlPolicy, existing, request, "KEEP");
                assertEquals("true", result.get("wantAuthnRequestsSigned"));
                org.junit.Assert.assertNull(request.getSigningCertificates());
                org.junit.Assert.assertNull(request.getSignAuthnRequests());
                assertEquals(result, DraftCorrectionPolicy.saml(samlPolicy, existing, request, "KEEP"));
            } else {
                assertEquals("invalid_entity_id", assertThrows(ProtocolValidationException.class,
                        () -> DraftCorrectionPolicy.saml(samlPolicy, existing, request, "KEEP")).getCode());
            }
            org.junit.Assert.assertNull(request.getSigningCertificates());
            org.junit.Assert.assertNull(request.getSignAuthnRequests());
        }
    }

    @Test
    public void copiedCorrectionsStillRejectUnknownFields() {
        var oidc = OidcConfigurationPolicyTest.validOidc();
        oidc.setClientAuthMethod("client_secret_post"); oidc.setClientSecret(null);
        oidc.captureUnknown("unsupported", "value");
        assertEquals("unknown_fields", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.oidc(policy, Map.of("clientSecret", "retained"), oidc, "KEEP")).getCode());
        org.junit.Assert.assertNull(oidc.getClientSecret());
        var existing = postOnlyMetadataConfig();
        var saml = samlReadbackWithoutCredential(existing); saml.captureUnknown("unsupported", "value");
        assertEquals("unknown_fields", assertThrows(ProtocolValidationException.class,
                () -> DraftCorrectionPolicy.saml(samlPolicy, existing, saml, "KEEP")).getCode());
        org.junit.Assert.assertNull(saml.getSigningCertificates());
    }

    private Map<String, String> postOnlyMetadataConfig() {
        SamlConfigurationRequest request = SamlConfigurationPolicyTest.validSaml();
        request.setMetadataXml(samlMetadata("HTTP-POST"));
        return samlPolicy.create(request);
    }

    private static String samlMetadata(String binding) {
        return """
                <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/saml">
                  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
                    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:%s" Location="https://idp.example/saml/slo"/>
                    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:%s" Location="https://idp.example/saml/sso"/>
                  </IDPSSODescriptor>
                </EntityDescriptor>
                """.formatted(SamlConfigurationPolicyTest.CERTIFICATE.replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "").replaceAll("\\s", ""), binding, binding);
    }

    private static SamlConfigurationRequest samlReadbackWithoutCredential(Map<String, String> existing) {
        Map<String, String> readback = IdentityProviderSetupDraftView.from("saml", "Draft", existing, 1,
                IdentityProviderSetupStatus.DRAFT_CREATED, SetupLinkPurpose.CREATE).getConfiguration();
        SamlConfigurationRequest request = new SamlConfigurationRequest();
        request.setEntityId(readback.get("idpEntityId"));
        request.setSingleSignOnServiceUrl(readback.get("singleSignOnServiceUrl"));
        request.setSingleLogoutServiceUrl(readback.get("singleLogoutServiceUrl"));
        request.setNameIdPolicyFormat(readback.get("nameIDPolicyFormat"));
        request.setPrincipalType(readback.get("principalType"));
        request.setPrincipalAttribute(readback.get("principalAttribute"));
        return request;
    }
}
