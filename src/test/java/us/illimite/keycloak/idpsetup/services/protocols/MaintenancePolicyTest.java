package us.illimite.keycloak.idpsetup.services.protocols;

import static org.junit.Assert.*;
import java.util.*;
import java.time.Instant;
import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public class MaintenancePolicyTest {
    @Test public void certificateMaintenanceRequiresStaticVerificationOnTheLiveAndTestedProviders() {
        var generic = SetupPolicy.generic();
        var policy = new SetupPolicy(generic.schemaVersion(), generic.allowedProtocols(), generic.allowedProviderIds(),
                generic.allowedOidcAuthMethods(), generic.defaultTtlSeconds(), generic.maxTtlSeconds(), true, true,
                generic.mappings(), generic.branding(), generic.completion(),
                Set.of(SetupPolicy.MaintenanceCapability.CERTIFICATE_REPLACE, SetupPolicy.MaintenanceCapability.DISPLAY_NAME),
                generic.domains());
        var request = new MaintenanceRequest();
        request.setCertificateOperation("REPLACE");
        request.setSigningCertificates(List.of(SamlConfigurationPolicyTest.CERTIFICATE));
        var live = new IdentityProviderModel();
        live.setProviderId("saml");
        live.setConfig(Map.of("validateSignature", "true"));
        var staged = MaintenanceDelta.prepare(live, request, policy);
        var draft = new IdentityProviderModel(live);
        draft.getConfig().putAll(staged.probeReplacements());

        var descriptor = new IdentityProviderModel(live);
        descriptor.getConfig().put("useMetadataDescriptorUrl", "true");
        descriptor.setMetadataDescriptorUrl("https://idp.example/metadata");
        assertThrows(ProtocolValidationException.class, () -> MaintenanceDelta.prepare(descriptor, request, policy));
        assertThrows(ProtocolValidationException.class, () -> MaintenanceDelta.activation(descriptor, draft, staged.plan(), policy));
        draft.getConfig().putAll(descriptor.getConfig());
        assertThrows(ProtocolValidationException.class, () -> MaintenanceDelta.activation(live, draft, staged.plan(), policy));

        var display = new MaintenanceRequest();
        display.setDisplayName("Example SSO");
        var displayPlan = MaintenanceDelta.prepare(descriptor, display, policy).plan();
        assertEquals(descriptor.getConfig(), MaintenanceDelta.activation(descriptor, draft, displayPlan, policy));
    }

    @Test public void renewedCertificateCannotProveANewSigningKey() throws Exception {
        var generator=java.security.KeyPairGenerator.getInstance("RSA"); generator.initialize(2048);
        var oldKey=generator.generateKeyPair(); var newKey=generator.generateKeyPair();
        var old=certificate(oldKey,1);
        var renewal=certificate(oldKey,2);
        var next=certificate(newKey,10);
        String oldDer=Base64.getEncoder().encodeToString(old.getEncoded());
        String renewalDer=Base64.getEncoder().encodeToString(renewal.getEncoded());
        String nextDer=Base64.getEncoder().encodeToString(next.getEncoded());
        assertNotEquals(oldDer,renewalDer);
        byte[] assertion="signed upstream assertion".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var signature=java.security.Signature.getInstance("SHA256withRSA");
        signature.initSign(oldKey.getPrivate()); signature.update(assertion); byte[] oldSignature=signature.sign();
        signature.initVerify(renewal.getPublicKey()); signature.update(assertion); assertTrue(signature.verify(oldSignature));
        signature.initVerify(next.getPublicKey()); signature.update(assertion); assertFalse(signature.verify(oldSignature));
        signature.initSign(newKey.getPrivate()); signature.update(assertion); byte[] newSignature=signature.sign();
        signature.initVerify(next.getPublicKey()); signature.update(assertion); assertTrue(signature.verify(newSignature));
        var generic=SetupPolicy.generic();
        var policy=new SetupPolicy(generic.schemaVersion(),generic.allowedProtocols(),generic.allowedProviderIds(),generic.allowedOidcAuthMethods(),
                generic.defaultTtlSeconds(),generic.maxTtlSeconds(),true,true,generic.mappings(),generic.branding(),generic.completion(),
                Set.of(SetupPolicy.MaintenanceCapability.CERTIFICATE_ADD,SetupPolicy.MaintenanceCapability.CERTIFICATE_REPLACE),generic.domains());
        var target=new IdentityProviderModel();target.setProviderId("saml");target.setConfig(Map.of("signingCertificate",oldDer,"validateSignature","true"));
        var draft=new IdentityProviderModel(target);draft.getConfig().put("signingCertificate",renewalDer);
        for(String operation:List.of("ADD","REPLACE")) {
            var request=new MaintenanceRequest();request.setCertificateOperation(operation);request.setSigningCertificates(List.of(renewalDer));
            assertThrows(ProtocolValidationException.class,()->MaintenanceDelta.prepare(target,request,policy));
            var selectedPlan=new MaintenanceDelta.Plan(false,Set.of(),Set.of(),false,operation);
            assertThrows(ProtocolValidationException.class,()->MaintenanceDelta.activation(target,draft,selectedPlan,policy));
            assertThrows(ProtocolValidationException.class,()->CertificateSetPolicy.plan(operation,List.of(renewalDer),oldDer,Instant.now()));
            assertThrows(ProtocolValidationException.class,()->CertificateSetPolicy.plan(operation,List.of(nextDer,renewalDer),oldDer,Instant.now()));
            assertEquals(nextDer,CertificateSetPolicy.plan(operation,List.of(nextDer),oldDer,Instant.now()).probe());
        }
    }

    @Test public void activationPreservesIdentityAndAppliesOnlyAuthorizedCredentialKeys() throws Exception {
        String next;try(var in=getClass().getResourceAsStream("/certificates/maintenance-new.pem")){next=new String(in.readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);}
        var generic=SetupPolicy.generic();
        var policy=new SetupPolicy(generic.schemaVersion(),generic.allowedProtocols(),generic.allowedProviderIds(),generic.allowedOidcAuthMethods(),
                generic.defaultTtlSeconds(),generic.maxTtlSeconds(),true,true,generic.mappings(),generic.branding(),generic.completion(),
                Set.of(SetupPolicy.MaintenanceCapability.CERTIFICATE_ADD),generic.domains());
        var target=new IdentityProviderModel();target.setProviderId("saml");target.setAlias("unchanged");target.setInternalId("native-id");
        target.setConfig(Map.of("idpEntityId","stable-issuer","principalType","SUBJECT","validateSignature","true","postBindingAuthnRequest","true","signingCertificate",SamlConfigurationPolicyTest.CERTIFICATE));
        var request=new MaintenanceRequest();request.setCertificateOperation("ADD");request.setSigningCertificates(List.of(next));
        var delta=MaintenanceDelta.prepare(target,request,policy);var draft=new IdentityProviderModel(target);
        draft.setConfig(new HashMap<>(target.getConfig()));draft.getConfig().putAll(delta.probeReplacements());
        var activated=MaintenanceDelta.activation(target,draft,delta.plan(),policy);
        assertEquals(2,CertificateSetPolicy.parse(List.of(activated.get("signingCertificate").split(","))).size());
        for(String key:List.of("idpEntityId","principalType","postBindingAuthnRequest","validateSignature"))assertEquals(target.getConfig().get(key),activated.get(key));
        assertEquals("native-id",target.getInternalId());assertEquals("unchanged",target.getAlias());
        assertEquals(SamlConfigurationPolicyTest.CERTIFICATE,target.getConfig().get("signingCertificate"));
    }
    @Test public void overlapActivatesUnionButProofTrustContainsOnlyNewCertificates() throws Exception {
        String old = SamlConfigurationPolicyTest.CERTIFICATE;
        String next;
        try(var in=getClass().getResourceAsStream("/certificates/maintenance-new.pem")) { next=new String(in.readAllBytes(),java.nio.charset.StandardCharsets.UTF_8); }
        var plan=CertificateSetPolicy.plan("ADD",List.of(next),old,Instant.now());
        String oldDer=CertificateSetPolicy.current(List.of(old),Instant.now()).get(0).der();
        assertFalse(plan.probe().contains(oldDer));
        assertEquals(1,CertificateSetPolicy.parse(List.of(plan.probe().split(","))).size());
        assertEquals(2,CertificateSetPolicy.parse(List.of(plan.activation().split(","))).size());
        var retire=CertificateSetPolicy.plan("RETIRE",List.of(next),plan.activation(),Instant.now());
        assertEquals(plan.probe(),retire.probe()); assertEquals(retire.probe(),retire.activation());
        assertThrows(ProtocolValidationException.class,()->CertificateSetPolicy.plan("RETIRE",List.of(next),old,Instant.now()));
        assertThrows(ProtocolValidationException.class,()->CertificateSetPolicy.plan("REPLACE",List.of(old,next),old,Instant.now()));
        assertThrows(ProtocolValidationException.class,()->CertificateSetPolicy.plan("ADD",List.of(next,"malformed"),old,Instant.now()));
    }

    @Test public void profileSelectionsPreserveUnrelatedMappersAndRejectCompetingTargets() {
        var policy=SetupPolicy.generic();
        var selected=new org.keycloak.models.IdentityProviderMapperModel();selected.setName("email");
        selected.setIdentityProviderMapper("oidc-user-attribute-idp-mapper");selected.setConfig(Map.of("user.attribute","email","claim","custom_email"));
        var unrelated=new org.keycloak.models.IdentityProviderMapperModel();unrelated.setName("owner-role");
        unrelated.setIdentityProviderMapper("oidc-hardcoded-role-idp-mapper");unrelated.setConfig(Map.of("role","owner-role"));
        var original=List.of(selected,unrelated);
        var filtered=MaintenanceDelta.profileMappers(policy,"oidc",original);
        assertEquals(List.of(selected),filtered); assertEquals(2,original.size());
        var selections=us.illimite.keycloak.idpsetup.services.profiles.SetupMappingSelection.fromNative(policy,SetupPolicy.Protocol.oidc,filtered,Set.of("email","firstName","lastName"));
        assertEquals("custom_email",selections.get(0).source().name());
        unrelated.setConfig(Map.of("user.attribute","email","claim","other_email"));
        assertThrows(ProtocolValidationException.class,()->MaintenanceDelta.profileMappers(policy,"oidc",original));
    }
    @Test public void certificateProofExcludesOldKeyAndRetirementRequiresSubset() {
        String cert = SamlConfigurationPolicyTest.CERTIFICATE;
        var set = CertificateSetPolicy.current(List.of(cert), Instant.now());
        assertEquals(1, set.size());
        assertThrows(ProtocolValidationException.class, () -> CertificateSetPolicy.current(List.of(cert,cert), Instant.now()));
        assertThrows(ProtocolValidationException.class, () -> CertificateSetPolicy.current(List.of(cert), Instant.parse("2000-01-01T00:00:00Z")));
        assertThrows(ProtocolValidationException.class, () -> CertificateSetPolicy.current(List.of(cert), Instant.parse("2100-01-01T00:00:00Z")));
        assertThrows(ProtocolValidationException.class, () -> CertificateSetPolicy.plan("ADD", List.of(cert), cert, Instant.now()));
        assertThrows(ProtocolValidationException.class, () -> CertificateSetPolicy.plan("RETIRE", List.of(), cert, Instant.now()));
        var replacement = CertificateSetPolicy.plan("REPLACE", List.of(cert), "", Instant.now());
        assertEquals(set.get(0).der(), replacement.probe());
        assertEquals(replacement.probe(), replacement.activation());
    }
    @Test public void frozenCapabilitiesAndIdentityMapperAreEnforced() {
        var target = new IdentityProviderModel(); target.setProviderId("oidc"); target.setConfig(Map.of("clientId","fixed"));
        var request = new MaintenanceRequest(); request.setDisplayName("New label");
        assertThrows(ProtocolValidationException.class, () -> MaintenanceDelta.prepare(target,request,SetupPolicy.generic()));
        request.captureUnknown("clientId", "reassigned");
        assertThrows(ProtocolValidationException.class, request::validate);
    }
    // Generate actual signed X.509 test certificates without a production crypto-provider dependency.
    private static java.security.cert.X509Certificate certificate(java.security.KeyPair key,int serial) throws Exception {
        byte[] algorithm=HexFormat.of().parseHex("300d06092a864886f70d01010b0500"); // sha256WithRSAEncryption
        byte[] name=HexFormat.of().parseHex("300f310d300b06035504030c0454657374"); // CN=Test
        byte[] validity=der(0x30,der(0x17,"250101000000Z".getBytes(java.nio.charset.StandardCharsets.US_ASCII)),
                der(0x17,"350101000000Z".getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        byte[] tbs=der(0x30,der(2,new byte[]{(byte)serial}),algorithm,name,validity,name,key.getPublic().getEncoded());
        var signer=java.security.Signature.getInstance("SHA256withRSA");signer.initSign(key.getPrivate());signer.update(tbs);
        byte[] encoded=der(0x30,tbs,algorithm,der(3,new byte[]{0},signer.sign()));
        var cert=(java.security.cert.X509Certificate)java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(encoded));
        cert.verify(key.getPublic());return cert;
    }
    private static byte[] der(int tag,byte[]... values) throws Exception {
        var body=new java.io.ByteArrayOutputStream();for(var value:values)body.write(value);
        var result=new java.io.ByteArrayOutputStream();result.write(tag);int length=body.size();
        if(length<128)result.write(length);else if(length<256){result.write(0x81);result.write(length);}
        else {result.write(0x82);result.write(length>>8);result.write(length);}
        body.writeTo(result);return result.toByteArray();
    }}
