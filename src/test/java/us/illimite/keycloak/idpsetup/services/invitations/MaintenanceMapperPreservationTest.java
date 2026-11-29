package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.*;
import org.junit.Test;
import org.keycloak.models.*;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest;
import us.illimite.keycloak.idpsetup.models.api.TargetInspection;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.services.protocols.MaintenanceDelta;

public class MaintenanceMapperPreservationTest {
    private static TargetInspection inspect(IdentityProviderModel target, boolean development) {
        var storage = proxy(IdentityProviderStorageProvider.class, (p,m,a) -> "getById".equals(m.getName()) ? target : null);
        var context = proxy(KeycloakContext.class, (p,m,a) -> null);
        var session = proxy(KeycloakSession.class, (p,m,a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "getProvider" -> storage;
            default -> null;
        });
        var service = new IdentityProviderSetupService(session, new DeploymentPolicy(false, Set.of(), List.of(), development));
        return service.inspectTarget("live", null, new SetupLinkActor("owner", true, org -> true));
    }

    @Test public void inspectionIdentifiesOwnerManagedLogoutOnlyForSamlBackchannelTargets() throws Exception {
        for (String protocol : List.of("saml", "oidc")) {
            for (boolean enabled : List.of(true, false)) {
                var target = new IdentityProviderModel();
                target.setProviderId(protocol);
                target.setConfig(Map.of("backchannelSupported", Boolean.toString(enabled)));
                var json = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(inspect(target, false));
                assertTrue(json.path("backchannelLogoutOwnerManaged").isBoolean());
                assertEquals("saml".equals(protocol) && enabled, json.path("backchannelLogoutOwnerManaged").booleanValue());
            }
        }
    }

    @Test public void inspectionIncludesHttpOnlyInExplicitDevelopmentMode() throws Exception {
        for(boolean development:List.of(false,true)) {
            var target=new IdentityProviderModel();target.setProviderId("oidc");target.setConfig(Map.of(
                    "authorizationUrl","http://localhost:8080/authorize","tokenUrl","https://idp.example/token"));
            var result=inspect(target, development);
            assertEquals("https://idp.example/token",result.endpoints().get("tokenUrl"));
            assertEquals(development,result.endpoints().containsKey("authorizationUrl"));
            if(development)assertEquals("http://localhost:8080/authorize",result.endpoints().get("authorizationUrl"));
        }
    }
    @Test public void inspectionHidesUnsafeEndpointValuesInEitherDeploymentMode() throws Exception {
        for(boolean development:List.of(false,true)) for(String value:List.of("https://user:password@idp.example/token","http://user:password@localhost/token",
                "https://idp.example/token#fragment","http://localhost/token#fragment","file:///etc/passwd","not a URL","/relative")) {
            var target=new IdentityProviderModel();target.setProviderId("oidc");target.setConfig(Map.of("tokenUrl",value));
            assertTrue(inspect(target, development).endpoints().isEmpty());
        }
    }
    @Test public void inspectionExposesEligibilityWithoutFrozenPolicyOrCredentials() throws Exception {
        for(String method:List.of("client_secret_post","client_secret_basic","client_secret_jwt","private_key_jwt","unsupported")) {
            var target=new IdentityProviderModel();target.setProviderId("oidc");target.setConfig(Map.of("clientAuthMethod",method,"clientSecret","private-value"));
            var json=new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(inspect(target, false));
            assertTrue(json.has("clientSecretRotationSupported"));assertTrue(json.has("certificateChangesSupported"));
            assertEquals(method.startsWith("client_secret_"),json.path("clientSecretRotationSupported").asBoolean());
            assertFalse(json.path("certificateChangesSupported").asBoolean());assertFalse(json.toString().contains("private-value"));
        }
        for(boolean validate:List.of(true,false)) for(boolean useDescriptor:List.of(true,false)) for(String url:List.of("", "https://idp.example/metadata")) {
            var target=new IdentityProviderModel();target.setProviderId("saml");target.setConfig(Map.of(
                    "validateSignature",String.valueOf(validate),"useMetadataDescriptorUrl",String.valueOf(useDescriptor),"metadataDescriptorUrl",url));
            var json=new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(inspect(target, false));
            assertEquals(validate && !(useDescriptor && !url.isBlank()),json.path("certificateChangesSupported").asBoolean());
            assertFalse(json.path("clientSecretRotationSupported").asBoolean());
        }
    }
    @Test public void sourceEditAndActivationPreserveOwnerOptionsAndMapperIdentity() {
        for (String protocol : List.of("oidc", "saml")) {
            for (String mode : List.of("IMPORT", "FORCE")) {
                checkSourceUpdate(protocol, mode);
            }
        }
    }

    private void checkSourceUpdate(String protocol, String mode) {
        var original = mapper("live-id", "live", protocol, mode);
        var clone = mapper("draft-id", "draft", protocol, mode);
        var stored = List.of(original, clone);
        var updates = new ArrayList<String>();
        var nativeStorage = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> {
            assertEquals("getMappersByAliasStream", m.getName());
            return stored.stream().filter(mapper -> mapper.getIdentityProviderAlias().equals(a[0]));
        });
        var cachedStorage = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getMappersByAliasStream" -> {
                assertEquals("draft", a[0]);
                yield java.util.stream.Stream.of(clone);
            }
            case "updateMapper" -> {
                updates.add(((IdentityProviderMapperModel) a[0]).getId());
                yield null;
            }
            default -> throw new AssertionError(m.getName());
        });
        var session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getProvider" -> {
                assertArrayEquals(new Object[] { IdentityProviderStorageProvider.class, "jpa" }, a);
                yield nativeStorage;
            }
            case "identityProviders" -> cachedStorage;
            default -> throw new AssertionError(m.getName());
        });
        var service = new SetupMapperService(session);
        var target = new IdentityProviderModel();
        target.setAlias("live");
        target.setProviderId(protocol);
        var draft = new IdentityProviderModel();
        draft.setAlias("draft");
        draft.setProviderId(protocol);
        String source = "https://claims.example/user/email";
        String nativeSource = "oidc".equals(protocol) ? "https://claims\\.example/user/email" : source;
        String sourceKey = "oidc".equals(protocol) ? "claim" : "attribute.name";
        var selection = new IdentityProviderSetupDraftRequest.SetupMapper();
        selection.setUserAttribute("email");
        selection.setAttributeName(source);
        var plan = new MaintenanceDelta.Plan(false, Set.of(), Set.of("email"), false, null);
        service.replaceMaintenanceMappers(draft, List.of(selection), SetupPolicy.generic(), plan);
        assertEquals(mode, clone.getConfig().get("syncMode"));
        assertEquals("owner-value", clone.getConfig().get("owner.option"));
        assertEquals(nativeSource, clone.getConfig().get(sourceKey));
        assertFalse(clone.getConfig().containsKey("attribute.friendly.name"));
        // Activation must merge only source fields even if the replacement carries other options.
        clone.getConfig().put("syncMode", "INHERIT");
        clone.getConfig().put("owner.option", "clone-only");
        var managedMappers = service.validateManagedMappers(target, SetupPolicy.generic(), plan);
        service.applyMaintenanceMappers(target, draft, SetupPolicy.generic(), plan, managedMappers);
        assertEquals(List.of("draft-id", "live-id"), updates);
        assertEquals(mode, original.getConfig().get("syncMode"));
        assertEquals("owner-value", original.getConfig().get("owner.option"));
        assertEquals(nativeSource, original.getConfig().get(sourceKey));
        assertFalse(original.getConfig().containsKey("attribute.friendly.name"));
    }
    @Test public void samlUsernameMapperPreservesLiteralSourceThroughNativeLookupAndReadback() throws Exception {
        String source = " employeeId ";
        var generic = SetupPolicy.generic();
        var rule = new SetupPolicy.MappingRule("employeeUsername", "Employee username", "username", true, false,
                Map.of(SetupPolicy.Protocol.saml, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, source)));
        var policy = new SetupPolicy(1, Set.of(SetupPolicy.Protocol.saml), Set.of("generic-saml"), generic.allowedOidcAuthMethods(),
                generic.defaultTtlSeconds(), generic.maxTtlSeconds(), false, true, List.of(rule), generic.branding(),
                generic.completion(), Set.of(), generic.domains());
        var submitted = new IdentityProviderSetupDraftRequest.SetupMapper();
        submitted.setUserAttribute("username"); submitted.setAttributeName(source);
        var stored = new ArrayList<IdentityProviderMapperModel>();
        var storage = proxy(IdentityProviderStorageProvider.class, (p,m,a) -> {
            if ("createMapper".equals(m.getName())) { stored.add((IdentityProviderMapperModel)a[0]); return a[0]; }
            throw new UnsupportedOperationException(m.getName());
        });
        var context = proxy(KeycloakContext.class, (p,m,a) -> null);
        var session = proxy(KeycloakSession.class, (p,m,a) -> switch(m.getName()) {
            case "getContext" -> context;
            case "identityProviders" -> storage;
            default -> throw new UnsupportedOperationException(m.getName());
        });
        var service = new SetupMapperService(session);
        service.createDefaultMappers("draft", "saml", List.of(submitted), policy, true);
        var mapper = stored.get(0);
        assertNull(submitted.getSourceKind());
        assertEquals(source, submitted.getAttributeName());
        assertEquals("${ATTRIBUTE. employeeId }", mapper.getConfig().get("template"));
        assertEquals(source, us.illimite.keycloak.idpsetup.services.profiles.SetupMappingSelection.readDraftMappers(
                policy, SetupPolicy.Protocol.saml, stored, Set.of(), true).get(0).getAttributeName());
        var provider = new IdentityProviderModel(); provider.setProviderId("saml"); provider.setEnabled(true);
        var broker = new org.keycloak.broker.provider.BrokeredIdentityContext("stable-id", provider);
        var assertion = new org.keycloak.dom.saml.v2.assertion.AssertionType("assertion",
                javax.xml.datatype.DatatypeFactory.newInstance().newXMLGregorianCalendar());
        var statement = new org.keycloak.dom.saml.v2.assertion.AttributeStatementType();
        var exact = new org.keycloak.dom.saml.v2.assertion.AttributeType(source); exact.addAttributeValue("employee-123");
        var trimmed = new org.keycloak.dom.saml.v2.assertion.AttributeType("employeeId"); trimmed.addAttributeValue("wrong-employee");
        statement.addAttribute(new org.keycloak.dom.saml.v2.assertion.AttributeStatementType.ASTChoiceType(exact));
        statement.addAttribute(new org.keycloak.dom.saml.v2.assertion.AttributeStatementType.ASTChoiceType(trimmed));
        assertion.addStatement(statement);
        broker.getContextData().put(org.keycloak.broker.saml.SAMLEndpoint.SAML_ASSERTION, assertion);
        new org.keycloak.broker.saml.mappers.UsernameTemplateMapper().preprocessFederatedIdentity(session, null, mapper, broker);
        assertEquals("employee-123", broker.getModelUsername());
        assertEquals("stable-id", broker.getId());
    }

    @Test public void oidcMapperReadsLiteralAndNestedKeysAndReturnsTheirEditableSourceNames() throws Exception {
        var saved = new ArrayList<IdentityProviderMapperModel>();
        var storage = proxy(IdentityProviderStorageProvider.class, (p,m,a) -> {
            if ("createMapper".equals(m.getName())) { saved.add((IdentityProviderMapperModel)a[0]); return a[0]; }
            throw new UnsupportedOperationException(m.getName());
        });
        var session = proxy(KeycloakSession.class, (p,m,a) -> {
            assertEquals("identityProviders", m.getName());
            return storage;
        });
        var service = new SetupMapperService(session);
        var provider = new IdentityProviderModel(); provider.setProviderId("oidc"); provider.setEnabled(true);
        var broker = new org.keycloak.broker.provider.BrokeredIdentityContext("subject", provider);
        var token = new org.keycloak.representations.IDToken();
        String uri = "https://claims.example/user/email";
        token.setOtherClaims(uri, "uri");
        token.setOtherClaims("profile", Map.of("email", "nested"));
        token.setOtherClaims("profile.email", "literal");
        var userInfo = org.keycloak.util.JsonSerialization.mapper.valueToTree(token.getOtherClaims());
        for (var example : List.of(Map.entry(uri, "uri"), Map.entry("profile.email", "nested"), Map.entry("profile\\.email", "literal"))) {
            saved.clear();
            var submitted = new IdentityProviderSetupDraftRequest.SetupMapper();
            submitted.setUserAttribute("email"); submitted.setAttributeName(example.getKey());
            service.createDefaultMappers("draft", "oidc", List.of(submitted), SetupPolicy.generic(), false);
            for (var material : List.of(Map.entry(org.keycloak.broker.oidc.OIDCIdentityProvider.VALIDATED_ID_TOKEN, token),
                    Map.entry(org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper.CONTEXT_JSON_NODE, userInfo))) {
                broker.getContextData().clear();
                broker.getContextData().put(material.getKey(), material.getValue());
                assertEquals(example.getKey(), example.getValue(),
                        org.keycloak.broker.oidc.mappers.AbstractClaimMapper.getClaimValue(saved.get(0), broker));
            }
            assertEquals(example.getKey(), us.illimite.keycloak.idpsetup.services.profiles.SetupMappingSelection.readDraftMappers(
                    SetupPolicy.generic(), SetupPolicy.Protocol.oidc, saved, Set.of(), false).get(0).getAttributeName());
        }
    }

    static IdentityProviderMapperModel mapper(String id,String alias,String protocol,String mode) {
        var mapper=new IdentityProviderMapperModel();mapper.setId(id);mapper.setName("email");mapper.setIdentityProviderAlias(alias);
        mapper.setIdentityProviderMapper(protocol+"-user-attribute-idp-mapper");
        var config=new HashMap<>(Map.of("user.attribute","email","syncMode",mode,"owner.option","owner-value"));
        config.put("oidc".equals(protocol)?"claim":"attribute.friendly.name","old_email");mapper.setConfig(config);return mapper;
    }
    @SuppressWarnings("unchecked") static <T>T proxy(Class<T> type,InvocationHandler handler){return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},handler);}
}
