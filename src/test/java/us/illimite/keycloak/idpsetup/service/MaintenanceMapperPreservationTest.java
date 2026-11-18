package us.illimite.keycloak.idpsetup.service;

import static org.junit.Assert.*;
import java.lang.reflect.*;
import java.util.*;
import org.junit.Test;
import org.keycloak.models.*;
import us.illimite.keycloak.idpsetup.profile.SetupPolicy;
import us.illimite.keycloak.idpsetup.protocol.MaintenanceDelta;
import us.illimite.keycloak.idpsetup.representations.*;
import us.illimite.keycloak.idpsetup.security.DeploymentPolicy;

public class MaintenanceMapperPreservationTest {
    @Test public void inspectionIdentifiesOwnerManagedLogoutOnlyForSamlBackchannelTargets() throws Exception {
        var context = proxy(KeycloakContext.class, (p,m,a) -> null);
        var session = proxy(KeycloakSession.class, (p,m,a) -> "getContext".equals(m.getName()) ? context : null);
        var service = new IdentityProviderSetupService(session, new DeploymentPolicy(false));
        var inspect = IdentityProviderSetupService.class.getDeclaredMethod("targetInspection",
                IdentityProviderModel.class, boolean.class, SetupPolicy.class);
        inspect.setAccessible(true);
        for (String protocol : List.of("saml", "oidc")) {
            for (boolean enabled : List.of(true, false)) {
                var target = new IdentityProviderModel();
                target.setProviderId(protocol);
                target.setConfig(Map.of("backchannelSupported", Boolean.toString(enabled)));
                var json = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(inspect.invoke(service,target,false,null));
                assertTrue(json.path("backchannelLogoutOwnerManaged").isBoolean());
                assertEquals("saml".equals(protocol) && enabled, json.path("backchannelLogoutOwnerManaged").booleanValue());
            }
        }
    }

    @Test public void inspectionIncludesHttpOnlyInExplicitDevelopmentMode() throws Exception {
        var inspect=IdentityProviderSetupService.class.getDeclaredMethod("targetInspection",IdentityProviderModel.class,boolean.class,SetupPolicy.class);inspect.setAccessible(true);
        for(boolean development:List.of(false,true)) {
            var context=proxy(KeycloakContext.class,(p,m,a)->null);
            var session=proxy(KeycloakSession.class,(p,m,a)->"getContext".equals(m.getName())?context:null);
            var service=new IdentityProviderSetupService(session,new DeploymentPolicy(false,Set.of(),List.of(),development));
            var target=new IdentityProviderModel();target.setProviderId("oidc");target.setConfig(Map.of(
                    "authorizationUrl","http://localhost:8080/authorize","tokenUrl","https://idp.example/token"));
            var result=(TargetInspection)inspect.invoke(service,target,false,null);
            assertEquals("https://idp.example/token",result.endpoints().get("tokenUrl"));
            assertEquals(development,result.endpoints().containsKey("authorizationUrl"));
            if(development)assertEquals("http://localhost:8080/authorize",result.endpoints().get("authorizationUrl"));
        }
    }
    @Test public void inspectionHidesUnsafeEndpointValuesInEitherDeploymentMode() throws Exception {
        var inspect=IdentityProviderSetupService.class.getDeclaredMethod("targetInspection",IdentityProviderModel.class,boolean.class,SetupPolicy.class);inspect.setAccessible(true);
        for(boolean development:List.of(false,true)) for(String value:List.of("https://user:password@idp.example/token","http://user:password@localhost/token",
                "https://idp.example/token#fragment","http://localhost/token#fragment","file:///etc/passwd","not a URL","/relative")) {
            var context=proxy(KeycloakContext.class,(p,m,a)->null);
            var session=proxy(KeycloakSession.class,(p,m,a)->"getContext".equals(m.getName())?context:null);
            var service=new IdentityProviderSetupService(session,new DeploymentPolicy(false,Set.of(),List.of(),development));
            var target=new IdentityProviderModel();target.setProviderId("oidc");target.setConfig(Map.of("tokenUrl",value));
            assertTrue(((TargetInspection)inspect.invoke(service,target,false,null)).endpoints().isEmpty());
        }
    }
    @Test public void inspectionExposesEligibilityWithoutFrozenPolicyOrCredentials() throws Exception {
        var context=proxy(KeycloakContext.class,(p,m,a)->null);
        var session=proxy(KeycloakSession.class,(p,m,a)->"getContext".equals(m.getName())?context:null);
        var service=new IdentityProviderSetupService(session,new DeploymentPolicy(false));
        var inspect=IdentityProviderSetupService.class.getDeclaredMethod("targetInspection",IdentityProviderModel.class,boolean.class,SetupPolicy.class);inspect.setAccessible(true);
        for(String method:List.of("client_secret_post","client_secret_basic","client_secret_jwt","private_key_jwt","unsupported")) {
            var target=new IdentityProviderModel();target.setProviderId("oidc");target.setConfig(Map.of("clientAuthMethod",method,"clientSecret","private-value"));
            var json=new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(inspect.invoke(service,target,false,null));
            assertTrue(json.has("clientSecretRotationSupported"));assertTrue(json.has("certificateChangesSupported"));
            assertEquals(method.startsWith("client_secret_"),json.path("clientSecretRotationSupported").asBoolean());
            assertFalse(json.path("certificateChangesSupported").asBoolean());assertFalse(json.toString().contains("private-value"));
        }
        for(boolean validate:List.of(true,false)) for(boolean useDescriptor:List.of(true,false)) for(String url:List.of("", "https://idp.example/metadata")) {
            var target=new IdentityProviderModel();target.setProviderId("saml");target.setConfig(Map.of(
                    "validateSignature",String.valueOf(validate),"useMetadataDescriptorUrl",String.valueOf(useDescriptor),"metadataDescriptorUrl",url));
            var json=new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(inspect.invoke(service,target,false,null));
            assertEquals(validate && !(useDescriptor && !url.isBlank()),json.path("certificateChangesSupported").asBoolean());
            assertFalse(json.path("clientSecretRotationSupported").asBoolean());
        }
    }
    @Test public void sourceEditAndActivationPreserveOwnerOptionsAndMapperIdentity() throws Exception {
        for(String protocol:List.of("oidc","saml")) for(String mode:List.of("IMPORT","FORCE")) {
            var stored=new ArrayList<IdentityProviderMapperModel>();
            var original=mapper("live-id","live",protocol,mode); stored.add(original);
            var clone=mapper("draft-id","draft",protocol,mode); stored.add(clone);
            var storage=proxy(IdentityProviderStorageProvider.class,(p,m,a)-> switch(m.getName()) {
                case "getMappersByAliasStream" -> stored.stream().filter(v->v.getIdentityProviderAlias().equals(a[0]));
                case "createMapper" -> {var v=(IdentityProviderMapperModel)a[0];v.setId("created-id");stored.add(v);yield v;}
                case "removeMapper" -> {stored.remove(a[0]);yield true;}
                case "updateMapper" -> {yield null;}
                default -> null;
            });
            var context=proxy(KeycloakContext.class,(p,m,a)->null);
            var session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
                case "getContext" -> context;
                case "identityProviders","getProvider" -> storage;
                default -> null;
            });
            var service=new IdentityProviderSetupService(session,new DeploymentPolicy(false));
            var target=new IdentityProviderModel();target.setAlias("live");target.setProviderId(protocol);
            var draft=new IdentityProviderModel();draft.setAlias("draft");draft.setProviderId(protocol);
            String source = "https://claims.example/user/email";
            String nativeSource = "oidc".equals(protocol) ? "https://claims\\.example/user/email" : source;
            var selection=new IdentityProviderSetupDraftRequest.SetupMapper(); selection.setUserAttribute("email");selection.setAttributeName(source);
            var plan=new MaintenanceDelta.Plan(false,Set.of(),Set.of("email"),false,null);
            var replace=IdentityProviderSetupService.class.getDeclaredMethod("replaceMaintenanceMappers",IdentityProviderModel.class,List.class,SetupPolicy.class,MaintenanceDelta.Plan.class);replace.setAccessible(true);
            replace.invoke(service,draft,List.of(selection),SetupPolicy.generic(),plan);
            var selected=stored.stream().filter(v->"draft".equals(v.getIdentityProviderAlias())).findFirst().orElseThrow();
            assertEquals("draft-id",selected.getId()); assertEquals(mode,selected.getConfig().get("syncMode"));
            assertEquals("owner-value",selected.getConfig().get("owner.option"));
            assertEquals(nativeSource,selected.getConfig().get("oidc".equals(protocol)?"claim":"attribute.name"));
            assertFalse(selected.getConfig().containsKey("attribute.friendly.name"));
            // Activation must merge only source fields even if the replacement carries other options.
            selected.getConfig().put("syncMode","INHERIT");selected.getConfig().put("owner.option","clone-only");
            var apply=IdentityProviderSetupService.class.getDeclaredMethod("applyMaintenanceMappers",IdentityProviderModel.class,IdentityProviderModel.class,SetupPolicy.class,MaintenanceDelta.Plan.class);apply.setAccessible(true);
            apply.invoke(service,target,draft,SetupPolicy.generic(),plan);
            assertEquals("live-id",original.getId());assertEquals(mode,original.getConfig().get("syncMode"));
            assertEquals("owner-value",original.getConfig().get("owner.option"));
            assertEquals(nativeSource,original.getConfig().get("oidc".equals(protocol)?"claim":"attribute.name"));
            assertFalse(original.getConfig().containsKey("attribute.friendly.name"));
        }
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
        var service = new IdentityProviderSetupService(session, new DeploymentPolicy(false));
        var create = IdentityProviderSetupService.class.getDeclaredMethod("createDefaultMappers", String.class, String.class, List.class, SetupPolicy.class, boolean.class);
        create.setAccessible(true); create.invoke(service, "draft", "saml", List.of(submitted), policy, true);
        var mapper = stored.get(0);
        assertNull(submitted.getSourceKind());
        assertEquals(source, submitted.getAttributeName());
        assertEquals("${ATTRIBUTE. employeeId }", mapper.getConfig().get("template"));
        assertEquals(source, us.illimite.keycloak.idpsetup.profile.SetupMappingSelection.readDraftMappers(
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
        var context = proxy(KeycloakContext.class, (p,m,a) -> null);
        var session = proxy(KeycloakSession.class, (p,m,a) -> "getContext".equals(m.getName()) ? context : storage);
        var service = new IdentityProviderSetupService(session, new DeploymentPolicy(false));
        var create = IdentityProviderSetupService.class.getDeclaredMethod("createDefaultMappers", String.class, String.class, List.class, SetupPolicy.class, boolean.class);
        create.setAccessible(true);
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
            create.invoke(service, "draft", "oidc", List.of(submitted), SetupPolicy.generic(), false);
            for (var material : List.of(Map.entry(org.keycloak.broker.oidc.OIDCIdentityProvider.VALIDATED_ID_TOKEN, token),
                    Map.entry(org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper.CONTEXT_JSON_NODE, userInfo))) {
                broker.getContextData().clear();
                broker.getContextData().put(material.getKey(), material.getValue());
                assertEquals(example.getKey(), example.getValue(),
                        org.keycloak.broker.oidc.mappers.AbstractClaimMapper.getClaimValue(saved.get(0), broker));
            }
            assertEquals(example.getKey(), us.illimite.keycloak.idpsetup.profile.SetupMappingSelection.readDraftMappers(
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
