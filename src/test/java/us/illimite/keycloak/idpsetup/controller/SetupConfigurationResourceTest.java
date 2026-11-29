package us.illimite.keycloak.idpsetup.controller;

import static org.junit.Assert.*;
import java.io.*;
import java.lang.reflect.*;
import java.util.function.*;
import org.junit.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import jakarta.ws.rs.core.Response;

import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

public class SetupConfigurationResourceTest {
    @org.junit.BeforeClass public static void runtime(){SetupIntegrationsResourceTest.responseRuntime();}
    @org.junit.AfterClass public static void restore(){SetupIntegrationsResourceTest.restoreRuntime();}
    private Object resource(boolean owner) {
        try {
            return Class.forName("us.illimite.keycloak.idpsetup.controller.SetupConfigurationResource")
                .getConstructor(KeycloakSession.class,Supplier.class,Function.class,AdminEventBuilder.class)
                .newInstance(null,(Supplier<SetupLinkActor>)()->new SetupLinkActor("issuer",owner,o->true),
                        (Function<Supplier<Response>,Response>)Supplier::get,null);
        } catch(ReflectiveOperationException missing) {throw new AssertionError("Configuration resource is missing",missing);}
    }
    private Object call(Object target,String name,Class<?>[] types,Object...args) {
        try {return target.getClass().getMethod(name,types).invoke(target,args);}
        catch(InvocationTargetException e) {if(e.getCause() instanceof RuntimeException r)throw r;throw new AssertionError(e.getCause());}
        catch(ReflectiveOperationException e) {throw new AssertionError(e);}
    }
    @Test public void delegatedIssuerCannotReadConfigurationOrParseNotificationInput() {
        var resource=resource(false);
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->call(resource,"get",new Class<?>[0]));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->call(resource,"notification",new Class<?>[]{InputStream.class},unreadable()));
    }
    @Test public void accessDistinguishesOwnerDelegatedAndUnauthorizedCallersWithoutConfigurationReads() throws Exception {
        for(int role=0;role<3;role++) {
            boolean owner=role==0,permitted=role<2;
            var realm=proxy(org.keycloak.models.RealmModel.class,(p,m,a)->{
                if(m.getName().equals("isOrganizationsEnabled"))return false;
                throw new AssertionError("Access must not read profile, notification or secret configuration");
            });
            var user=proxy(org.keycloak.models.UserModel.class,(p,m,a)->"issuer");
            var auth=new org.keycloak.services.resources.admin.AdminAuth(realm,null,user,null){
                @Override public boolean hasRealmRole(String name){assertEquals("manage-idp-setup-links",name);return permitted;}
            };
            var realmPermissions=proxy(org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator.class,(p,m,a)->owner);
            var permissions=proxy(org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator.class,(p,m,a)->switch(m.getName()) {
                case "adminAuth"->auth;case "realm"->realmPermissions;case "orgs"->null;default->throw new AssertionError(m.getName());
            });
            var context=proxy(org.keycloak.models.KeycloakContext.class,(p,m,a)->realm);
            var transactions=proxy(org.keycloak.models.KeycloakTransactionManager.class,(p,m,a)->null);
            var session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
                case "getContext"->context;case "getTransactionManager"->transactions;default->throw new AssertionError(m.getName());
            });
            var response=new AdminSetupLinksResource(session,permissions,new TestAudit()).access();
            assertEquals(permitted?200:403,response.getStatus());assertEquals("no-store",response.getHeaderString("Cache-Control"));
            if(permitted){assertEquals(owner,((AdminSetupLinksResource.Access)response.getEntity()).platformOwner());
                assertEquals(java.util.Set.of("platformOwner","realmWideAllowed","organizationsEnabled","provisioningAvailable"),keys(org.keycloak.util.JsonSerialization.mapper.readTree(org.keycloak.util.JsonSerialization.writeValueAsString(response.getEntity()))));}
        }
    }
    private static class TestAudit extends AdminEventBuilder {
        TestAudit(){super(null,null,null,"test",event());}
        private static org.keycloak.events.admin.AdminEvent event(){
            var event=new org.keycloak.events.admin.AdminEvent();event.setAuthDetails(new org.keycloak.events.admin.AuthDetails());return event;
        }
        @Override protected AdminEventBuilder updateStore(KeycloakSession session){return this;}
        @Override protected AdminEventBuilder addListeners(KeycloakSession session){return this;}
    }
    @Test public void ownerReadsCurrentRealmDefaultsAndAllowlistedDeploymentWithoutSecrets() throws Exception {
        var registry=new org.hibernate.boot.registry.StandardServiceRegistryBuilder().applySettings(java.util.Map.of(
                "hibernate.connection.driver_class","org.h2.Driver","hibernate.connection.url","jdbc:h2:mem:config"+System.nanoTime(),
                "hibernate.hbm2ddl.auto","create-drop")).build();
        try(var factory=new org.hibernate.boot.MetadataSources(registry)
                .addAnnotatedClass(us.illimite.keycloak.idpsetup.integration.RealmNotificationManagementTest.RealmRow.class)
                .addAnnotatedClass(us.illimite.keycloak.idpsetup.profile.SetupProfileEntity.class)
                .addAnnotatedClass(us.illimite.keycloak.idpsetup.profile.SetupProfileRevisionEntity.class)
                .addAnnotatedClass(us.illimite.keycloak.idpsetup.integration.RealmNotificationEntity.class)
                .addAnnotatedClass(us.illimite.keycloak.idpsetup.integration.WebhookTargetEntity.class).buildMetadata().buildSessionFactory();
                var em=factory.createEntityManager()) {
            em.getTransaction().begin();var row=new us.illimite.keycloak.idpsetup.integration.RealmNotificationManagementTest.RealmRow();row.id="realm";em.persist(row);
            var attributes=new java.util.HashMap<String,String>();
            var realm=proxy(org.keycloak.models.RealmModel.class,(p,m,a)->switch(m.getName()) {
                case "getId"->"realm";case "getName"->"live-realm";case "isOrganizationsEnabled"->true;
                case "getAttribute"->attributes.get(a[0]);default->throw new AssertionError(m.getName());
            });
            var base=java.net.URI.create("https://login.example/auth/");
            var uri=proxy(jakarta.ws.rs.core.UriInfo.class,(p,m,a)->base);
            var hostname=proxy(org.keycloak.urls.HostnameProvider.class,(p,m,a)->base);
            KeycloakSession[] holder=new KeycloakSession[1];
            var context=proxy(org.keycloak.models.KeycloakContext.class,(p,m,a)->switch(m.getName()) {
                case "getRealm"->realm;case "getUri"->new org.keycloak.models.KeycloakUriInfo(holder[0],org.keycloak.urls.UrlType.FRONTEND,uri);
                default->throw new AssertionError(m.getName());
            });
            var maintenance=new us.illimite.keycloak.idpsetup.maintenance.IdpSetupMaintenanceListenerFactory();
            var nativeFactory=proxy(org.keycloak.models.KeycloakSessionFactory.class,(p,m,a)->maintenance);
            var jpa=proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class,(p,m,a)->em);
            holder[0]=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
                case "realms"->null;
                case "getContext"->context;case "getKeycloakSessionFactory"->nativeFactory;
                case "getProvider"->a[0]==org.keycloak.urls.HostnameProvider.class?hostname:a[0]==org.keycloak.userprofile.UserProfileProvider.class?null:jpa;default->throw new AssertionError(m.getName());
            });
            var resource=new SetupConfigurationResource(holder[0],()->new SetupLinkActor("owner",true,o->false),Supplier::get,null);
            var first=(SetupConfigurationResource.Configuration)resource.get().getEntity();
            assertEquals("https://login.example/auth/realms/live-realm/idp-setup",first.setupBaseUrl());
            assertNull(first.profileSettings().defaultProfileId());assertEquals(1,first.schemaVersion());
            assertFalse(first.deployment().sharedRateKeyConfigured());assertFalse(first.deployment().webhookEncryptionKeyConfigured());
            assertTrue(first.deployment().developmentMode());assertTrue(first.deployment().publicHttps());
            assertEquals(60,first.deployment().rates().sessionPerMinute());
            assertFalse(org.keycloak.util.JsonSerialization.writeValueAsString(first).contains("provisioning"));
            attributes.put(us.illimite.keycloak.idpsetup.profile.SetupProfileService.DEFAULT_PROFILE_ATTRIBUTE,"profile-current");
            attributes.put(us.illimite.keycloak.idpsetup.profile.SetupProfileService.DEFAULT_REVISION_ATTRIBUTE,"3");
            attributes.put(us.illimite.keycloak.idpsetup.profile.SetupProfileService.COMPLETION_ORIGINS_ATTRIBUTE,"https://return.example");
            var target=new us.illimite.keycloak.idpsetup.integration.WebhookTargetEntity();target.id="destination";target.realmId="realm";
            target.enabled=true;target.revision=3;target.targetUrl="https://notify.example/private-hook";
            target.approvedOrigin="https://notify.example";target.keyCiphertext="ciphertext-never-return";em.persist(target);
            var control=new us.illimite.keycloak.idpsetup.integration.RealmNotificationEntity();control.realmId="realm";control.revision=3;control.targetId=target.id;em.persist(control);
            var current=(SetupConfigurationResource.Configuration)resource.get().getEntity();
            assertEquals("profile-current",current.profileSettings().defaultProfileId());assertEquals(Integer.valueOf(3),current.profileSettings().defaultProfileRevision());
            assertEquals(java.util.Set.of("https://return.example"),current.profileSettings().completionOrigins());
            String json=org.keycloak.util.JsonSerialization.writeValueAsString(current);
            assertEquals("https://notify.example/private-hook",current.notification().url());assertFalse(current.notification().available());
            for(String forbidden:java.util.List.of("KC_IDP_SETUP","jdbc:","keyCiphertext","ciphertext-never-return","password","allowedHosts","DEVELOPMENT_HMAC_KEY"))assertFalse(forbidden,json.contains(forbidden));
            var tree=org.keycloak.util.JsonSerialization.mapper.readTree(json);
            assertEquals(java.util.Set.of("schemaVersion","keycloakVersion","pluginVersion","realmName","setupBaseUrl","profileSettings","notification","deployment"),keys(tree));
            assertEquals(java.util.Set.of("configured","id","revision","url","available"),keys(tree.get("notification")));
            var firstJson=org.keycloak.util.JsonSerialization.mapper.readTree(org.keycloak.util.JsonSerialization.writeValueAsString(first));
            assertEquals(java.util.Set.of("completionOrigins","defaultProfileId","defaultProfileRevision","effectiveCompletionOrigins",
                    "inheritedDefaultProfileId","inheritedDefaultProfileRevision","inheritedDefaultProfileName",
                    "supportUrl","returnUrl","inheritedSupportUrl","inheritedReturnUrl","approvedMappingFields","availableMappingFields"),keys(firstJson.get("profileSettings")));
            assertTrue(firstJson.get("profileSettings").get("defaultProfileId").isNull());
            assertTrue(firstJson.get("profileSettings").get("defaultProfileRevision").isNull());
            assertEquals(java.util.Set.of("configured","id","revision","url","available"),keys(firstJson.get("notification")));
            var saved=new us.illimite.keycloak.idpsetup.integration.RealmNotificationManagement.Saved(first.notification(),null);
            assertTrue(org.keycloak.util.JsonSerialization.mapper.readTree(org.keycloak.util.JsonSerialization.writeValueAsString(saved)).get("secret").isNull());
            em.getTransaction().rollback();
        }
    }
    @Test public void requestRequiresRevisionAndStrictBoundedSchemaBeforeAccessingPersistence() {
        var resource=new SetupConfigurationResource(null,()->new SetupLinkActor("owner",true,o->false),Supplier::get,null);
        for(String body:java.util.List.of("{}","{\"expectedRevision\":null}","{\"expectedRevision\":\"0\"}","{\"expectedRevision\":0,\"secret\":\"no\"}")) {
            var error=assertThrows(IdentityProviderSetupException.class,()->resource.notification(new ByteArrayInputStream(body.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
            assertEquals(Response.Status.BAD_REQUEST,error.getStatus());
        }
        assertEquals(Response.Status.REQUEST_ENTITY_TOO_LARGE,assertThrows(IdentityProviderSetupException.class,
                ()->resource.notification(new ByteArrayInputStream(new byte[4097]))).getStatus());
    }
    @Test public void developmentFallbackIsNotReportedAsConfiguredSharedKey(){
        assertFalse(SetupConfigurationResource.sharedRateKeyConfigured(null));
        assertFalse(SetupConfigurationResource.sharedRateKeyConfigured(""));
        assertFalse(SetupConfigurationResource.sharedRateKeyConfigured(" ".repeat(32)));
        assertFalse(SetupConfigurationResource.sharedRateKeyConfigured("too-short"));
    }
    @Test public void configuredSharedKeyRejectsRepetitivePlaceholder(){
        assertFalse(SetupConfigurationResource.sharedRateKeyConfigured("a".repeat(32)));
        assertTrue(SetupConfigurationResource.sharedRateKeyConfigured("q3Vw8Zr1Lk0pXy7TnBf4Hs9DjMa2Ge6U"));
    }
    @Test public void configuredSharedKeyUsesUtf8ByteLength(){
        String multibyte = "\u00e0\u00e1\u00e2\u00e3\u00e4\u00e5\u00e6\u00e7";
        assertFalse(SetupConfigurationResource.sharedRateKeyConfigured(multibyte));
        assertTrue(SetupConfigurationResource.sharedRateKeyConfigured(multibyte.repeat(2)));
    }
    @Test public void notificationFailuresHaveStableStatusAndSafeCodes() throws Exception {
        var resource=new SetupConfigurationResource(null,()->null,Supplier::get,null);
        var run=SetupConfigurationResource.class.getDeclaredMethod("run",Supplier.class);run.setAccessible(true);
        var errors=java.util.List.of(new us.illimite.keycloak.idpsetup.integration.RealmNotificationManagement.StaleException(),
                new us.illimite.keycloak.idpsetup.integration.RealmNotificationManagement.HistoryLimitException(),
                new us.illimite.keycloak.idpsetup.integration.RealmNotificationManagement.UnavailableException());
        String[] codes={"stale_notification","notification_history_limit","notification_unavailable"};
        Response.Status[] statuses={Response.Status.PRECONDITION_FAILED,Response.Status.CONFLICT,Response.Status.SERVICE_UNAVAILABLE};
        for(int i=0;i<errors.size();i++){
            var error=errors.get(i);var thrown=assertThrows(InvocationTargetException.class,()->run.invoke(resource,(Supplier<Response>)()->{throw error;}));
            var actual=(IdentityProviderSetupException)thrown.getCause();assertEquals(codes[i],actual.getError());assertEquals(statuses[i],actual.getStatus());
        }
    }
    private static java.util.Set<String> keys(com.fasterxml.jackson.databind.JsonNode node){
        var keys=new java.util.HashSet<String>();node.fieldNames().forEachRemaining(keys::add);return keys;
    }
    @SuppressWarnings("unchecked") private static <T>T proxy(Class<T> type,InvocationHandler handler){
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }
    private static InputStream unreadable(){return new InputStream(){public int read(){throw new AssertionError("Input must not be read");}};}
}
