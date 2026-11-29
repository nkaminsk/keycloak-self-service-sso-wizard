package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;
import java.io.ByteArrayInputStream;
import java.lang.reflect.*;
import java.net.URI;
import java.util.*;
import jakarta.persistence.EntityManager;
import jakarta.ws.rs.core.Cookie;
import org.hibernate.*;
import org.hibernate.boot.*;
import org.hibernate.boot.registry.*;
import org.junit.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.models.KeycloakUriInfo;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.controllers.SetupAppRateLimitTest;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.MetadataImportRequest;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.security.SessionRateBudget;
import us.illimite.keycloak.idpsetup.security.SetupSessionCookies;
import us.illimite.keycloak.idpsetup.security.TokenHasher;

public class SetupRegistrationTest {
    private StandardServiceRegistry registry; private SessionFactory factory; private EntityManager em;
    private SetupLinkRepository repository; private IdentityProviderSetupService service; private KeycloakSession session;
    private final Map<String,jakarta.ws.rs.core.Cookie> cookies=new HashMap<>(); private String selectedContext;
    @BeforeClass public static void runtime(){us.illimite.keycloak.idpsetup.controllers.SetupIntegrationsResourceTest.responseRuntime();}
    @AfterClass public static void restore(){us.illimite.keycloak.idpsetup.controllers.SetupIntegrationsResourceTest.restoreRuntime();}
    private final Map<String,IdentityProviderModel> providers=new HashMap<>();
    @Before public void setup(){
        registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver",
            "hibernate.connection.url","jdbc:h2:mem:registration-"+UUID.randomUUID(),"hibernate.hbm2ddl.auto","create-drop")).build();
        factory=new MetadataSources(registry).addAnnotatedClass(IdentityProviderSetupLinkEntity.class).buildMetadata().buildSessionFactory();
        em=factory.createEntityManager();em.getTransaction().begin();
        var realm=proxy(RealmModel.class,(p,m,a)->switch(m.getName()){case "getId"->"realm-id";case "getName"->"customer realm";default->throw new AssertionError(m.getName());});
        var hostname=proxy(org.keycloak.urls.HostnameProvider.class,(p,m,a)->URI.create("https://login.example/auth/"));
        var uriSession=proxy(KeycloakSession.class,(p,m,a)->hostname);
        var uri=new KeycloakUriInfo(uriSession, org.keycloak.urls.UrlType.FRONTEND, null);
        var headers=proxy(jakarta.ws.rs.core.HttpHeaders.class,(p,m,a)->switch(m.getName()) {case "getCookies"->cookies;case "getHeaderString"->selectedContext;default->throw new AssertionError(m.getName());});
        var context=proxy(KeycloakContext.class,(p,m,a)->switch(m.getName()){case "getRealm"->realm;case "getUri"->uri;case "getRequestHeaders"->headers;default->throw new AssertionError(m.getName());});
        var storage=proxy(IdentityProviderStorageProvider.class,(p,m,a)->switch(m.getName()){
            case "getByAlias"->providers.get(a[0]);case "getById"->providers.values().stream().filter(v->v.getInternalId().equals(a[0])).findFirst().orElse(null);
            case "getMappersByAliasStream"->java.util.stream.Stream.empty();default->throw new AssertionError("Registration must not mutate or enumerate: "+m.getName());});
        var jpa=proxy(JpaConnectionProvider.class,(p,m,a)->em);
        var truststore=proxy(org.keycloak.truststore.TruststoreProvider.class,(p,m,a)->javax.net.ssl.SSLSocketFactory.getDefault());
        session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()){
            case "getContext"->context;case "identityProviders"->storage;case "getProvider"->a[0]==JpaConnectionProvider.class?jpa:a[0]==IdentityProviderStorageProvider.class?storage:a[0]==org.keycloak.truststore.TruststoreProvider.class?truststore:null;
            case "getTransactionManager"->proxy(KeycloakTransactionManager.class,(tx,method,args)->null);
            default->throw new AssertionError("Registration must not issue proof or mutate: "+m.getName());});
        repository=new SetupLinkRepository(session);service=new IdentityProviderSetupService(session,new DeploymentPolicy(false,Set.of(),List.of(),true));
    }
    @After public void close(){if(em!=null){if(em.getTransaction().isActive())em.getTransaction().rollback();em.close();}if(factory!=null)factory.close();if(registry!=null)StandardServiceRegistryBuilder.destroy(registry);}
    @Test public void registrationIsStableAndPureAcrossProtocolsAndLinks(){
        var first=link("one");link("two");
        var oidc=service.getRegistrationForLink("one","oidc");
        assertTrue(oidc.redirectUri().startsWith("https://login.example/auth/realms/customer%20realm/broker/setup-oidc-"));
        assertEquals(oidc,service.getRegistrationForLink("one","oidc"));assertNull(oidc.entityId());assertNull(oidc.metadataUrl());assertFalse(oidc.temporaryTestCallback());
        assertNotEquals(oidc.redirectUri(),service.getRegistrationForLink("two","oidc").redirectUri());
        var saml=service.getRegistrationForLink("one","saml");assertEquals("https://login.example/auth/realms/customer%20realm",saml.entityId());
        assertNotEquals(oidc.redirectUri(),saml.redirectUri());
        assertEquals(IdentityProviderSetupStatus.ACTIVE,repository.getById(first.getId()).getStatus());assertTrue(providers.isEmpty());
    }
    @Test public void existingOwnedRandomDraftIsRetainedAndForeignCollisionFailsClosed(){
        var link=link("one");String callback=service.getRegistrationForLink("one","oidc").redirectUri();
        String alias=callback.substring(callback.indexOf("/broker/")+8,callback.lastIndexOf("/endpoint"));
        var foreign=provider(alias,"oidc");providers.put(alias,foreign);
        assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","oidc"));providers.clear();
        var draft=provider("setup-oidc-oldrandom","oidc");draft.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY,"one");
        providers.put(draft.getAlias(),draft);link.setPendingIdentityProviderAlias(draft.getAlias());link.setPendingProviderInternalId(draft.getInternalId());link.setStatus(IdentityProviderSetupStatus.DRAFT_CREATED);repository.update(link);
        assertEquals("https://login.example/auth/realms/customer%20realm/broker/setup-oidc-oldrandom/endpoint",service.getRegistrationForLink("one","oidc").redirectUri());
        assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","saml"));
        draft.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY,"someone-else");
        assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","oidc"));
    }
    @Test public void disallowedProtocolsAndExpiredLinksFailWithoutCreatingDrafts(){
        var link=link("one");link.setAllowedProviderTypes(List.of("saml"));repository.update(link);
        assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","oidc"));
        assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","github"));
        link.setExpiresAt(1);repository.update(link);assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","saml"));
        assertEquals(IdentityProviderSetupStatus.ACTIVE,repository.getById("one").getStatus());assertTrue(providers.isEmpty());
    }
    @Test public void atomicDraftClaimNeverReplacesFirstRegisteredAlias(){
        link("one");assertTrue(repository.tryStartDraft("one","registered"));assertFalse(repository.tryStartDraft("one","different"));
        assertEquals("registered",repository.getById("one").getPendingIdentityProviderAlias());
    }
    @Test public void updateRegistrationPreservesCustomSpEntityIdAndRejectsTargetDrift() {
        var link=link("one");var target=provider("live","saml");target.getConfig().put("entityId","urn:customer:sp");providers.put("live",target);
        link.setPurpose(SetupLinkPurpose.ROTATE_CREDENTIALS);link.setTargetProviderInternalId(target.getInternalId());
        link.setTargetProviderFingerprint(us.illimite.keycloak.idpsetup.security.TargetFingerprint.compute(target,java.util.stream.Stream.empty(),List.of()));repository.update(link);
        var registration=service.getRegistrationForLink("one","saml");assertEquals("urn:customer:sp",registration.entityId());assertTrue(registration.temporaryTestCallback());
        assertFalse(registration.redirectUri().contains("/broker/live/"));assertEquals("live",target.getAlias());
        assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","oidc"));
        assertThrows(IdentityProviderSetupException.class,()->service.importMetadataForLink("one",new MetadataImportRequest("oidc","http://must-not-resolve.invalid")));
        target.getConfig().put("entityId","urn:changed");assertThrows(IdentityProviderSetupException.class,()->service.getRegistrationForLink("one","saml"));
    }
    @Test public void importRevalidatesFetchedEndpointsAndNeverCreatesAProvider() throws Exception {
        link("one");var server=com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1",0),0);
        String doc="{\"issuer\":\"https://127.0.0.1/issuer\",\"authorization_endpoint\":\"https://127.0.0.1/auth\",\"token_endpoint\":\"https://127.0.0.1/token\",\"jwks_uri\":\"https://127.0.0.1/jwks\"}";
        server.createContext("/good",x->{byte[] b=doc.getBytes(java.nio.charset.StandardCharsets.UTF_8);x.sendResponseHeaders(200,b.length);x.getResponseBody().write(b);x.close();});
        server.createContext("/private",x->{byte[] b=doc.replace("127.0.0.1/auth","169.254.169.254/private").getBytes(java.nio.charset.StandardCharsets.UTF_8);x.sendResponseHeaders(200,b.length);x.getResponseBody().write(b);x.close();});server.start();
        try {String base="http://127.0.0.1:"+server.getAddress().getPort();
            assertEquals(doc,service.importMetadataForLink("one",new MetadataImportRequest("oidc",base+"/good")).document());
            assertEquals("prohibited_address",assertThrows(IdentityProviderSetupException.class,()->service.importMetadataForLink("one",new MetadataImportRequest("oidc",base+"/private"))).getError());
            assertTrue(providers.isEmpty());assertEquals(IdentityProviderSetupStatus.ACTIVE,repository.getById("one").getStatus());
        }finally{server.stop(0);}
    }
    @Test public void invalidSessionContextAndCsrfAreRejectedBeforeReadingImportInput() {
        var addressCharges = new ArrayList<String>();
        var budget = new SessionRateBudget((category, limit) -> addressCharges.add(category),
                (category, limit) -> { throw new AssertionError("Rejected session was charged"); }, 4, 1);
        var resource = SetupAppRateLimitTest.withBudget(session, budget);
        java.io.InputStream unreadable=new java.io.InputStream(){public int read(){throw new AssertionError("Unauthorized input was read");}};
        assertEquals(404,resource.importMetadata(unreadable,"csrf").getStatus());assertEquals(404,resource.registration("oidc").getStatus());
        var link=link("one");String raw="a".repeat(43);link.setSessionTokenHash(us.illimite.keycloak.idpsetup.security.TokenHasher.session(raw));
        link.setCsrfTokenHash(us.illimite.keycloak.idpsetup.security.TokenHasher.csrf("b".repeat(43)));link.setSessionExpiresAt(Integer.MAX_VALUE);repository.update(link);
        cookies.put(us.illimite.keycloak.idpsetup.security.SetupSessionCookies.name("one"),new jakarta.ws.rs.core.Cookie(us.illimite.keycloak.idpsetup.security.SetupSessionCookies.name("one"),raw));
        selectedContext="foreign";assertEquals(404,resource.importMetadata(unreadable,"b".repeat(43)).getStatus());
        selectedContext="one";assertEquals(404,resource.importMetadata(unreadable,"c".repeat(43)).getStatus());
        assertEquals(List.of("session", "session", "session", "session"), addressCharges);
    }
    @Test public void invalidLinkAndProtocolAreRejectedBeforeAnyDocumentConnection() {
        var link=link("one");link.setAllowedProviderTypes(List.of("saml"));repository.update(link);
        assertEquals("bad_request",assertThrows(IdentityProviderSetupException.class,()->service.importMetadataForLink("one",new MetadataImportRequest("oidc","http://must-not-resolve.invalid"))).getError());
        link.setExpiresAt(1);repository.update(link);assertEquals("gone",assertThrows(IdentityProviderSetupException.class,()->service.importMetadataForLink("one",new MetadataImportRequest("saml","http://must-not-resolve.invalid"))).getError());
    }
    @Test public void recipientEndpointsKeepTheirBodyValidationOrder() {
        var charges = new ArrayList<String>();
        var resource = SetupAppRateLimitTest.withBudget(session, new SessionRateBudget(
                (category, limit) -> charges.add(category),
                (category, limit) -> { throw new AssertionError("Missing session was charged"); }, 10, 1));
        byte[] invalidJson = { '{' };
        try (var create = resource.createDraft(new ByteArrayInputStream(invalidJson), null);
                var activate = resource.activate(new ByteArrayInputStream(invalidJson), null);
                var correct = resource.correctDraft(new ByteArrayInputStream(invalidJson), null);
                var metadata = resource.importMetadata(new ByteArrayInputStream(invalidJson), null)) {
            assertEquals(400, create.getStatus());
            assertEquals(400, activate.getStatus());
            assertEquals(404, correct.getStatus());
            assertEquals(404, metadata.getStatus());
        }
        assertEquals(List.of("session", "session", "session", "session"), charges);
    }

    @Test public void aValidBrowserSessionIsChargedOnlyForItsResolvedLink() {
        var link = link("one");
        String token = "a".repeat(43);
        String csrf = "b".repeat(43);
        var cookieName = SetupSessionCookies.name("one");
        link.setSessionTokenHash(TokenHasher.session(token));
        link.setCsrfTokenHash(TokenHasher.csrf(csrf));
        link.setSessionExpiresAt(Integer.MAX_VALUE);
        repository.update(link);
        var charges = new ArrayList<String>();
        var resource = SetupAppRateLimitTest.withBudget(session, new SessionRateBudget(
                (category, limit) -> charges.add(category),
                (category, limit) -> { charges.add(category); return false; }, 10, 1));

        selectedContext = "two";
        var otherCookieName = SetupSessionCookies.name("two");
        cookies.put(otherCookieName, new Cookie(otherCookieName, token));
        try (var response = resource.registration("oidc")) {
            assertEquals(404, response.getStatus());
        }
        selectedContext = "one";
        cookies.put(cookieName, new Cookie(cookieName, token));
        try (var read = resource.registration("oidc");
                var mutation = resource.cancel(csrf);
                var wrongOrigin = resource.recoverSession("1", "https://other.example", "same-origin");
                var recovery = resource.recoverSession("1", "https://login.example:443", "same-origin");
                var activity = resource.activity(csrf)) {
            assertEquals(429, read.getStatus());
            assertEquals(429, mutation.getStatus());
            assertEquals(404, wrongOrigin.getStatus());
            assertEquals(429, recovery.getStatus());
            assertEquals(429, activity.getStatus());
        }
        assertEquals(List.of("session", "session", "session:one", "session", "session:one",
                "session", "session", "session:one", "session", "session:one"), charges);
    }
    @Test public void concurrentDraftClaimsPersistExactlyOneRegisteredAlias() throws Exception {
        link("one");String callback=service.getRegistrationForLink("one","oidc").redirectUri();
        String alias=callback.substring(callback.indexOf("/broker/")+8,callback.lastIndexOf("/endpoint"));
        em.getTransaction().commit();var workers=java.util.concurrent.Executors.newFixedThreadPool(2);var ready=new java.util.concurrent.CountDownLatch(2);var go=new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.Callable<Boolean> claim=()->{try(var other=factory.createEntityManager()){
            other.getTransaction().begin();var jpa=proxy(JpaConnectionProvider.class,(p,m,a)->other);
            var nativeSession=proxy(KeycloakSession.class,(p,m,a)->jpa);ready.countDown();go.await();
            boolean winner=new SetupLinkRepository(nativeSession).tryStartDraft("one",alias);other.getTransaction().commit();return winner;
        }};
        try {var a=workers.submit(claim);var b=workers.submit(claim);assertTrue(ready.await(2,java.util.concurrent.TimeUnit.SECONDS));go.countDown();
            assertNotEquals(a.get(5,java.util.concurrent.TimeUnit.SECONDS),b.get(5,java.util.concurrent.TimeUnit.SECONDS));
            em.clear();assertEquals(alias,repository.getById("one").getPendingIdentityProviderAlias());assertEquals(IdentityProviderSetupStatus.DRAFT_CREATED,repository.getById("one").getStatus());
        }finally{go.countDown();workers.shutdownNow();}
    }
    private IdentityProviderSetupLink link(String id){var link=new IdentityProviderSetupLink();link.setId(id);link.setRealmId("realm-id");link.setStatus(IdentityProviderSetupStatus.ACTIVE);link.setPurpose(SetupLinkPurpose.CREATE);
        link.setAllowedProviderTypes(List.of("oidc","saml"));link.setExpiresAt(Integer.MAX_VALUE);link.setCreatedAt(1);link.setAllowedDomains(List.of());
        link.setPolicySnapshotJson(SetupPolicy.generic().canonicalJson());link.setPolicyHash(SetupPolicy.generic().hash());return repository.create(link);}
    private static IdentityProviderModel provider(String alias,String protocol){var idp=new IdentityProviderModel();idp.setAlias(alias);idp.setInternalId("internal-"+alias);idp.setProviderId(protocol);idp.setEnabled(true);idp.setHideOnLogin(true);idp.setOrganizationIds(Set.of());if("oidc".equals(protocol))idp.getConfig().put("clientSecret","valid-secret");return idp;}
    private static <T>T proxy(Class<T> type,InvocationHandler handler){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},handler));}
}
