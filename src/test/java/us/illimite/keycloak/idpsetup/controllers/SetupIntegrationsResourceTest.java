package us.illimite.keycloak.idpsetup.controllers;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.function.Supplier;
import jakarta.ws.rs.core.Response;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.models.api.OutboxSnapshot;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class SetupIntegrationsResourceTest {
    private static jakarta.ws.rs.ext.RuntimeDelegate previousRuntime;
    @BeforeClass public static void responseRuntime() {
        previousRuntime=jakarta.ws.rs.ext.RuntimeDelegate.getInstance();
        jakarta.ws.rs.ext.RuntimeDelegate.setInstance(new org.jboss.resteasy.reactive.common.jaxrs.RuntimeDelegateImpl() {
            @Override public Response.ResponseBuilder createResponseBuilder() {return new TestResponseBuilder();}
        });
    }
    @AfterClass public static void restoreRuntime() {jakarta.ws.rs.ext.RuntimeDelegate.setInstance(previousRuntime);}
    private static class TestResponseBuilder extends org.jboss.resteasy.reactive.common.jaxrs.AbstractResponseBuilder {
        public Response.ResponseBuilder location(java.net.URI uri) {return header("Location",uri);}
        public Response.ResponseBuilder contentLocation(java.net.URI uri) {return header("Content-Location",uri);}
        protected org.jboss.resteasy.reactive.common.jaxrs.AbstractResponseBuilder doClone() {return new TestResponseBuilder();}
    }
    @Test public void ownerAuthorityIsRequiredBeforeInputOrTenantAccess() {
        var resource = new SetupIntegrationsResource(null,
                () -> { throw new SetupLinkActor.AccessDeniedException("Denied"); }, action -> action.get(), "org");
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.events(0, 50));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.deliveries(0, 50));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> outbox(resource));
        var delegated=new SetupIntegrationsResource(null,()->new SetupLinkActor("issuer",false,organization->true),Supplier::get,"org");
        assertThrows(SetupLinkActor.AccessDeniedException.class,delegated::outbox);
    }
    @Test public void outboxUsesAuthenticatedRealmAndOrganizationWithoutRequiringDispatchSecrets() {
        var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver", "hibernate.connection.url", "jdbc:h2:mem:rest" + System.nanoTime(),
                "hibernate.hbm2ddl.auto", "create-drop")).build();
        try (var factory = new MetadataSources(registry).addAnnotatedClass(IntegrationEventEntity.class)
                .addAnnotatedClass(WebhookTargetEntity.class).addAnnotatedClass(WebhookDeliveryEntity.class).buildMetadata().buildSessionFactory();
                var em = factory.createEntityManager()) {
            em.getTransaction().begin();
            for (String scope : new String[]{"selected", "other-org", "other-realm"}) {
                var event = new IntegrationEventEntity(); event.id=scope; event.realmId=scope.equals("other-realm")?"elsewhere":"realm";
                event.organizationId=scope.equals("other-org")?"elsewhere":"org"; event.resourceId="resource";
                event.category="SETUP"; event.status="ACTIVE"; event.occurredAt=java.time.Instant.now().getEpochSecond()-120; em.persist(event);
                if (!scope.equals("other-org")) {
                    var target = new WebhookTargetEntity(); target.id=scope; target.realmId=event.realmId;
                    target.targetUrl="https://secret.example/private-path"; target.approvedOrigin="https://secret.example"; target.keyCiphertext="private-key";
                    target.enabled=!scope.equals("selected"); if(!target.enabled)target.disabledAt=1L; em.persist(target);
                }
                var delivery = new WebhookDeliveryEntity(); delivery.id=scope; delivery.realmId=event.realmId; delivery.organizationId=event.organizationId;
                delivery.eventId=scope; delivery.webhookId=scope.equals("other-org")?"selected":scope; delivery.state="PENDING"; em.persist(delivery);
            }
            em.getTransaction().commit();
            var organization=proxy(OrganizationModel.class,(p,m,a)->true);
            var organizations=proxy(OrganizationProvider.class,(p,m,a)->{ assertEquals("org",a[0]); return organization; });
            var realm=proxy(RealmModel.class,(p,m,a)->"realm");
            var context=proxy(KeycloakContext.class,(p,m,a)->realm);
            var maintenance=new IdpSetupMaintenanceListenerFactory();
            var nativeFactory=proxy(KeycloakSessionFactory.class,(p,m,a)->maintenance);
            var jpa=proxy(JpaConnectionProvider.class,(p,m,a)->em);
            var session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
                case "getContext" -> context; case "getKeycloakSessionFactory" -> nativeFactory;
                case "getProvider" -> a[0]==OrganizationProvider.class?organizations:jpa;
                default -> throw new AssertionError(m.getName());
            });
            var resource=new SetupIntegrationsResource(session,()->new SetupLinkActor("owner",true,o->false),Supplier::get,"org");
            var response=outbox(resource);
            assertEquals(200,response.getStatus());
            var snapshot=(OutboxSnapshot)response.getEntity();
            assertEquals(1,snapshot.pending()); assertEquals(0,snapshot.enabledDestinations()); assertEquals(1,snapshot.totalDestinations());
            assertNotNull(snapshot.oldestOutstandingAt()); assertTrue(snapshot.oldestOutstandingAgeSeconds()>=120);
            assertEquals(maintenance.outboxPolicy(),snapshot.policy());
            assertFalse(snapshot.toString().contains("private")); assertFalse(snapshot.toString().contains("secret.example"));
            var disabled=proxy(OrganizationProvider.class,(p,m,a)->proxy(OrganizationModel.class,(op,om,oa)->false));
            var disabledSession=proxy(KeycloakSession.class,(p,m,a)->disabled);
            var unavailable=new SetupIntegrationsResource(disabledSession,()->new SetupLinkActor("owner",true,o->false),Supplier::get,"org");
            assertEquals(Response.Status.NOT_FOUND,assertThrows(IdentityProviderSetupException.class,()->outbox(unavailable)).getStatus());
        }
    }
    private static Response outbox(SetupIntegrationsResource resource) {
        try { return (Response)SetupIntegrationsResource.class.getMethod("outbox").invoke(resource); }
        catch (NoSuchMethodException missing) { throw new AssertionError("Missing owner outbox endpoint",missing); }
        catch (java.lang.reflect.InvocationTargetException failure) { throw (RuntimeException)failure.getCause(); }
        catch (IllegalAccessException failure) { throw new AssertionError(failure); }
    }
    @SuppressWarnings("unchecked") private static <T>T proxy(Class<T> type,java.lang.reflect.InvocationHandler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }
}
