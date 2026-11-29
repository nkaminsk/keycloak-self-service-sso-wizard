package us.illimite.keycloak.idpsetup.controllers;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;
import jakarta.ws.rs.core.Response;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;

import us.illimite.keycloak.idpsetup.models.api.OutboxSnapshot;
import us.illimite.keycloak.idpsetup.models.api.WebhookDeliveryStatus;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxEventRepository;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.services.integrations.OutboxService;

public class RealmIntegrationHistoryTest {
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
    @Test public void delegatedIssuersCannotInspectRealmHistoryBeforeInputOrPersistenceAccess() {
        var denied=realmResource(null,()->new SetupLinkActor("issuer",false,organization->true));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.events(-1,50));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.deliveries(-1,50));
        assertThrows(SetupLinkActor.AccessDeniedException.class,denied::outbox);
        var unauthenticated=realmResource(null,()->{throw new SetupLinkActor.AccessDeniedException("Denied");});
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->unauthenticated.events(0,50));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->unauthenticated.deliveries(0,50));
        assertThrows(SetupLinkActor.AccessDeniedException.class,unauthenticated::outbox);
    }
    @Test public void ownerHistoryIncludesRealmOnlyEventsAndOtherOrganizationsNewestFirstWithoutCrossRealmData() {
        withHistory(resource->{
            assertEquals(List.of("org-b-new","realm-only","org-a-old"),events(resource,0,50).stream().map(IntegrationEvent::id).toList());
            assertNull(events(resource,1,1).get(0).organizationId());
            assertEquals(List.of("realm-only"),events(resource,1,1).stream().map(IntegrationEvent::id).toList());
            var deliveries=deliveries(resource,0,50);
            assertEquals(List.of("delivery-org-b-new","delivery-realm-only","delivery-org-a-old"),deliveries.stream().map(WebhookDeliveryStatus::id).toList());
            assertEquals(List.of("delivery-realm-only"),deliveries(resource,1,1).stream().map(WebhookDeliveryStatus::id).toList());
            assertFalse(deliveries.toString().contains("secret.example"));
            assertFalse(deliveries.toString().contains("private-key"));
            assertEquals(Response.Status.BAD_REQUEST,assertThrows(IdentityProviderSetupException.class,()->resource.events(-1,50)).getStatus());
            assertEquals(Response.Status.BAD_REQUEST,assertThrows(IdentityProviderSetupException.class,()->resource.deliveries(0,-1)).getStatus());
        });
    }
    @Test public void realmOutboxAggregatesAllCurrentRealmScopesAndRetainsOnlySafeDiagnostics() {
        withHistory(resource->{
            var snapshot=(OutboxSnapshot)resource.outbox().getEntity();
            assertEquals(3,snapshot.pending());
            assertEquals(Long.valueOf(100),snapshot.oldestOutstandingAt());
            assertEquals(1,snapshot.enabledDestinations());
            assertEquals(1,snapshot.totalDestinations());
            assertFalse(snapshot.toString().contains("secret.example"));
            assertFalse(snapshot.toString().contains("private-key"));
        });
    }
    @SuppressWarnings("unchecked") private static List<IntegrationEvent> events(SetupIntegrationsResource resource,int first,int max) {
        return (List<IntegrationEvent>)resource.events(first,max).getEntity();
    }
    @SuppressWarnings("unchecked") private static List<WebhookDeliveryStatus> deliveries(SetupIntegrationsResource resource,int first,int max) {
        return (List<WebhookDeliveryStatus>)resource.deliveries(first,max).getEntity();
    }
    private static SetupIntegrationsResource realmResource(KeycloakSession session,Supplier<SetupLinkActor> actors) {
        try {return SetupIntegrationsResource.class.getConstructor(KeycloakSession.class,Supplier.class,Function.class).newInstance(session,actors,(Function<Supplier<Response>,Response>)Supplier::get);}
        catch(ReflectiveOperationException missing) {throw new AssertionError("Missing owner realm history endpoint",missing);}
    }
    private static void withHistory(java.util.function.Consumer<SetupIntegrationsResource> check) {
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver",
                "hibernate.connection.url","jdbc:h2:mem:realmHistory"+System.nanoTime(),"hibernate.hbm2ddl.auto","create-drop")).build();
        try(var factory=new MetadataSources(registry).addAnnotatedClass(IntegrationEventEntity.class)
                .addAnnotatedClass(WebhookTargetEntity.class).addAnnotatedClass(WebhookDeliveryEntity.class).buildMetadata().buildSessionFactory();
                var em=factory.createEntityManager()) {
            em.getTransaction().begin();
            for(String realm:new String[]{"realm","elsewhere"}) {
                var target=new WebhookTargetEntity();target.id="target-"+realm;target.realmId=realm;target.enabled=true;
                target.targetUrl="https://secret.example/private-path";target.approvedOrigin="https://secret.example";target.keyCiphertext="private-key";em.persist(target);
            }
            var outbox=new OutboxService(new OutboxEventRepository(em));
            outbox.record(event("org-a-old","realm","org-a",100));
            outbox.record(event("realm-only","realm",null,200));
            outbox.record(event("org-b-new","realm","org-b",300));
            outbox.record(event("outside","elsewhere",null,400));
            em.createQuery("delete from WebhookDeliveryEntity").executeUpdate();
            for(var event:em.createQuery("select e from IntegrationEventEntity e",IntegrationEventEntity.class).getResultList()) {
                var delivery=new WebhookDeliveryEntity();delivery.id="delivery-"+event.id;delivery.eventId=event.id;delivery.realmId=event.realmId;
                delivery.organizationId=event.organizationId;delivery.webhookId="target-"+event.realmId;delivery.state="PENDING";
                delivery.nextAttemptAt=1000-event.occurredAt;em.persist(delivery);
            }
            em.getTransaction().commit();
            var realm=proxy(RealmModel.class,(p,m,a)->"realm");var context=proxy(KeycloakContext.class,(p,m,a)->realm);
            var maintenance=new IdpSetupMaintenanceListenerFactory();var nativeFactory=proxy(KeycloakSessionFactory.class,(p,m,a)->maintenance);
            var jpa=proxy(JpaConnectionProvider.class,(p,m,a)->em);
            var session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
                case "getContext" -> context;case "getKeycloakSessionFactory" -> nativeFactory;
                case "getProvider" -> {assertEquals(JpaConnectionProvider.class,a[0]);yield jpa;}
                default -> throw new AssertionError(m.getName());
            });
            check.accept(realmResource(session,()->new SetupLinkActor("owner",true,organization->false)));
        }
    }
    private static IntegrationEvent event(String id,String realm,String organization,long time) {
        return new IntegrationEvent(id,realm,organization,id,IntegrationEvent.Category.SETUP,IntegrationEvent.Status.ACTIVE,1,1,time);
    }
    @SuppressWarnings("unchecked") private static <T>T proxy(Class<T> type,java.lang.reflect.InvocationHandler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }
}
