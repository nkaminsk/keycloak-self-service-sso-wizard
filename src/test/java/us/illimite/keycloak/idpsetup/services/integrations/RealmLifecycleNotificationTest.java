package us.illimite.keycloak.idpsetup.services.integrations;

import static org.junit.Assert.*;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import org.junit.Test;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxStore;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService;

public class RealmLifecycleNotificationTest {
    @Test public void notificationDeliveryRetainsTheExactAuditIdentifierForEachOrganization() {
        try (var factory = OutboxCapacityTest.database(); var em = factory.createEntityManager()) {
            var realm = proxy(org.keycloak.models.RealmModel.class, (p,m,a) -> "realm");
            var context = proxy(org.keycloak.models.KeycloakContext.class, (p,m,a) -> realm);
            var jpa = proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class, (p,m,a) -> em);
            var maintenance = new us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory();
            var nativeFactory = proxy(org.keycloak.models.KeycloakSessionFactory.class, (p,m,a) -> maintenance);
            var tx = proxy(org.keycloak.models.KeycloakTransactionManager.class, (p,m,a) -> null);
            var session = proxy(KeycloakSession.class, (p,m,a) -> switch (m.getName()) {
                case "getContext" -> context;
                case "getProvider" -> jpa;
                case "getKeycloakSessionFactory" -> nativeFactory;
                case "getTransactionManager" -> tx;
                default -> throw new AssertionError(m.getName());
            });
            em.getTransaction().begin(); em.persist(OutboxCapacityTest.target("realm-hook"));
            var link = new us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink();
            link.setId("shared"); link.setRealmId("realm"); link.setOrganizationIds(java.util.Set.of("acme", "acme-europe"));
            new SetupAuditService(session).recordForLink(link, SetupAuditEventType.TEST_SUCCEEDED,
                    null, SetupAuditService.Outcome.SUCCESS, null);
            var audits = em.createQuery("select a from SetupAuditEventEntity a", us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity.class).getResultList();
            assertEquals(2, audits.size());
            for (var audit : audits) {
                var event = em.find(IntegrationEventEntity.class, audit.getId());
                assertNotNull("Delivery must correlate to its audit record without timestamp matching", event);
                assertEquals(audit.getOrganizationId(), event.organizationId);
                assertEquals(Long.valueOf(1), em.createQuery("select count(d) from WebhookDeliveryEntity d where d.eventId=:id", Long.class)
                        .setParameter("id", audit.getId()).getSingleResult());
                String payload = event.toEvent().json();
                assertFalse(payload.contains("actorId")); assertFalse(payload.contains("claims"));
            }
            em.getTransaction().rollback();
        }
    }
    @Test public void realmSetupAndMaintenanceReachTheSingleRealmDestinationWithoutAnOrganization() {
        try (var factory = OutboxCapacityTest.database(); var em = factory.createEntityManager()) {
            var realm = proxy(org.keycloak.models.RealmModel.class, (p,m,a) -> "realm");
            var context = proxy(org.keycloak.models.KeycloakContext.class, (p,m,a) -> realm);
            var jpa = proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class, (p,m,a) -> em);
            var maintenance = new us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory();
            var nativeFactory = proxy(org.keycloak.models.KeycloakSessionFactory.class, (p,m,a) -> maintenance);
            var tx = proxy(org.keycloak.models.KeycloakTransactionManager.class, (p,m,a) -> null);
            var session = proxy(KeycloakSession.class, (p,m,a) -> switch (m.getName()) {
                case "getContext" -> context;
                case "getProvider" -> jpa;
                case "getKeycloakSessionFactory" -> nativeFactory;
                case "getTransactionManager" -> tx;
                default -> throw new AssertionError(m.getName());
            });
            em.getTransaction().begin(); em.persist(OutboxCapacityTest.target("realm-hook"));
            for (var type : new SetupAuditEventType[] { SetupAuditEventType.ACTIVATED, SetupAuditEventType.CREDENTIALS_ROTATED }) {
                LifecycleOutbox.setup(session, new SetupAuditService.AuditEvent("realm", null, "link-" + type.name(),
                        "provider", null, type, SetupAuditService.Outcome.SUCCESS, null));
            }
            assertEquals(Long.valueOf(2), em.createQuery("select count(e) from IntegrationEventEntity e", Long.class).getSingleResult());
            assertEquals(Long.valueOf(2), em.createQuery("select count(d) from WebhookDeliveryEntity d", Long.class).getSingleResult());
            em.getTransaction().commit();
            var store = new OutboxStore(factory);
            long now = java.time.Instant.now().getEpochSecond();
            var lease = store.claim("worker", now, 30); assertNotNull(lease);
            var delivery = store.load(lease); assertNotNull(delivery);
            assertNull(delivery.organizationId()); assertNull(delivery.event().organizationId());
            assertTrue(delivery.event().json().contains("\"organizationId\":null"));
            assertEquals("realm-hook", delivery.webhookId());
            assertTrue(store.ack(lease, now + 1));
        }
    }
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
