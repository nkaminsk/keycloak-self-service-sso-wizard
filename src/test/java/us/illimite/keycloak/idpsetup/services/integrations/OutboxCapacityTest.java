package us.illimite.keycloak.idpsetup.services.integrations;

import static org.junit.Assert.*;
import jakarta.persistence.EntityManager;
import java.util.Map;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxEventRepository;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxStore;

public class OutboxCapacityTest {
    static SessionFactory database() {
        var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver",
                "hibernate.connection.url", "jdbc:h2:mem:capacity" + System.nanoTime() + ";DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000",
                "hibernate.hbm2ddl.auto", "create-drop")).build();
        return new MetadataSources(registry).addAnnotatedClass(IntegrationEventEntity.class)
                .addAnnotatedClass(us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity.class)
                .addAnnotatedClass(WebhookTargetEntity.class).addAnnotatedClass(WebhookDeliveryEntity.class)
                .addAnnotatedClass(OrganizationRow.class).buildMetadata().buildSessionFactory();
    }
    @jakarta.persistence.Entity(name="OrganizationEntity") @jakarta.persistence.Table(name="ORG")
    public static class OrganizationRow {
        @jakarta.persistence.Id public String id;
        public String realmId;
    }
    static IntegrationEvent event(String id, long time) {
        return new IntegrationEvent(id,"realm","org","resource",IntegrationEvent.Category.SETUP,
                IntegrationEvent.Status.ACTIVE,1,1,time);
    }
    static WebhookTargetEntity target(String id) {
        var row = new WebhookTargetEntity(); row.id=id; row.realmId="realm";
        row.targetUrl="http://127.0.0.1/hook"; row.approvedOrigin="http://127.0.0.1";
        row.keyCiphertext="cipher"; row.enabled=true; row.revision=1; return row;
    }
    @Test public void overCapacityFanoutFailsTheWholeLifecycleTransaction() {
        try(var factory=database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin();
            for(int i=0;i<6;i++) em.persist(target("hook"+i));
            em.getTransaction().commit(); em.getTransaction().begin();
            assertThrows(IllegalStateException.class,()->new OutboxService(new OutboxEventRepository(em)).record(event("event",1)));
            assertTrue("Capacity failure must doom the native transaction even if a caller catches it",em.getTransaction().getRollbackOnly());
            em.getTransaction().rollback();
            assertEquals(Long.valueOf(0),em.createQuery("select count(e) from IntegrationEventEntity e",Long.class).getSingleResult());
        }
    }
    @Test public void nativeSessionUsesKeycloakRollbackOnlyWithoutAccessingJpaTransaction() {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();for(int i=0;i<6;i++)em.persist(target("hook"+i));em.getTransaction().commit();em.getTransaction().begin();
            var jtaEm=proxy(EntityManager.class,(p,m,a)->{
                if(m.getName().equals("getTransaction"))throw new AssertionError("JTA EntityManager must not expose a resource-local transaction");
                try{return m.invoke(em,a);}catch(java.lang.reflect.InvocationTargetException error){throw error.getCause();}
            });
            var jpa=proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class,(p,m,a)->jtaEm);
            var transactions=proxy(org.keycloak.models.KeycloakTransactionManager.class,(p,m,a)->{
                if(m.getName().equals("setRollbackOnly")){em.getTransaction().setRollbackOnly();return null;}
                throw new AssertionError(m.getName());
            });
            var provider=new us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory();
            var nativeFactory=proxy(org.keycloak.models.KeycloakSessionFactory.class,(p,m,a)->provider);
            var session=proxy(org.keycloak.models.KeycloakSession.class,(p,m,a)->switch(m.getName()) {
                case "getProvider" -> jpa;case "getKeycloakSessionFactory" -> nativeFactory;
                case "getTransactionManager" -> transactions;default -> throw new AssertionError(m.getName());
            });
            assertThrows(IllegalStateException.class,()->new OutboxService(session).record(event("event",1)));
            assertTrue(em.getTransaction().getRollbackOnly());em.getTransaction().rollback();
        }
    }
    @SuppressWarnings("unchecked") private static <T>T proxy(Class<T> type,java.lang.reflect.InvocationHandler handler) {
        return (T)java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }
    /** The realm's notification target is the one without an organization; there is no separate realm-wide flag. */
    @Test public void onlyTargetsWithoutAnOrganizationReceiveRealmDeliveries() {
        try(var factory=database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin();
            em.persist(target("realm-hook"));
            var scoped=target("org-hook"); scoped.organizationId="org"; em.persist(scoped);
            new OutboxService(new OutboxEventRepository(em)).record(event("event",1)); em.getTransaction().commit();
            assertEquals(java.util.List.of("realm-hook"),em.createQuery("select d.webhookId from WebhookDeliveryEntity d",String.class).getResultList());
        }
    }
    @Test public void expiredPendingWorkCannotBeClaimedBeforeCleanupRuns() {
        try(var factory=database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin(); em.persist(target("hook"));
            new OutboxService(new OutboxEventRepository(em)).record(event("event",1)); em.getTransaction().commit();
            assertNull(new OutboxStore(factory).claim("worker",604801,30));
        }
    }
    @Test public void leaseAtItsExactDeadlineCannotAcknowledge() {
        try(var factory=database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin(); em.persist(target("hook"));
            new OutboxService(new OutboxEventRepository(em)).record(event("event",1)); em.getTransaction().commit();
            var store=new OutboxStore(factory); var lease=store.claim("worker",10,30);
            assertFalse(store.ack(lease,40));
        }
    }
}
