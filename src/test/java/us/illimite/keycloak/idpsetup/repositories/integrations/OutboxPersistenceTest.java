package us.illimite.keycloak.idpsetup.repositories.integrations;

import static org.junit.Assert.*;
import java.util.Map;
import jakarta.persistence.EntityManager;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.hibernate.SessionFactory;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.RealmNotificationEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.services.integrations.OutboxService;

public class OutboxPersistenceTest {
    private SessionFactory database() {
        var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver",
                "hibernate.connection.url", "jdbc:h2:mem:outbox" + System.nanoTime() + ";DB_CLOSE_DELAY=-1",
                "hibernate.hbm2ddl.auto", "create-drop",
                "hibernate.dialect", "org.hibernate.dialect.H2Dialect")).build();
        return new MetadataSources(registry)
                .addAnnotatedClass(IntegrationEventEntity.class)
                .addAnnotatedClass(WebhookTargetEntity.class)
                .addAnnotatedClass(WebhookDeliveryEntity.class)
                .addAnnotatedClass(RealmNotificationEntity.class)
                .buildMetadata().buildSessionFactory();
    }

    @Test public void rollbackLeavesNoEventAndCommitPersistsOne() {
        try (SessionFactory factory = database()) {
            IntegrationEvent event = new IntegrationEvent("evt-1", "realm", "org", "res",
                    IntegrationEvent.Category.SETUP, IntegrationEvent.Status.ACTIVE, 1, 2, 123);
            EntityManager em = factory.createEntityManager();
            em.getTransaction().begin(); new OutboxService(new OutboxEventRepository(em)).record(event); em.getTransaction().rollback(); em.close();
            em = factory.createEntityManager();
            em.getTransaction().begin();
            assertTrue(new IntegrationInspectionRepository(em).list("realm", "org", 0, 10).isEmpty());
            new OutboxService(new OutboxEventRepository(em)).record(event);
            em.getTransaction().commit(); em.close();
            em = factory.createEntityManager();
            assertEquals(1, new IntegrationInspectionRepository(em).list("realm", "org", 0, 10).size());
            assertTrue(new IntegrationInspectionRepository(em).list("realm", "other", 0, 10).isEmpty());
            em.close();
            em = factory.createEntityManager(); em.getTransaction().begin();
            new OutboxEventRepository(em).removeByRealm("realm"); em.getTransaction().commit(); em.close();
            em = factory.createEntityManager();
            assertTrue(new IntegrationInspectionRepository(em).list("realm", "org", 0, 10).isEmpty()); em.close();
        }
    }

    @Test public void staleLeaseCannotAcknowledgeNewWorkersClaim() {
        try (SessionFactory factory = database()) {
            EntityManager em = factory.createEntityManager(); em.getTransaction().begin();
            WebhookDeliveryEntity row = new WebhookDeliveryEntity();
            row.id = "delivery"; row.eventId = "event"; row.webhookId = "hook";
            row.realmId = "realm"; row.organizationId = "org"; row.state = "PENDING";
            row.nextAttemptAt = 0; em.persist(row); em.getTransaction().commit(); em.close();
            OutboxStore store = new OutboxStore(factory);
            OutboxStore.Lease first = store.claim("first", 100, 30);
            assertNotNull(first);
            OutboxStore.Lease second = store.claim("second", 131, 30);
            assertNotNull(second);
            assertFalse(store.ack(first, 132));
            assertTrue(store.ack(second, 132));
            assertNull(store.claim("third", 200, 30));
        }
    }
}
