package us.illimite.keycloak.idpsetup.repositories.audit;

import static org.junit.Assert.*;
import java.util.*;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity;

public class SetupAuditRepositoryTest {
    @Test public void rollbackRetentionBoundAndRealmDeletionKeepTheirTransactionScope() {
        var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver",
                "hibernate.connection.url", "jdbc:h2:mem:audit-" + UUID.randomUUID(),
                "hibernate.hbm2ddl.auto", "create-drop")).build();
        try (var factory = new MetadataSources(registry).addAnnotatedClass(SetupAuditEventEntity.class)
                .buildMetadata().buildSessionFactory(); var em = factory.createEntityManager()) {
            var repository = new SetupAuditRepository(em);
            em.getTransaction().begin(); repository.persist(row("rolled-back", "realm", 1)); em.getTransaction().rollback();
            em.getTransaction().begin();
            repository.persist(row("oldest", "realm", 1)); repository.persist(row("old", "realm", 2));
            repository.persist(row("recent", "realm", 10)); repository.persist(row("foreign", "other", 10));
            em.getTransaction().commit();
            em.getTransaction().begin(); assertEquals(1, repository.cleanupBefore(5, 1)); em.getTransaction().rollback();
            em.getTransaction().begin(); assertEquals(1, repository.cleanupBefore(5, 1)); em.getTransaction().commit(); em.clear();
            assertNull(em.find(SetupAuditEventEntity.class, "rolled-back"));
            assertNull(em.find(SetupAuditEventEntity.class, "oldest"));
            assertNotNull(em.find(SetupAuditEventEntity.class, "old"));
            assertNotNull(em.find(SetupAuditEventEntity.class, "recent"));
            em.getTransaction().begin(); repository.removeByRealm("realm"); em.getTransaction().commit(); em.clear();
            assertEquals(1L, em.createQuery("select count(a) from SetupAuditEventEntity a", Long.class).getSingleResult().longValue());
            assertNotNull(em.find(SetupAuditEventEntity.class, "foreign"));
        } finally { StandardServiceRegistryBuilder.destroy(registry); }
    }
    private static SetupAuditEventEntity row(String id, String realm, int time) {
        var row = new SetupAuditEventEntity(); row.setId(id); row.setRealmId(realm); row.setCreatedAt(time);
        row.setEventType(SetupAuditEventType.ACTIVATED.name()); row.setOutcome("SUCCESS"); return row;
    }
}
