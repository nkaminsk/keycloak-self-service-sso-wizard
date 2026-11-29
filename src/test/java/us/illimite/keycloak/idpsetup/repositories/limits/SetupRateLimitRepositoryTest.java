package us.illimite.keycloak.idpsetup.repositories.limits;

import static org.junit.Assert.*;
import java.util.*;
import java.util.concurrent.*;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.db.SetupRateLimitEntity;

public class SetupRateLimitRepositoryTest {
    @Test public void lockedBucketsSerializeAdmissionsAndRollbackDoesNotConsumeCapacity() throws Exception {
        var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver",
                "hibernate.connection.url", "jdbc:h2:mem:rate-" + UUID.randomUUID() + ";LOCK_TIMEOUT=10000",
                "hibernate.hbm2ddl.auto", "create-drop")).build();
        var executor = Executors.newFixedThreadPool(2);
        try (var factory = new MetadataSources(registry).addAnnotatedClass(SetupRateLimitEntity.class)
                .buildMetadata().buildSessionFactory()) {
            try (var em = factory.createEntityManager()) {
                em.getTransaction().begin(); assertTrue(SetupRateLimitRepository.increment(em, "bucket", 60, 2)); em.getTransaction().commit();
                em.getTransaction().begin(); assertTrue(SetupRateLimitRepository.increment(em, "bucket", 60, 2)); em.getTransaction().rollback();
            }
            var start = new CyclicBarrier(2);
            Callable<Boolean> acquire = () -> {
                try (var em = factory.createEntityManager()) {
                    em.getTransaction().begin(); start.await(10, TimeUnit.SECONDS);
                    boolean admitted = SetupRateLimitRepository.increment(em, "bucket", 60, 2);
                    em.getTransaction().commit(); return admitted;
                }
            };
            var first = executor.submit(acquire); var second = executor.submit(acquire);
            assertEquals(Set.of(true, false), Set.of(first.get(20, TimeUnit.SECONDS), second.get(20, TimeUnit.SECONDS)));
            try (var em = factory.createEntityManager()) {
                em.getTransaction().begin(); assertTrue(SetupRateLimitRepository.increment(em, "new-window", 120, 2));
                assertEquals(0, SetupRateLimitRepository.cleanup(em, 60, 1));
                assertEquals(1, SetupRateLimitRepository.cleanup(em, 120, 1)); em.getTransaction().commit(); em.clear();
                assertNull(em.find(SetupRateLimitEntity.class, "bucket"));
                assertNotNull(em.find(SetupRateLimitEntity.class, "new-window"));
            }
        } finally { executor.shutdownNow(); StandardServiceRegistryBuilder.destroy(registry); }
    }
}
