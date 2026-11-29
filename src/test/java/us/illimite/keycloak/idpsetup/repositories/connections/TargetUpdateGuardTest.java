package us.illimite.keycloak.idpsetup.repositories.connections;

import static org.junit.Assert.*;
import java.util.*;
import java.util.concurrent.*;
import org.junit.Test;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;

import us.illimite.keycloak.idpsetup.models.db.TargetUpdateGuardEntity;

public class TargetUpdateGuardTest {
    @Test public void simultaneousSessionsCannotBothCommitTheSamePinnedRevisionAndRollbackDoesNotConsumeIt() throws Exception {
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class","org.h2.Driver",
                "hibernate.connection.url","jdbc:h2:mem:target-guard-"+UUID.randomUUID()+";DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000",
                "hibernate.hbm2ddl.auto","create-drop")).build();
        var executor=Executors.newFixedThreadPool(2);
        try(var factory=new MetadataSources(registry).addAnnotatedClass(TargetUpdateGuardEntity.class).buildMetadata().buildSessionFactory()) {
            try(var em=factory.createEntityManager()) {
                em.getTransaction().begin();assertEquals(0,new TargetUpdateGuardRepository(em).snapshot("realm","target"));em.getTransaction().commit();
                em.getTransaction().begin();assertTrue(new TargetUpdateGuardRepository(em).advance("realm","target",0L));em.getTransaction().rollback();
            }
            var barrier=new CyclicBarrier(2);
            Callable<Boolean> advance=()->{
                try(var em=factory.createEntityManager()) {
                    em.getTransaction().begin();var repository=new TargetUpdateGuardRepository(em);
                    long pinned=repository.snapshot("realm","target");assertEquals(0,pinned);
                    barrier.await(10,TimeUnit.SECONDS);boolean won=repository.advance("realm","target",pinned);
                    em.getTransaction().commit();return won;
                }
            };
            var a=executor.submit(advance);var b=executor.submit(advance);
            assertEquals(Set.of(true,false),Set.of(a.get(20,TimeUnit.SECONDS),b.get(20,TimeUnit.SECONDS)));
            try(var em=factory.createEntityManager()) {
                em.getTransaction().begin();var repository=new TargetUpdateGuardRepository(em);
                assertEquals(1,repository.snapshot("realm","target"));
                assertFalse(repository.advance("foreign","target",1L));
                assertFalse(repository.advance("realm","target",0L));
                assertTrue(repository.advance("realm","target",1L));em.getTransaction().commit();
            }
        } finally {executor.shutdownNow();StandardServiceRegistryBuilder.destroy(registry);}
    }
}
