package us.illimite.keycloak.idpsetup.services.integrations;

import static org.junit.Assert.*;
import java.util.Map;
import java.util.List;
import java.util.concurrent.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.repositories.integrations.IntegrationInspectionRepository;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxEventRepository;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxStore;

public class OutboxLifecycleTest {
    static OutboxPolicy policy(int batch) {
        return OutboxConfiguration.from(Map.of("KC_IDP_SETUP_OUTBOX_CLEANUP_BATCH",String.valueOf(batch)));
    }
    @Test public void invalidConfigurationFailsStartupRatherThanSilentlyFallingBack() {
        for(String bad:List.of("0","5","two",""," 2"))
            assertThrows(IllegalArgumentException.class,()->OutboxConfiguration.from(Map.of("KC_IDP_SETUP_OUTBOX_WORKERS",bad)));
        assertThrows(IllegalArgumentException.class,()->OutboxConfiguration.from(Map.of("KC_IDP_SETUP_OUTBOX_TOTAL_TARGET_LIMIT","0")));
    }
    @Test public void cleanupExpiresAtBoundaryPreservesLiveLeaseAndKeepsExpiryVisible() {
        try(var factory=OutboxCapacityTest.database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin(); em.persist(OutboxCapacityTest.target("hook"));
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("old",1));
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("live",2));
            em.getTransaction().commit();
            var store=new OutboxStore(factory,policy(1));
            var lease=store.claim("worker",604790,30); assertNotNull(lease);
            assertEquals(0,store.cleanup(604801).expired());
            assertEquals(1,store.cleanup(604802).expired());
            assertEquals(1,store.cleanup(604820).expired());
            assertFalse(store.ack(lease,604820));
            assertEquals(0,store.cleanup(604821).deliveriesDeleted());
            em.clear();
            assertEquals(Long.valueOf(2),em.createQuery("select count(d) from WebhookDeliveryEntity d where d.state='EXPIRED'",Long.class).getSingleResult());
            assertEquals(1,store.cleanup(604820+2592000).deliveriesDeleted());
            assertEquals(1,store.cleanup(604820+2592000).deliveriesDeleted());
            assertEquals(0,store.cleanup(604820+2592000).deliveriesDeleted());
        }
    }
    @Test public void cleanupPreservesReferencedEventsAndTargetsAndDeletesOnlyAgedUnreferencedRows() {
        try(var factory=OutboxCapacityTest.database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin();
            var target=OutboxCapacityTest.target("hook"); em.persist(target);
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("event",1));
            target.enabled=false; target.disabledAt=1L;
            em.getTransaction().commit();
            var store=new OutboxStore(factory,policy(1));
            var first=store.cleanup(2592001);
            assertEquals(1,first.expired()); assertEquals(0,first.deliveriesDeleted());
            assertEquals(0,first.eventsDeleted()); assertEquals(0,first.targetsDeleted());
            var second=store.cleanup(5184001);
            assertEquals(1,second.deliveriesDeleted()); assertEquals(1,second.eventsDeleted()); assertEquals(1,second.targetsDeleted());
        }
    }
    @Test public void staleFinalAttemptBecomesFailedInABoundedCleanup() {
        try(var factory=OutboxCapacityTest.database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin(); em.persist(OutboxCapacityTest.target("hook"));
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("event",1)); em.getTransaction().commit();
            var store=new OutboxStore(factory,policy(1));
            for(int i=0;i<5;i++) assertNotNull(store.claim("worker",10+i*30,30));
            assertEquals(0,store.cleanup(159).failed());
            assertEquals(1,store.cleanup(160).failed());
            assertNull(store.claim("worker",160,30));
        }
    }
    @Test public void concurrentClaimsDeliverOneLeaseAndCleanupCannotStealIt() throws Exception {
        try(var factory=OutboxCapacityTest.database(); var em=factory.createEntityManager()) {
            em.getTransaction().begin(); em.persist(OutboxCapacityTest.target("hook"));
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("event",1)); em.getTransaction().commit();
            var store=new OutboxStore(factory); var pool=Executors.newFixedThreadPool(2);
            try {
                var barrier=new CyclicBarrier(2);
                Callable<OutboxStore.Lease> call=()->{barrier.await();return store.claim("worker",604790,30);};
                var a=pool.submit(call); var b=pool.submit(call);
                var first=a.get(10,TimeUnit.SECONDS); var second=b.get(10,TimeUnit.SECONDS);
                assertTrue((first==null) != (second==null));
                assertEquals(0,store.cleanup(604801).expired());
                assertTrue(store.ack(first==null?second:first,604802));
            } finally {pool.shutdownNow();}
        }
    }
    @Test public void concurrentCleanupIsIdempotentAndCannotDeleteNewExpiryHistory() throws Exception {
        try(var factory=OutboxCapacityTest.database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();em.persist(OutboxCapacityTest.target("hook"));
            for(int i=0;i<4;i++)new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("event"+i,1));
            em.getTransaction().commit();
            var store=new OutboxStore(factory,policy(2));var pool=Executors.newFixedThreadPool(2);
            try {
                var barrier=new CyclicBarrier(2);
                Callable<OutboxStore.CleanupResult> sweep=()->{barrier.await();return store.cleanup(604801);};
                var a=pool.submit(sweep);var b=pool.submit(sweep);
                var first=a.get(10,TimeUnit.SECONDS);var second=b.get(10,TimeUnit.SECONDS);
                assertTrue(first.expired()+second.expired()<=4);
                assertEquals(0,first.deliveriesDeleted()+second.deliveriesDeleted());
                store.cleanup(604801);store.cleanup(604801);
                assertEquals(Long.valueOf(4),em.createQuery("select count(d) from WebhookDeliveryEntity d where d.state='EXPIRED'",Long.class).getSingleResult());
            } finally {pool.shutdownNow();}
        }
    }
    @Test public void emptyDiagnosticsSerializeExplicitNullTimestampWithNativeNonNullDefaults() throws Exception {
        try(var factory=OutboxCapacityTest.database();var em=factory.createEntityManager()) {
            var snapshot=new OutboxDiagnostics(new IntegrationInspectionRepository(em),OutboxConfiguration.defaults()).inspect("realm","org",100);
            var mapper=org.keycloak.util.JsonSerialization.mapper.copy()
                    .setSerializationInclusion(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL);
            var json=mapper.readTree(mapper.writeValueAsString(snapshot));
            assertEquals(0,json.get("pending").asLong());
            assertEquals(0,json.get("retrying").asLong());
            assertEquals(0,json.get("leased").asLong());
            assertEquals(0,json.get("oldestOutstandingAgeSeconds").asLong());
            assertTrue("Empty diagnostics must include oldestOutstandingAt",json.has("oldestOutstandingAt"));
            assertTrue(json.get("oldestOutstandingAt").isNull());
        }
    }
    @Test public void diagnosticsAreScopedAndContainExpiredHistoryWithoutSecretMaterial() {
        try(var factory=OutboxCapacityTest.database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();em.persist(OutboxCapacityTest.target("hook"));
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("event",1));em.getTransaction().commit();
            var diagnostics=new OutboxDiagnostics(new IntegrationInspectionRepository(em),OutboxConfiguration.defaults());
            assertEquals(1,diagnostics.inspect("realm","org",100).pending());
            assertEquals(99,diagnostics.inspect("realm","org",100).oldestOutstandingAgeSeconds());
            assertEquals(0,diagnostics.inspect("realm","other",100).pending());
            new OutboxStore(factory).cleanup(604801);em.clear();
            var expired=diagnostics.inspect("realm","org",604801);
            assertEquals(1,expired.expired());assertNull(expired.oldestOutstandingAt());
            assertFalse(expired.toString().contains("cipher"));assertFalse(expired.toString().contains("/hook"));
        }
    }
}
