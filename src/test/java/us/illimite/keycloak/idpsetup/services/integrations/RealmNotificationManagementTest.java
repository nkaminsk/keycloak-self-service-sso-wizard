package us.illimite.keycloak.idpsetup.services.integrations;

import static org.junit.Assert.*;
import java.net.InetAddress;
import java.util.*;
import jakarta.persistence.*;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.RealmNotificationEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxEventRepository;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxStore;
import us.illimite.keycloak.idpsetup.repositories.integrations.RealmNotificationRepository;
import us.illimite.keycloak.idpsetup.security.WebhookSecrets;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class RealmNotificationManagementTest {
    @Entity(name="RealmEntity") @Table(name="REALM") public static class RealmRow { @Id public String id; }
    static SessionFactory database() {
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver",
                "hibernate.connection.url","jdbc:h2:mem:realmnotification"+System.nanoTime()+";LOCK_TIMEOUT=10000",
                "hibernate.hbm2ddl.auto","create-drop")).build();
        return new MetadataSources(registry).addAnnotatedClass(RealmRow.class).addAnnotatedClass(WebhookTargetEntity.class)
                .addAnnotatedClass(IntegrationEventEntity.class).addAnnotatedClass(WebhookDeliveryEntity.class)
                .addAnnotatedClass(RealmNotificationEntity.class).buildMetadata().buildSessionFactory();
    }
    static Object invoke(Object receiver,String method,Class<?>[] types,Object... args) {
        try { return receiver.getClass().getMethod(method,types).invoke(receiver,args); }
        catch(java.lang.reflect.InvocationTargetException e) { if(e.getCause() instanceof RuntimeException r) throw r; throw new AssertionError(e.getCause()); }
        catch(ReflectiveOperationException e) { throw new AssertionError("Missing realm notification behavior",e); }
    }
    static Object field(Object value,String name) {return invoke(value,name,new Class<?>[0]);}
    static Object manager(EntityManager em, boolean available, int cap) throws Exception {
        var network=new OutboundNetworkPolicy(Set.of(),List.of(),true,host->new InetAddress[]{InetAddress.getByName("127.0.0.1")});
        return new RealmNotificationManagement(new RealmNotificationRepository(em),available?new WebhookSecrets(new byte[32]):null,
                network,available?Set.of("http://127.0.0.1"):Set.of(),true,
                OutboxConfiguration.from(Map.of("KC_IDP_SETUP_OUTBOX_TOTAL_TARGET_LIMIT",""+cap)));
    }
    static Object change(Object manager,String id,long revision,String url) {
        return invoke(manager,"change",new Class<?>[]{String.class,String.class,long.class,String.class},"realm",id,revision,url);
    }
    static Object state(Object manager) {return invoke(manager,"state",new Class<?>[]{String.class},"realm");}
    static void seed(EntityManager em) {var realm=new RealmRow();realm.id="realm";em.persist(realm);em.flush();}
    static String id(Object result) {return (String)field(field(result,"notification"),"id");}
    @Test public void replacementUsesFreshSecretAndIdempotentSaveDoesNotRotate() throws Exception {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();seed(em);var manager=manager(em,true,20);
            var created=change(manager,null,0,"http://127.0.0.1/first");var id=id(created);
            assertNotNull(field(created,"secret"));assertEquals(1L,field(state(manager),"revision"));
            assertNull(field(change(manager,id,1,"http://127.0.0.1/first"),"secret"));
            var replaced=change(manager,id,1,"http://127.0.0.1/second");
            assertNotEquals(id,id(replaced));assertNotEquals(field(created,"secret"),field(replaced,"secret"));
            assertEquals(2L,field(state(manager),"revision"));assertFalse(em.find(WebhookTargetEntity.class,id).enabled);
            assertThrows(IllegalStateException.class,()->change(manager,id,1,null));em.getTransaction().commit();
        }
    }
    @Test public void storesCanonicalPathAndPreservesCredentialWhenResavingAnOlderDestination() throws Exception {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();seed(em);
            var manager=manager(em,true,1);
            String entered="HTTP://127.0.0.1/first/../hook%2Fone";
            String canonical="http://127.0.0.1/hook%2Fone";
            String id=id(change(manager,null,0,entered));
            var target=em.find(WebhookTargetEntity.class,id);
            assertEquals(canonical,target.targetUrl);
            String key=target.keyCiphertext;
            target.targetUrl=entered;
            em.getTransaction().commit();em.clear();em.getTransaction().begin();
            assertNull(field(change(manager,id,1,canonical),"secret"));
            em.getTransaction().commit();em.clear();em.getTransaction().begin();
            assertEquals(id,field(state(manager),"id"));
            assertEquals(canonical,field(state(manager),"url"));
            assertEquals(1L,field(state(manager),"revision"));
            assertEquals(key,em.find(WebhookTargetEntity.class,id).keyCiphertext);
            em.getTransaction().commit();
        }
    }
    @Test public void disableWithoutKeyPreservesRevisionAcrossRetainedTargetCleanup() throws Exception {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();seed(em);var ready=manager(em,true,20);
            String id=id(change(ready,null,0,"http://127.0.0.1/hook"));em.getTransaction().commit();em.getTransaction().begin();
            var unavailable=manager(em,false,20);assertFalse((boolean)field(state(unavailable),"available"));
            var disabled=change(unavailable,id,1,null);assertNull(field(disabled,"secret"));
            assertFalse((boolean)field(field(disabled,"notification"),"configured"));
            assertEquals(2L,field(field(disabled,"notification"),"revision"));em.getTransaction().commit();
            new OutboxStore(factory).cleanup(java.time.Instant.now().getEpochSecond()+31*86400L);
            em.clear();em.getTransaction().begin();
            assertEquals(0L,em.createQuery("select count(t) from WebhookTargetEntity t",Long.class).getSingleResult().longValue());
            assertThrows(IllegalStateException.class,()->change(ready,null,0,"http://127.0.0.1/stale"));
            assertThrows(IllegalStateException.class,()->change(ready,id,1,null));
            assertNotNull(id(change(ready,null,2,"http://127.0.0.1/current")));em.getTransaction().commit();
        }
    }
    @Test public void currentRealmDestinationReceivesEventsAndRetainedQuotaCannotBeBypassed() throws Exception {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();seed(em);
            var manager=manager(em,true,1);String id=id(change(manager,null,0,"http://127.0.0.1/current"));
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("event",100));em.flush();
            assertEquals(List.of(id),em.createQuery("select d.webhookId from WebhookDeliveryEntity d",String.class).getResultList());
            assertThrows(IllegalStateException.class,()->change(manager,id,1,"http://127.0.0.1/next"));
            assertEquals("http://127.0.0.1/current",field(state(manager),"url"));em.getTransaction().commit();
        }
    }
    @Test public void configurationRejectsUnapprovedAndPrivateNetworkTargets() throws Exception {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();seed(em);var manager=manager(em,true,20);
            assertThrows(IllegalArgumentException.class,()->change(manager,null,0,"http://elsewhere.test/hook"));
            assertThrows(IllegalArgumentException.class,()->change(manager,null,0,"http://127.0.0.1/hook?secret=bad"));
            assertThrows(IllegalStateException.class,()->change(manager(em,false,20),null,0,"http://127.0.0.1/hook"));
            assertFalse((boolean)field(state(manager),"configured"));em.getTransaction().rollback();
        }
    }
    @Test public void approvedOriginsStillRequireSafeDnsAndRealmRemovalClearsOnlyThatRealmControl() throws Exception {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();seed(em);
            var unsafe=new RealmNotificationManagement(new RealmNotificationRepository(em),new WebhookSecrets(new byte[32]),new OutboundNetworkPolicy(Set.of(),List.of(),false,
                    host->new InetAddress[]{InetAddress.getByName("10.0.0.1")}),Set.of("https://approved.example"),false,OutboxConfiguration.defaults());
            var error=assertThrows(us.illimite.keycloak.idpsetup.errors.NetworkPolicyException.class,
                    ()->unsafe.change("realm",null,0,"https://approved.example/hook"));assertEquals("prohibited_address",error.getCode());
            change(manager(em,true,20),null,0,"http://127.0.0.1/hook");
            var other=new RealmNotificationEntity();other.realmId="other";other.revision=18;em.persist(other);em.flush();
            new OutboxEventRepository(em).removeByRealm("realm");em.flush();em.clear();
            assertNull(em.find(RealmNotificationEntity.class,"realm"));assertEquals(18,em.find(RealmNotificationEntity.class,"other").revision);
            em.getTransaction().commit();
        }
    }
    @Test public void obsoleteFanoutSettingFailsBeforeStartup() {
        assertEquals(1,OutboxConfiguration.defaults().enabledTargetLimit());
        assertThrows(IllegalArgumentException.class,()->OutboxConfiguration.from(Map.of("KC_IDP_SETUP_OUTBOX_ENABLED_TARGET_LIMIT","2")));
    }
    @Test public void concurrentConfigureReplaceAndDisableHaveOnlyOneWinner() throws Exception {
        try(var factory=database()) {
            try(var em=factory.createEntityManager()){em.getTransaction().begin();seed(em);em.getTransaction().commit();}
            String id=null;long revision=0;
            for(String url:List.of("http://127.0.0.1/first","http://127.0.0.1/second","DISABLE")) {
                final String expected=id, destination=url.equals("DISABLE")?null:url;final long expectedRevision=revision;
                var start=new java.util.concurrent.CountDownLatch(1);var pool=java.util.concurrent.Executors.newFixedThreadPool(2);
                try {
                    var jobs=new ArrayList<java.util.concurrent.Future<Boolean>>();
                    for(int i=0;i<2;i++)jobs.add(pool.submit(()->{try(var em=factory.createEntityManager()) {
                        em.getTransaction().begin();var manager=manager(em,true,20);start.await();
                        try {change(manager,expected,expectedRevision,destination);em.getTransaction().commit();return true;}
                        catch(IllegalStateException stale){em.getTransaction().rollback();return false;}
                    }}));
                    start.countDown();int wins=0;for(var job:jobs)if(job.get(15,java.util.concurrent.TimeUnit.SECONDS))wins++;
                    assertEquals(1,wins);
                } finally {pool.shutdownNow();}
                try(var em=factory.createEntityManager()){em.getTransaction().begin();var current=state(manager(em,true,20));
                    id=(String)field(current,"id");revision=(long)field(current,"revision");em.getTransaction().commit();}
            }
            assertNull(id);assertEquals(3,revision);
        }
    }
    @Test public void capturedDeliveryNeverRedirectsAndRealmPayloadScopeIsChecked() throws Exception {
        try(var factory=database();var em=factory.createEntityManager()) {
            em.getTransaction().begin();seed(em);var manager=manager(em,true,20);
            String old=id(change(manager,null,0,"http://127.0.0.1/first"));
            new OutboxService(new OutboxEventRepository(em)).record(OutboxCapacityTest.event("before",100));em.getTransaction().commit();
            var store=new OutboxStore(factory);var oldLease=store.claim("worker",100,30);assertNotNull(store.load(oldLease));
            em.getTransaction().begin();String current=id(change(manager,old,1,"http://127.0.0.1/second"));
            new OutboxService(new OutboxEventRepository(em)).record(new IntegrationEvent("after","realm","other-org","resource",IntegrationEvent.Category.SETUP,
                    IntegrationEvent.Status.ACTIVE,1,1,101));em.getTransaction().commit();
            assertNull(store.load(oldLease));var lease=store.claim("worker",101,30);var delivery=store.load(lease);
            assertEquals(current,delivery.webhookId());assertEquals("other-org",delivery.event().organizationId());
            em.getTransaction().begin();em.createQuery("update WebhookDeliveryEntity d set d.organizationId='wrong' where d.id=:id")
                    .setParameter("id",lease.id()).executeUpdate();em.getTransaction().commit();assertNull(store.load(lease));
        }
    }
}
