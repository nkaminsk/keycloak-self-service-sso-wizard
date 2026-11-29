package us.illimite.keycloak.scim.repositories.provisioning;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.*;
import java.util.concurrent.*;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.repositories.management.JpaManagementStore;
import us.illimite.keycloak.scim.services.ProvisioningConnectionManager;

/** Real database transactions, deliberately overlapping admission and maintenance. */
public class ProvisioningAdmissionConcurrencyTest {
    static SessionFactory database() { return database(null); }
    private static SessionFactory database(String targetProviderId) {
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver","hibernate.connection.url","jdbc:h2:mem:provRace"+System.nanoTime()+";DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000","hibernate.hbm2ddl.auto","create-drop")).build();
        var factory=new MetadataSources(registry).addAnnotatedClass(ProvisioningAdmissionTest.OrganizationRow.class).addAnnotatedClass(ProvisioningOwnershipTest.Provider.class).addAnnotatedClass(ProvisioningConnectionEntity.class).addAnnotatedClass(ProvisioningCredentialEntity.class).addAnnotatedClass(ProvisionedResourceEntity.class).buildMetadata().buildSessionFactory();
        tx(factory, em -> {
            var org = new ProvisioningAdmissionTest.OrganizationRow();
            org.id = "org";
            org.realmId = "realm";
            em.persist(org);
            if (targetProviderId != null) createProvider(em);
            var connection = new ProvisioningConnectionEntity();
            connection.id = "connection";
            connection.realmId = "realm";
            connection.organizationId = "org";
            connection.clientBindingHash = "binding";
            connection.state = "ACTIVE";
            connection.targetProviderId = targetProviderId;
            em.persist(connection);
            return null;
        });
        return factory;
    }
    public static <T>T tx(SessionFactory f,java.util.function.Function<jakarta.persistence.EntityManager,T> work){try(var em=f.createEntityManager()){em.getTransaction().begin();try{T result=work.apply(em);em.getTransaction().commit();return result;}catch(RuntimeException|Error e){if(em.getTransaction().isActive())em.getTransaction().rollback();throw e;}}}
    static void await(CountDownLatch latch){try{assertTrue(latch.await(10,TimeUnit.SECONDS));}catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}}
    @Test public void concurrentLastCredentialSlotAdmitsOnlyOneTransaction() throws Exception {
        try(var f=database()){
            tx(f,em->ProvisioningAdmissionTest.service(em).issue(ProvisioningAdmissionTest.scope(),2000));
            var start=new CountDownLatch(1);var pool=Executors.newFixedThreadPool(2);
            try{
                Callable<Boolean> issue=()->{await(start);try{tx(f,em->ProvisioningAdmissionTest.service(em).issue(ProvisioningAdmissionTest.scope(),2000));return true;}catch(ProvisioningException e){assertEquals("provisioning_active_credential_limit",e.getMessage());return false;}};
                var a=pool.submit(issue);var b=pool.submit(issue);start.countDown();assertNotEquals(a.get(15,TimeUnit.SECONDS),b.get(15,TimeUnit.SECONDS));
                assertEquals(2L,tx(f,em->em.createQuery("select count(c) from ProvisioningCredentialEntity c",Long.class).getSingleResult()).longValue());
            }finally{pool.shutdownNow();}
        }
    }
    @Test public void nativeOrganizationAdmissionSerializesTheLastConnectionSlot() throws Exception {
        try(var f=database()){
            var owner=ManagementScope.owner("realm","org",true);
            tx(f,em->{var manager=new ProvisioningConnectionManager(new JpaManagementStore(em));for(int i=1;i<9;i++)manager.create(owner,"org",null,false,true,false);return null;});
            var start=new CountDownLatch(1);var pool=Executors.newFixedThreadPool(2);
            try{
                Callable<Boolean> create=()->{await(start);try{tx(f,em->new ProvisioningConnectionManager(new JpaManagementStore(em)).create(owner,"org",null,false,true,false));return true;}catch(ManagementException e){assertEquals("provisioning_connection_limit",e.code());return false;}};
                var a=pool.submit(create);var b=pool.submit(create);start.countDown();assertNotEquals(a.get(15,TimeUnit.SECONDS),b.get(15,TimeUnit.SECONDS));
                assertEquals(10L,tx(f,em->em.createQuery("select count(c) from ProvisioningConnectionEntity c",Long.class).getSingleResult()).longValue());
            }finally{pool.shutdownNow();}
        }
    }
    @Test public void onlyOneConcurrentDraftCanReserveAnIdentityProvider() throws Exception {
        try (var factory = database()) {
            tx(factory, em -> {
                createProvider(em);
                return null;
            });
            var owner = new ManagementScope("realm", "org", "provider");
            var start = new CountDownLatch(1);
            var pool = Executors.newFixedThreadPool(2);
            try {
                Callable<Boolean> create = () -> {
                    await(start);
                    try {
                        tx(factory, em -> new ProvisioningConnectionManager(new JpaManagementStore(em))
                                .create(owner, "org", null, true, true, false));
                        return true;
                    } catch (ManagementException e) {
                        assertEquals("provisioning_already_enabled", e.code());
                        return false;
                    }
                };
                var first = pool.submit(create);
                var second = pool.submit(create);
                start.countDown();
                assertNotEquals(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
            } finally {
                pool.shutdownNow();
            }
        }
    }
    @Test public void scimConnectionReadWaitsForTheProviderWithoutHoldingTheOrganization() throws Exception {
        try (var factory = database("provider"); var owner = factory.createEntityManager()) {
            // Prime Hibernate's queries before measuring blocking between live transactions.
            assertEquals("connection", tx(factory, em -> new JpaProvisioningStore(session(em), null, row -> {})
                    .lockConnection(ProvisioningAdmissionTest.scope()).id));
            var started = new CountDownLatch(1);
            var pool = Executors.newSingleThreadExecutor();
            try {
                owner.getTransaction().begin();
                owner.find(ProvisioningOwnershipTest.Provider.class, "provider", LockModeType.PESSIMISTIC_WRITE);
                var scimRead = pool.submit(() -> tx(factory, em -> {
                    var store = new JpaProvisioningStore(session(em), null, row -> {});
                    em.find(ProvisioningConnectionEntity.class, "connection");
                    started.countDown();
                    return store.lockConnection(ProvisioningAdmissionTest.scope()).id;
                }));
                await(started);
                assertThrows(TimeoutException.class, () -> scimRead.get(2, TimeUnit.SECONDS));
                assertTrue(ProvisioningOwnership.lockOrganization(owner, ProvisioningAdmissionTest.scope()));
                owner.getTransaction().commit();
                assertEquals("connection", scimRead.get(15, TimeUnit.SECONDS));
            } finally {
                if (owner.getTransaction().isActive()) owner.getTransaction().rollback();
                pool.shutdownNow();
            }
        }
    }
    private static void createProvider(EntityManager em) {
        var provider = new ProvisioningOwnershipTest.Provider();
        provider.internalId = "provider";
        provider.realmId = "realm";
        em.persist(provider);
    }
    private static KeycloakSession session(EntityManager em) {
        var jpa = (JpaConnectionProvider) Proxy.newProxyInstance(JpaConnectionProvider.class.getClassLoader(),
                new Class<?>[]{JpaConnectionProvider.class}, (ignored, method, args) -> em);
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[]{KeycloakSession.class}, (ignored, method, args) -> jpa);
    }
    @Test public void activationCommittedWhileSweeperWaitsPreservesCurrentOwnership() throws Exception {
        try(var f=database()){
            tx(f,em->{var c=em.find(ProvisioningConnectionEntity.class,"connection");c.state="DRAFT";c.stateChangedAt=1L;ProvisioningCleanupTest.resource(em,"owned");return null;});
            var locked=new CountDownLatch(1);var release=new CountDownLatch(1);var attempted=new CountDownLatch(1);var pool=Executors.newFixedThreadPool(2);
            try{
                var activation=pool.submit(()->tx(f,em->{var c=new JpaProvisioningStore(em).lockConnection(ProvisioningAdmissionTest.scope());c.state="ACTIVE";locked.countDown();await(release);return null;}));await(locked);
                var cleanup=pool.submit(()->tx(f,em->{em.find(ProvisioningConnectionEntity.class,"connection");attempted.countDown();return ProvisioningCleanupTest.cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(ProvisioningAdmissionTest.scope(),3_000_000,100);}));await(attempted);release.countDown();activation.get(15,TimeUnit.SECONDS);
                assertEquals(0,cleanup.get(15,TimeUnit.SECONDS).deleted());
                assertEquals(1L,tx(f,em->em.createQuery("select count(r) from ProvisionedResourceEntity r",Long.class).getSingleResult()).longValue());
            }finally{release.countDown();pool.shutdownNow();}
        }
    }
    @Test public void simultaneousSweepsNeverDeleteBeyondTheirBudgets() throws Exception {
        try(var f=database()){
            tx(f,em->{var c=em.find(ProvisioningConnectionEntity.class,"connection");c.state="DISABLED";c.stateChangedAt=1L;for(int i=0;i<5;i++)ProvisioningCleanupTest.resource(em,"r"+i);return null;});
            var start=new CountDownLatch(1);var pool=Executors.newFixedThreadPool(2);
            try{
                Callable<ProvisioningCleanup.Stats> clean=()->{await(start);return tx(f,em->ProvisioningCleanupTest.cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(ProvisioningAdmissionTest.scope(),3_000_000,2));};
                var a=pool.submit(clean);var b=pool.submit(clean);start.countDown();assertEquals(2,a.get(15,TimeUnit.SECONDS).deleted());assertEquals(2,b.get(15,TimeUnit.SECONDS).deleted());
                assertEquals(1L,tx(f,em->em.createQuery("select count(r) from ProvisionedResourceEntity r",Long.class).getSingleResult()).longValue());
            }finally{pool.shutdownNow();}
        }
    }
}
