package us.illimite.keycloak.scim.provisioning;

import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;
import static org.junit.Assert.*;
import us.illimite.keycloak.scim.management.*;

/** Real database transactions, deliberately overlapping admission and maintenance. */
public class ProvisioningAdmissionConcurrencyTest {
    static SessionFactory database(){
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver","hibernate.connection.url","jdbc:h2:mem:provRace"+System.nanoTime()+";DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000","hibernate.hbm2ddl.auto","create-drop")).build();
        var factory=new MetadataSources(registry).addAnnotatedClass(ProvisioningAdmissionTest.OrganizationRow.class).addAnnotatedClass(ProvisioningConnectionEntity.class).addAnnotatedClass(ProvisioningCredentialEntity.class).addAnnotatedClass(ProvisionedResourceEntity.class).buildMetadata().buildSessionFactory();
        tx(factory,em->{var org=new ProvisioningAdmissionTest.OrganizationRow();org.id="org";org.realmId="realm";em.persist(org);var c=new ProvisioningConnectionEntity();c.id="connection";c.realmId="realm";c.organizationId="org";c.clientBindingHash="binding";c.state="ACTIVE";em.persist(c);return null;});return factory;
    }
    static <T>T tx(SessionFactory f,java.util.function.Function<jakarta.persistence.EntityManager,T> work){try(var em=f.createEntityManager()){em.getTransaction().begin();try{T result=work.apply(em);em.getTransaction().commit();return result;}catch(RuntimeException|Error e){if(em.getTransaction().isActive())em.getTransaction().rollback();throw e;}}}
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
