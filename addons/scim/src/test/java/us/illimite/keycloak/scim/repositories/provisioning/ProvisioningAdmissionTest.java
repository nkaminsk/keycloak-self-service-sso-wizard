package us.illimite.keycloak.scim.repositories.provisioning;

import static org.junit.Assert.*;

import java.time.*;
import java.util.*;
import org.junit.Test;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;
import us.illimite.keycloak.scim.services.ProvisioningCoreTest;

/** Real transactions expose quota bypasses and accidental predecessor revocation. */
public class ProvisioningAdmissionTest {
    @Test public void thirdUsableCredentialIsRejected() {
        database(em->{
            var service=service(em);service.issue(scope(),2000);service.issue(scope(),2000);
            assertEquals("provisioning_active_credential_limit",assertThrows(ProvisioningException.class,()->service.issue(scope(),2000)).getMessage());
            assertEquals(2L,em.createQuery("select count(c) from ProvisioningCredentialEntity c",Long.class).getSingleResult().longValue());
        });
    }
    @Test public void rotationAtActiveCapReplacesOnlyPredecessorAndRetainsHistory() {
        database(em->{
            var service=service(em);var first=service.issue(scope(),2000);var second=service.issue(scope(),2000);
            var replacement=service.rotate(scope(),first.id(),2000);
            assertEquals(scope(),service.authenticate("realm",replacement.secret()));
            assertEquals(scope(),service.authenticate("realm",second.secret()));
            assertThrows(ProvisioningException.class,()->service.authenticate("realm",first.secret()));
            assertEquals(3L,em.createQuery("select count(c) from ProvisioningCredentialEntity c",Long.class).getSingleResult().longValue());
        });
    }
    @Test public void retainedHistoryCapPreservesValidPredecessorOnFailedRotation() {
        database(em->{
            var service=service(em);var current=service.issue(scope(),2000);
            for(int i=1;i<20;i++)current=service.rotate(scope(),current.id(),2000);
            var old=current;
            assertEquals("provisioning_total_credential_limit",assertThrows(ProvisioningException.class,()->service.rotate(scope(),old.id(),2000)).getMessage());
            assertEquals(scope(),service.authenticate("realm",old.secret()));
            assertEquals(20L,em.createQuery("select count(c) from ProvisioningCredentialEntity c",Long.class).getSingleResult().longValue());
        });
    }
    @jakarta.persistence.Entity(name="OrganizationEntity") @jakarta.persistence.Table(name="TEST_ORG")
    public static class OrganizationRow { @jakarta.persistence.Id public String id; public String realmId; public boolean enabled=true; }
    @Test public void disabledConnectionStillOccupiesRetainedSlot() {
        database(em->{
            var manager=new us.illimite.keycloak.scim.services.ProvisioningConnectionManager(new us.illimite.keycloak.scim.repositories.management.JpaManagementStore(em));
            var owner=us.illimite.keycloak.scim.models.ManagementScope.owner("realm","org",true);
            for(int i=1;i<10;i++){var created=manager.create(owner,"org",null,false,true,false);manager.disable(owner,created.id(),0);}
            assertEquals("provisioning_connection_limit",assertThrows(us.illimite.keycloak.scim.errors.ManagementException.class,()->manager.create(owner,"org",null,false,true,false)).code());
        });
    }
    @Test public void disablingRetiresAllStaticCredentialsAndIsTerminal() {
        database(em -> {
            var first = service(em).issue(scope(), 2000);
            var second = service(em).issue(scope(), 2000);
            var rows = new us.illimite.keycloak.scim.repositories.management.JpaManagementStore(em);
            var manager = new us.illimite.keycloak.scim.services.ProvisioningConnectionManager(rows);
            var owner = us.illimite.keycloak.scim.models.ManagementScope.owner("realm", "org", true);
            var current = manager.get(owner, "connection");
            var disabled = manager.disable(owner, current.id(), current.version());

            for (var credential : List.of(first, second)) {
                var row = em.find(ProvisioningCredentialEntity.class, credential.id());
                em.refresh(row);
                assertTrue(row.revoked);
                assertNotNull(row.revokedAt);
            }
            assertThrows(ProvisioningException.class, () -> service(em).authenticate("realm", first.secret()));
            assertEquals("provisioning_disabled", assertThrows(
                    us.illimite.keycloak.scim.errors.ManagementException.class,
                    () -> manager.activate(owner, disabled.id(), disabled.version())).code());
        });
    }
    static ProvisioningScope scope(){return new ProvisioningScope("realm","org","connection");}
    static ProvisioningCredentialService service(jakarta.persistence.EntityManager em){return new ProvisioningCredentialService(new JpaProvisioningStore(em),ProvisioningCoreTest.nativeFixture(),Clock.fixed(Instant.ofEpochSecond(1000),ZoneOffset.UTC));}
    static void database(java.util.function.Consumer<jakarta.persistence.EntityManager> work){
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver","hibernate.connection.url","jdbc:h2:mem:admission"+System.nanoTime(),"hibernate.hbm2ddl.auto","create-drop")).build();
        try(var factory=new MetadataSources(registry).addAnnotatedClass(OrganizationRow.class).addAnnotatedClass(ProvisioningConnectionEntity.class).addAnnotatedClass(ProvisioningCredentialEntity.class).addAnnotatedClass(ProvisionedResourceEntity.class).buildMetadata().buildSessionFactory();var em=factory.createEntityManager()){
            em.getTransaction().begin();var org=new OrganizationRow();org.id="org";org.realmId="realm";em.persist(org);var c=new ProvisioningConnectionEntity();c.id="connection";c.realmId="realm";c.organizationId="org";c.clientBindingHash="binding";c.state="ACTIVE";em.persist(c);em.flush();work.accept(em);em.getTransaction().commit();
        }finally{StandardServiceRegistryBuilder.destroy(registry);}
    }
}
