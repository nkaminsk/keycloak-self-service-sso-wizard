package us.illimite.keycloak.scim.repositories.provisioning;

import static org.junit.Assert.*;

import jakarta.persistence.*;
import java.util.Map;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;

/** Exercises current SQL ownership checks including disabled native rows and provider reassignment. */
public class ProvisioningOwnershipTest {
    @Entity(name="ClientEntity") public static class Client { @Id public String id;public String realmId;public boolean enabled; }
    @Entity(name="IdentityProviderEntity") public static class Provider { @Id public String internalId;public String realmId;public String alias;public boolean enabled; }
    @Entity(name="OrganizationIdentityProviderEntity") public static class Link { @Id public String identityProviderId;@ManyToOne public ProvisioningAdmissionTest.OrganizationRow organization; }
    @Entity @Table(name="TEST_LOCAL_ACCOUNT") public static class Account { @Id public String id; }
    @Entity(name="FederatedIdentityEntity") @Table(name="TEST_BROKER_LINK")
    public static class BrokerLink {
        @Id public String id;
        public String realmId, identityProvider, userId;
        @ManyToOne public Account user;
    }

    @Test public void exclusiveBrokerSubjectUsesTheCurrentPersistedAliasAndSubject() {
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver",
                "hibernate.connection.url","jdbc:h2:mem:broker"+System.nanoTime(),"hibernate.hbm2ddl.auto","create-drop")).build();
        try(var factory=new MetadataSources(registry).addAnnotatedClass(Provider.class).addAnnotatedClass(Account.class)
                .addAnnotatedClass(BrokerLink.class).buildMetadata().buildSessionFactory();var em=factory.createEntityManager()) {
            em.getTransaction().begin();
            var account=new Account();account.id="account";em.persist(account);
            var provider=new Provider();provider.internalId="provider";provider.realmId="realm";provider.alias="northstar";em.persist(provider);
            var first=new BrokerLink();first.id="first";first.realmId="realm";first.identityProvider="northstar";
            first.user=account;first.userId="Subject-1";em.persist(first);em.flush();
            var scope=ProvisioningAdmissionTest.scope();
            assertTrue(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"account","provider","Subject-1"));
            assertFalse(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"account","provider","subject-1"));
            assertFalse(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"another-account","provider","Subject-1"));
            assertFalse(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"account","another-provider","Subject-1"));

            em.createQuery("update FederatedIdentityEntity set userId='Subject-2' where id='first'").executeUpdate();
            assertFalse(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"account","provider","Subject-1"));
            assertTrue(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"account","provider","Subject-2"));
            provider.alias="Northstar";em.flush();
            assertFalse(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"account","provider","Subject-2"));
            provider.alias="northstar";
            var other=new BrokerLink();other.id="other";other.realmId="realm";other.identityProvider="other-provider";
            other.user=account;other.userId="Subject-3";em.persist(other);em.flush();
            assertFalse(ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,"account","provider","Subject-2"));
            em.getTransaction().commit();
        } finally {StandardServiceRegistryBuilder.destroy(registry);}
    }
    @Test public void disabledNativeRowsRemainOwnedButDeletedOrReassignedBindingsFailClosed(){
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver","hibernate.connection.url","jdbc:h2:mem:ownership"+System.nanoTime(),"hibernate.hbm2ddl.auto","create-drop")).build();
        try(var f=new MetadataSources(registry).addAnnotatedClass(ProvisioningAdmissionTest.OrganizationRow.class).addAnnotatedClass(Client.class).addAnnotatedClass(Provider.class).addAnnotatedClass(Link.class).buildMetadata().buildSessionFactory();var em=f.createEntityManager()){
            em.getTransaction().begin();var org=new ProvisioningAdmissionTest.OrganizationRow();org.id="org";org.realmId="realm";org.enabled=false;em.persist(org);
            var client=new Client();client.id="client";client.realmId="realm";em.persist(client);var provider=new Provider();provider.internalId="provider";provider.realmId="realm";em.persist(provider);
            var link=new Link();link.identityProviderId="provider";link.organization=org;em.persist(link);em.flush();
            var connection=new ProvisioningConnectionEntity();connection.realmId="realm";connection.organizationId="org";connection.clientId="client";connection.targetProviderId="provider";
            assertTrue(ProvisioningOwnership.lockOrganization(em,ProvisioningAdmissionTest.scope()));assertTrue(ProvisioningOwnership.bindingPresent(em,connection));
            em.remove(client);em.flush();assertFalse(ProvisioningOwnership.bindingPresent(em,connection));connection.clientId=null;assertTrue(ProvisioningOwnership.bindingPresent(em,connection));
            em.remove(link);em.flush();assertFalse(ProvisioningOwnership.bindingPresent(em,connection));
            em.remove(provider);em.flush();assertFalse(ProvisioningOwnership.bindingPresent(em,connection));
            em.remove(org);em.flush();assertFalse(ProvisioningOwnership.lockOrganization(em,ProvisioningAdmissionTest.scope()));em.getTransaction().commit();
        }finally{StandardServiceRegistryBuilder.destroy(registry);}
    }
}
