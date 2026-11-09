package us.illimite.keycloak.scim.provisioning;

import jakarta.persistence.*;
import java.util.Map;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;
import static org.junit.Assert.*;

/** Exercises current SQL ownership checks including disabled native rows and provider reassignment. */
public class ProvisioningOwnershipTest {
    @Entity(name="ClientEntity") public static class Client { @Id public String id;public String realmId;public boolean enabled; }
    @Entity(name="IdentityProviderEntity") public static class Provider { @Id public String internalId;public String realmId;public boolean enabled; }
    @Entity(name="OrganizationIdentityProviderEntity") public static class Link { @Id public String identityProviderId;@ManyToOne public ProvisioningAdmissionTest.OrganizationRow organization; }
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
