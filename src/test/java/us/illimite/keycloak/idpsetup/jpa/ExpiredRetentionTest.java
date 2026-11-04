package us.illimite.keycloak.idpsetup.jpa;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.*;
import org.junit.Test;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import us.illimite.keycloak.idpsetup.security.DeploymentPolicy;

public class ExpiredRetentionTest {
    @Test public void sqlCleanupUsesIndependentExpiryBoundaryAndNeverDeletesActiveRows() {
        var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class","org.h2.Driver",
                "hibernate.connection.url","jdbc:h2:mem:retention-"+UUID.randomUUID(),
                "hibernate.hbm2ddl.auto","create-drop")).build();
        try (var factory = new MetadataSources(registry).addAnnotatedClass(IdentityProviderSetupLinkEntity.class).buildMetadata().buildSessionFactory();
                var em = factory.createEntityManager()) {
            em.getTransaction().begin();
            int now=20000000, day=86400;
            for (String state:List.of("EXPIRED","ACTIVE","DRAFT_CREATED","ACTIVATING","ACTIVATED","REVOKED","FAILED")) {
                for (int age:List.of(13,15,100)) {
                    var row=new IdentityProviderSetupLinkEntity();row.setId(state+age);row.setRealmId("realm");
                    row.setStatus(state);row.setExpiresAt(now-age*day);row.setCreatedAt(now-101*day);em.persist(row);
                }
            }
            em.flush();
            var jpa=(JpaConnectionProvider)Proxy.newProxyInstance(getClass().getClassLoader(),new Class[]{JpaConnectionProvider.class},(p,m,a)->m.getName().equals("getEntityManager")?em:null);
            var session=(KeycloakSession)Proxy.newProxyInstance(getClass().getClassLoader(),new Class[]{KeycloakSession.class},(p,m,a)->m.getName().equals("getProvider")?jpa:null);
            var repository=new SetupLinkRepository(session);
            assertEquals(14,new DeploymentPolicy(false).expiredRetentionDays());
            var expired=repository.getExpiredBefore("realm",now-14*day,1);
            assertEquals(1,expired.size());assertEquals("EXPIRED100",expired.get(0).getId());
            assertTrue(repository.removeExpired("EXPIRED100",now-14*day));
            assertFalse(repository.removeExpired("EXPIRED13",now-14*day));
            assertFalse(repository.removeExpired("ACTIVATED100",now-14*day));
            assertEquals(1,repository.getExpiredBefore("realm",now-14*day,1000).size());
            assertEquals(3,repository.removeTerminalBefore(now-90*day,500));
            em.clear();
            assertNotNull(em.find(IdentityProviderSetupLinkEntity.class,"EXPIRED15"));
            for(String state:List.of("ACTIVE","DRAFT_CREATED","ACTIVATING"))assertNotNull(em.find(IdentityProviderSetupLinkEntity.class,state+100));
            assertNull(em.find(IdentityProviderSetupLinkEntity.class,"ACTIVATED100"));
            assertEquals(3,repository.getExpiringBefore("realm",now-14*day,3).size());
            em.getTransaction().commit();
        } finally { StandardServiceRegistryBuilder.destroy(registry); }
    }
}
