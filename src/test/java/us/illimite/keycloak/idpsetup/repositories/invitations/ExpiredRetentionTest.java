package us.illimite.keycloak.idpsetup.repositories.invitations;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.*;
import org.junit.Test;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;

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
            var expired=repository.dueLinks(SetupLinkRepository.DueWork.PURGE_EXPIRED,now-14*day,null,1);
            assertEquals(1,expired.size());assertEquals("EXPIRED100",expired.get(0).id());
            assertTrue(repository.removeExpired("EXPIRED100",now-14*day));
            assertFalse(repository.removeExpired("EXPIRED13",now-14*day));
            assertFalse(repository.removeExpired("ACTIVATED100",now-14*day));
            assertEquals(1,repository.dueLinks(SetupLinkRepository.DueWork.PURGE_EXPIRED,now-14*day,null,100).size());
            assertEquals(3,repository.removeTerminalBefore(now-90*day,500));
            em.clear();
            assertNotNull(em.find(IdentityProviderSetupLinkEntity.class,"EXPIRED15"));
            for(String state:List.of("ACTIVE","DRAFT_CREATED","ACTIVATING"))assertNotNull(em.find(IdentityProviderSetupLinkEntity.class,state+100));
            assertNull(em.find(IdentityProviderSetupLinkEntity.class,"ACTIVATED100"));
            assertEquals(3,repository.dueLinks(SetupLinkRepository.DueWork.EXPIRE,now-14*day,null,3).size());
            // Simulate a sweep removing a page while the oldest record remains ineligible for cleanup.
            // The second page still starts after the last selected row even when timestamps tie.
            for (int i=0;i<205;i++) {
                var row=new IdentityProviderSetupLinkEntity();
                row.setId("due-" + String.format("%03d",i)); row.setRealmId("realm-"+(i%3));
                row.setStatus("ACTIVATING"); row.setActivatingAt(100); em.persist(row);
            }
            em.flush();
            var seen=new LinkedHashSet<String>();
            SetupLinkRepository.DueLink after=null;
            for (int expected:List.of(100,100,5)) {
                var page=repository.dueLinks(SetupLinkRepository.DueWork.RECONCILE,101,after,100);
                assertEquals(expected,page.size());
                assertTrue(page.stream().allMatch(link -> seen.add(link.id())));
                after=page.get(page.size()-1);
                var finished=em.find(IdentityProviderSetupLinkEntity.class,after.id());
                finished.setStatus("ACTIVATED");
                em.flush();
            }
            assertEquals(205,seen.size());
            assertTrue(repository.dueLinks(SetupLinkRepository.DueWork.RECONCILE,100,null,100).isEmpty());
            em.getTransaction().commit();
        } finally { StandardServiceRegistryBuilder.destroy(registry); }
    }
}
