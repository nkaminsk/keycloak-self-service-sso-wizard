package us.illimite.keycloak.scim.provisioning;

import static org.junit.Assert.*;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import jakarta.persistence.EntityManager;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;
import us.illimite.keycloak.scim.management.*;

/** Retained access-only disable guarantees against the actual provisioning JPA contribution. */
public class ProvisioningDeactivationTransactionTest {
    private static final ProvisioningScope SCOPE = new ProvisioningScope("realm", "org", "connection");

    @Test public void disablePersistsScopedAccessRemovalAndPreservesSharedPrivilegedAccount() {
        database(factory -> {
            var nativeUsers = new ProvisioningCoreTest.Native();
            String[] resource = new String[1];
            transaction(factory, em -> {
                var connection = connection(); em.persist(connection);
                var service = new ProvisioningService(new JpaProvisioningStore(em), nativeUsers);
                var user = service.createUser(SCOPE, "user", new ProvisioningService.UserProfile("a", "a@example.com", null, null));
                service.createGroup(SCOPE, "staff", "staff", Set.of(user.id()));
                var nativeUser = nativeUsers.users.get(user.nativeId());
                nativeUser.organizations.add("foreign"); nativeUser.privileged = true;
                em.find(ProvisionedResourceEntity.class, user.id()).connectorCreated = false;
                resource[0] = user.id();
            });
            transaction(factory, em -> {
                var rows = new JpaManagementStore(em, scope -> new ProvisioningService(new JpaProvisioningStore(em), nativeUsers)
                        .deactivateConnectionAccess(scope));
                assertEquals(1, rows.list(ManagementScope.owner("realm", "org", true), 0, 50).size());
                assertTrue(rows.list(ManagementScope.owner("realm", "foreign", true), 0, 50).isEmpty());
                var manager = new ProvisioningConnectionManager(rows);
                var row = em.find(ProvisioningConnectionEntity.class, "connection");
                manager.disable(ManagementScope.owner("realm", "org", true), "connection", row.version);
            });
            var nativeUser = nativeUsers.users.values().iterator().next();
            assertTrue(nativeUser.enabled); assertTrue(nativeUser.privileged);
            assertEquals(Set.of("foreign"), nativeUser.organizations); assertTrue(nativeUser.groups.isEmpty());
            assertEquals(1, nativeUsers.users.size());
            transaction(factory, em -> {
                assertEquals("DISABLED", em.find(ProvisioningConnectionEntity.class, "connection").state);
                var binding = em.find(ProvisionedResourceEntity.class, resource[0]);
                assertFalse(binding.active); assertEquals(1, binding.version);
            });
        });
    }

    @Test public void failedOwnershipPreflightRetainsStateAndAllowsUnconflictedScopedDeprovisioning() {
        database(factory -> {
            var nativeUsers = new ProvisioningCoreTest.Native();
            String[] healthy = new String[1];
            transaction(factory, em -> {
                em.persist(connection());
                var service = new ProvisioningService(new JpaProvisioningStore(em), nativeUsers);
                var user = service.createUser(SCOPE, "user", new ProvisioningService.UserProfile("a", null, null, null));
                nativeUsers.users.get(user.nativeId()).groups.add("foreign-group");
                healthy[0] = service.createUser(SCOPE, "healthy", new ProvisioningService.UserProfile("b", null, null, null)).id();
            });
            assertRejectedDisable(factory, nativeUsers, "membership_conflict", 2);
            assertEquals(Set.of("foreign-group"), nativeUsers.users.values().iterator().next().groups);
            transaction(factory, em -> {
                var resource = em.find(ProvisionedResourceEntity.class, healthy[0]);
                new ProvisioningService(new JpaProvisioningStore(em), nativeUsers)
                        .setActive(SCOPE, resource.id, false, resource.version);
            });
            transaction(factory, em -> {
                assertRetainedOwnership(em, 2, 1);
                assertEquals("ACTIVE", em.find(ProvisioningConnectionEntity.class, "connection").state);
                assertFalse(em.find(ProvisionedResourceEntity.class, healthy[0]).active);
            });
            assertEquals(Set.of("org"), nativeUsers.users.values().iterator().next().organizations);
            assertEquals(Set.of("foreign-group"), nativeUsers.users.values().iterator().next().groups);
            assertEquals(1, nativeUsers.users.values().stream().filter(user -> user.organizations.isEmpty()).count());
            assertTrue(nativeUsers.users.values().stream().allMatch(user -> user.enabled));
            assertEquals(2, nativeUsers.users.size());
        });
    }

    @Test public void oversizedDisableRetainsStateAndCanRetryAfterCommittedScopedDeprovisioning() {
        database(factory -> {
            var nativeUsers = new ProvisioningCoreTest.Native();
            String[] first = new String[1];
            transaction(factory, em -> {
                em.persist(connection());
                var service = new ProvisioningService(new JpaProvisioningStore(em), nativeUsers);
                for (int i = 0; i < 1001; i++) {
                    var user = service.createUser(SCOPE, "user-" + i,
                            new ProvisioningService.UserProfile("user-" + i, null, null, null));
                    if (i == 0) first[0] = user.id();
                }
            });
            assertRejectedDisable(factory, nativeUsers, "deactivation_work_limit", 1001);
            assertTrue(nativeUsers.users.values().stream().allMatch(user -> user.groups.isEmpty()));
            transaction(factory, em -> {
                var resource = em.find(ProvisionedResourceEntity.class, first[0]);
                new ProvisioningService(new JpaProvisioningStore(em), nativeUsers)
                        .setActive(SCOPE, resource.id, false, resource.version);
            });
            transaction(factory, em -> {
                assertEquals("ACTIVE", em.find(ProvisioningConnectionEntity.class, "connection").state);
                assertRetainedOwnership(em, 1001, 1000);
                var resource = em.find(ProvisionedResourceEntity.class, first[0]);
                assertFalse(resource.active);
                assertEquals(Set.of(), nativeUsers.users.get(resource.nativeId).organizations);
            });
            assertEquals(1000, nativeUsers.users.values().stream().filter(user -> user.organizations.equals(Set.of("org"))).count());
            transaction(factory, em -> disable(em, nativeUsers));
            transaction(factory, em -> {
                assertEquals("DISABLED", em.find(ProvisioningConnectionEntity.class, "connection").state);
                assertRetainedOwnership(em, 1001, 0);
            });
            assertEquals(1001, nativeUsers.users.size());
            assertTrue(nativeUsers.users.values().stream().allMatch(user -> user.enabled && user.organizations.isEmpty() && user.groups.isEmpty()));
        });
    }

    private static void assertRejectedDisable(SessionFactory factory, ProvisioningCoreTest.Native nativeUsers,
                                              String errorCode, int resources) {
        long[] before = new long[2];
        transaction(factory, em -> {
            var connection = em.find(ProvisioningConnectionEntity.class, "connection");
            before[0] = connection.version;
            before[1] = connection.stateChangedAt;
        });
        assertEquals(errorCode, assertThrows(ProvisioningException.class,
                () -> transaction(factory, em -> disable(em, nativeUsers))).getMessage());
        transaction(factory, em -> {
            var connection = em.find(ProvisioningConnectionEntity.class, "connection");
            assertEquals("ACTIVE", connection.state);
            assertEquals(before[0], connection.version);
            assertEquals(Long.valueOf(before[1]), connection.stateChangedAt);
            assertRetainedOwnership(em, resources, resources);
            assertTrue(em.createQuery("from ProvisionedResourceEntity", ProvisionedResourceEntity.class)
                    .getResultList().stream().allMatch(row -> row.version == 0 && !row.deleted));
        });
        // Native access lives outside the JPA transaction: rollback cannot conceal partial mutation.
        assertEquals(resources, nativeUsers.users.size());
        assertTrue(nativeUsers.users.values().stream().allMatch(user -> user.enabled && user.organizations.equals(Set.of("org"))));
    }

    private static void assertRetainedOwnership(EntityManager em, long resources, long active) {
        assertEquals(Long.valueOf(1), em.createQuery("select count(c) from ProvisioningConnectionEntity c", Long.class).getSingleResult());
        assertEquals(Long.valueOf(resources), em.createQuery("select count(r) from ProvisionedResourceEntity r", Long.class).getSingleResult());
        assertEquals(Long.valueOf(active), em.createQuery("select count(r) from ProvisionedResourceEntity r where r.active = true", Long.class).getSingleResult());
        assertEquals(Long.valueOf(resources), em.createQuery("select count(r) from ProvisionedResourceEntity r where r.connectorCreated = true and r.membershipOwned = true", Long.class).getSingleResult());
    }

    private static void disable(EntityManager em, ProvisioningCoreTest.Native nativeUsers) {
        var manager = new ProvisioningConnectionManager(new JpaManagementStore(em, scope ->
                new ProvisioningService(new JpaProvisioningStore(em), nativeUsers).deactivateConnectionAccess(scope)));
        manager.disable(ManagementScope.owner("realm", "org", true), "connection",
                em.find(ProvisioningConnectionEntity.class, "connection").version);
    }

    private static ProvisioningConnectionEntity connection() {
        var row = new ProvisioningConnectionEntity(); row.id = "connection"; row.realmId = "realm";
        row.organizationId = "org"; row.state = "ACTIVE"; row.stateChangedAt = 100L; row.clientBindingHash = "hash"; return row;
    }
    private static void transaction(SessionFactory factory, Consumer<EntityManager> work) {
        try (var em = factory.createEntityManager()) {
            em.getTransaction().begin();
            try { work.accept(em); em.getTransaction().commit(); }
            catch (RuntimeException | AssertionError error) { em.getTransaction().rollback(); throw error; }
        }
    }
    private static void database(Consumer<SessionFactory> work) {
        var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver",
                "hibernate.connection.url", "jdbc:h2:mem:provisioningDisable" + System.nanoTime(),
                "hibernate.hbm2ddl.auto", "create-drop")).build();
        try (var factory = new MetadataSources(registry).addAnnotatedClass(ProvisioningConnectionEntity.class)
                .addAnnotatedClass(ProvisionedResourceEntity.class).addAnnotatedClass(ProvisioningCredentialEntity.class)
                .buildMetadata().buildSessionFactory()) { work.accept(factory); }
    }
}
