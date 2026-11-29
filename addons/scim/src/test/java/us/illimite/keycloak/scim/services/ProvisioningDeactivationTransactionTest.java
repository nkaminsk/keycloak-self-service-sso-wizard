package us.illimite.keycloak.scim.services;

import static org.junit.Assert.*;

import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import jakarta.persistence.EntityManager;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.scim.config.ProvisioningPolicy;
import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningUserProfile;
import us.illimite.keycloak.scim.models.api.ConnectionView;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.repositories.management.JpaManagementStore;
import us.illimite.keycloak.scim.repositories.provisioning.JpaProvisioningStore;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningAdmissionConcurrencyTest;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningAdmissionTest;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningCleanup;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningOwnershipTest;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;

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
                var user = service.createUser(SCOPE, "user", new ProvisioningUserProfile("a", "a@example.com", null, null));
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
            transaction(factory, em -> disable(em, nativeUsers));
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

    @Test public void failedOwnershipCheckRetainsFenceAndCanResumeAfterReconciliation() {
        database(factory -> {
            var nativeUsers = new ProvisioningCoreTest.Native();
            String[] healthy = new String[1];
            transaction(factory, em -> {
                em.persist(connection());
                var service = new ProvisioningService(new JpaProvisioningStore(em), nativeUsers);
                var user = service.createUser(SCOPE, "user", new ProvisioningUserProfile("a", null, null, null));
                nativeUsers.users.get(user.nativeId()).groups.add("foreign-group");
                healthy[0] = service.createUser(SCOPE, "healthy", new ProvisioningUserProfile("b", null, null, null)).id();
            });
            transaction(factory, em -> disable(em, nativeUsers));
            assertRejectedDisable(factory, nativeUsers, "membership_conflict", 2);
            nativeUsers.users.values().iterator().next().groups.clear();
            transaction(factory, em -> disable(em, nativeUsers));
            transaction(factory, em -> {
                assertEquals("DISABLED", em.find(ProvisioningConnectionEntity.class, "connection").state);
                assertRetainedOwnership(em, 2, 0);
                assertFalse(em.find(ProvisionedResourceEntity.class, healthy[0]).active);
            });
            assertTrue(nativeUsers.users.values().stream().allMatch(user -> user.enabled && user.organizations.isEmpty()));
        });
    }

    @Test public void ownerCanFinishCreateOnlyDirectoryInSeparateBoundedTransactions() {
        database(factory -> {
            var nativeUsers = new ProvisioningCoreTest.Native();
            var owner = ManagementScope.owner("realm", "org", true);
            var directory = ProvisioningAdmissionConcurrencyTest.tx(factory, em -> {
                var provider = new ProvisioningOwnershipTest.Provider();
                provider.internalId = "provider"; provider.realmId = "realm"; provider.enabled = true; em.persist(provider);
                var org = new ProvisioningAdmissionTest.OrganizationRow();
                org.id = "org"; org.realmId = "realm"; em.persist(org);
                var manager = new ProvisioningConnectionManager(new JpaManagementStore(em));
                var draft = manager.create(new ManagementScope("realm", "org", "provider"), "org", null, false, Set.of("post:users"));
                manager.activate(owner, draft.id(), draft.version());
                return new ProvisioningScope("realm", "org", draft.id());
            });
            var clock = java.time.Clock.systemUTC();
            var token = ProvisioningAdmissionConcurrencyTest.tx(factory, em -> {
                var store = new JpaProvisioningStore(em);
                var service = new ProvisioningService(store, nativeUsers);
                for (int i = 0; i < 1001; i++)
                    service.createUser(directory, "user-" + i, new ProvisioningUserProfile("user-" + i, null, null, null));
                return new ProvisioningCredentialService(store, nativeUsers, clock)
                        .issue(directory, clock.instant().getEpochSecond() + 3600).secret();
            });
            transaction(factory, em -> disable(em, nativeUsers, directory.connectionId()));
            transaction(factory, em -> {
                var row = em.find(ProvisioningConnectionEntity.class, directory.connectionId());
                assertEquals("DISABLING", row.state);
                assertRetainedOwnership(em, 1001, 1001);
                assertTrue(em.createQuery("from ProvisioningCredentialEntity", ProvisioningCredentialEntity.class).getSingleResult().revoked);
                assertFalse(JpaManagementStore.reservations(em, "realm", "provider", null).getResultList().isEmpty());
                var store = new JpaProvisioningStore(em);
                assertThrows(ProvisioningException.class, () -> new ProvisioningCredentialService(store, nativeUsers, clock)
                        .authenticate("realm", token));
                assertThrows(ProvisioningException.class, () -> new ProvisioningService(store, nativeUsers).createUser(directory,
                        "late", new ProvisioningUserProfile("late", null, null, null)));
                var manager = new ProvisioningConnectionManager(new JpaManagementStore(em));
                assertEquals("provisioning_disabled", assertThrows(ManagementException.class,
                        () -> manager.activate(owner, directory.connectionId(), row.version)).code());
                assertEquals("version_conflict", assertThrows(ManagementException.class,
                        () -> manager.disable(owner, directory.connectionId(), row.version - 1)).code());
                assertEquals("provisioning_already_enabled", assertThrows(ManagementException.class,
                        () -> manager.create(new ManagementScope("realm", "org", "provider"), "org", null, false, Set.of("post:users"))).code());
                var sweep = new ProvisioningCleanup(em, ProvisioningPolicy.defaults(), ignored -> ProvisioningCleanup.Ownership.BROKEN_BINDING);
                assertEquals(0, sweep.clean(directory, clock.instant().getEpochSecond(), 100).recoveryRequired());
                assertEquals("DISABLING", row.state);
            });
            boolean finished = false;
            for (int step = 0; step < 100 && !finished; step++) {
                finished = ProvisioningAdmissionConcurrencyTest.tx(factory, em -> {
                    long before = active(em);
                    var row = em.find(ProvisioningConnectionEntity.class, directory.connectionId());
                    long priorVersion = row.version;
                    var result = disable(em, nativeUsers, directory.connectionId());
                    assertTrue(result.version() > priorVersion);
                    assertEquals(result.version(), row.version);
                    long after = active(em);
                    assertTrue("bounded forward progress", before > after && before - after <= 100);
                    assertEquals(after == 0 ? "DISABLED" : "DISABLING", result.state());
                    assertEquals(after == 0, JpaManagementStore.reservations(em, "realm", "provider", null).getResultList().isEmpty());
                    return after == 0;
                });
            }
            assertTrue(finished);
            transaction(factory, em -> assertRetainedOwnership(em, 1001, 0));
            assertTrue(nativeUsers.users.values().stream().allMatch(user -> user.enabled && user.organizations.isEmpty()));
        });
    }
    private static long active(EntityManager em) {
        return em.createQuery("select count(r) from ProvisionedResourceEntity r where r.active = true", Long.class).getSingleResult();
    }

    @Test public void ownerCanRetireDirectoryAfterNativeAccountAndGroupDeletion() {
        database(factory -> {
            var nativeUsers = new ProvisioningCoreTest.Native();
            transaction(factory, em -> {
                em.persist(connection());
                var service = new ProvisioningService(new JpaProvisioningStore(em), nativeUsers);
                var user = service.createUser(SCOPE, "alice", new ProvisioningUserProfile("alice", null, null, null));
                var group = service.createGroup(SCOPE, "staff", "Staff", Set.of(user.id()));
                nativeUsers.users.remove(user.nativeId());
                nativeUsers.groupNames.remove(group.nativeId());
            });
            transaction(factory, em -> disable(em, nativeUsers));
            transaction(factory, em -> disable(em, nativeUsers));
            transaction(factory, em -> {
                assertEquals("DISABLED", em.find(ProvisioningConnectionEntity.class, "connection").state);
                assertEquals(0L, active(em));
                assertTrue(nativeUsers.users.isEmpty()); assertTrue(nativeUsers.groupNames.isEmpty());
            });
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
            assertEquals("DISABLING", connection.state);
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

    private static ConnectionView disable(EntityManager em, ProvisioningCoreTest.Native nativeUsers) {
        return disable(em, nativeUsers, SCOPE.connectionId());
    }
    private static ConnectionView disable(EntityManager em, ProvisioningCoreTest.Native nativeUsers, String id) {
        var manager = new ProvisioningConnectionManager(new JpaManagementStore(em, scope ->
                new ProvisioningService(new JpaProvisioningStore(em), nativeUsers).deactivateConnectionAccess(scope)));
        return manager.disable(ManagementScope.owner("realm", "org", true), id,
                em.find(ProvisioningConnectionEntity.class, id).version);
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
                .addAnnotatedClass(ProvisioningOwnershipTest.Provider.class).addAnnotatedClass(ProvisioningAdmissionTest.OrganizationRow.class)
                .addAnnotatedClass(ProvisionedResourceEntity.class).addAnnotatedClass(ProvisioningCredentialEntity.class)
                .buildMetadata().buildSessionFactory()) { work.accept(factory); }
    }
}
