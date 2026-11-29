package us.illimite.keycloak.idpsetup.repositories.workspace;

import static org.junit.Assert.*;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.workspace.WorkspaceModels;

public class WorkspaceRepositoryTest {
    @Test
    public void aWaitingInvitationClaimReadsTheCommittedSessionInsteadOfAStaleVersion() throws Exception {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.link("waiting", "a", Set.of(), "ACTIVE", 100, 10_000);
            String hash = us.illimite.keycloak.idpsetup.security.TokenHasher.capability("waiting");
            db.em.find(IdentityProviderSetupLinkEntity.class, "waiting").setTokenHash(hash); db.flush();
            db.em.getTransaction().commit(); db.em.getTransaction().begin();
            var first = new us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository(feedbackSession(db));
            var locked = first.lockByTokenHash("a", hash);
            var started = new java.util.concurrent.CountDownLatch(1);
            var executor = java.util.concurrent.Executors.newSingleThreadExecutor();
            try {
                var waiting = executor.submit(() -> {
                    try (var other = db.factory.createEntityManager()) {
                        other.getTransaction().begin();
                        var jpa = proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class, (p,m,a) -> other);
                        var session = proxy(org.keycloak.models.KeycloakSession.class, (p,m,a) -> jpa);
                        var second = new us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository(session);
                        started.countDown();
                        var result = second.lockByTokenHash("a", hash);
                        other.getTransaction().rollback();
                        return result.getSessionTokenHash();
                    }
                });
                assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS));
                assertThrows(java.util.concurrent.TimeoutException.class, () -> waiting.get(100, java.util.concurrent.TimeUnit.MILLISECONDS));
                locked.setSessionTokenHash("committed-winner"); first.update(locked);
                db.em.getTransaction().commit();
                assertEquals("committed-winner", waiting.get(5, java.util.concurrent.TimeUnit.SECONDS));
            } finally { executor.shutdownNow(); }
        }
    }

    @Test
    public void startingASessionRetainsTheInvitationHashButDoesNotPermitAnActiveSecondClaim() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.link("invitation", "a", Set.of(), "ACTIVE", 100, 10_000);
            String hash = us.illimite.keycloak.idpsetup.security.TokenHasher.capability("A".repeat(43));
            db.em.find(IdentityProviderSetupLinkEntity.class, "invitation").setTokenHash(hash); db.flush();
            var store = new us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository(feedbackSession(db));
            var first = store.exchangeCapability("a", hash, "session-one", "csrf-one", 101, 1_901);
            assertNotNull(first);
            assertNotNull(store.getByTokenHash("a", hash));
            assertNull(store.exchangeCapability("a", hash, "session-two", "csrf-two", 102, 1_902));
            assertEquals("session-one", store.getById("invitation").getSessionTokenHash());
            assertNull(store.getByTokenHash("other-realm", hash));
        }
    }

    @Test
    public void terminalUpdatesAndBulkTransitionsRemoveReusableInvitationHashes() {
        try (var db = new Database()) {
            db.realm("a", "alpha");
            var store = new us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository(feedbackSession(db));
            for (String mode : List.of("normal", "transition", "activation")) {
                db.link(mode, "a", Set.of(), "ACTIVE", 100, 10_000);
                String hash = us.illimite.keycloak.idpsetup.security.TokenHasher.capability(mode);
                db.em.find(IdentityProviderSetupLinkEntity.class, mode).setTokenHash(hash); db.flush();
                if (mode.equals("normal")) {
                    var link = store.getById(mode);
                    link.setStatus(us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.REVOKED); store.update(link);
                } else if (mode.equals("transition")) {
                    assertTrue(store.tryTransition(mode, us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.ACTIVE,
                            us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.FAILED));
                } else {
                    assertTrue(store.tryTransition(mode, us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.ACTIVE,
                            us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.ACTIVATING));
                    assertTrue(store.tryCompleteActivation(mode, "{}", 101));
                }
                assertNull(store.getByTokenHash("a", hash));
            }
        }
    }

    @Test
    public void aRealFailedProbeBecomesScopedFailedActivityAndNeedsAttention() throws Exception {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.organization("acme", "Acme", "a"); db.organization("europe", "Acme Europe", "a");
            db.link("probe", "a", Set.of("acme", "europe"), "TEST_STARTED", 100, Integer.MAX_VALUE);
            var entity = db.em.find(IdentityProviderSetupLinkEntity.class, "probe");
            entity.setDraftRevision(1); entity.setProbeGeneration("generation"); entity.setPendingProviderInternalId("provider");
            entity.setTestConfigurationDigest("a".repeat(64)); entity.setRequireTwoSuccessfulTests(true); db.flush();
            var session = feedbackSession(db);
            var store = new us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository(session);
            var link = store.getById("probe");
            var scope = new us.illimite.keycloak.idpsetup.models.probes.ProbeScope("a", "probe", 1, "generation", "provider", "a".repeat(64));
            var probes = new us.illimite.keycloak.idpsetup.repositories.probes.ProbeStore(session);
            var feedback = new us.illimite.keycloak.idpsetup.services.probes.ProbeActivityRecorder(session);
            var first = probes.recordScoped(scope, 1, "oidc", null,
                    new us.illimite.keycloak.idpsetup.models.probes.ProbePayload("subject-one", "one@example.com", null, true, false), true);
            feedback.record(link, scope, first);
            var access = new WorkspaceModels.Scope(Set.of("a"));
            assertEquals(0, db.repository.activity(access, null, null, "FAILED", "probe", 0, 20).total());
            assertEquals("TEST_STARTED", store.getById("probe").getStatus().name());
            var second = probes.recordScoped(scope, 2, "oidc", null,
                    new us.illimite.keycloak.idpsetup.models.probes.ProbePayload("subject-two", "two@example.com", null, true, false), true);
            feedback.record(link, scope, second);
            var failures = db.repository.activity(access, null, null, "FAILED", "probe", 0, 20);
            assertEquals(2, failures.total()); assertEquals("TEST_FAILED", failures.items().get(0).eventType());
            assertEquals("different_user", failures.items().get(0).errorCategory());
            assertEquals("alpha", failures.items().get(0).realm().name());
            assertEquals(2, failures.items().get(0).linkOrganizations().size());
            assertEquals("probe", db.repository.links(access, null, null, false, "ATTENTION", 0, 20, 500).items().get(0).link().getId());
            assertTrue(db.repository.activityDetail(access, failures.items().get(0).id()).deliveryCorrelationAvailable());
            String json = org.keycloak.util.JsonSerialization.writeValueAsString(failures);
            assertFalse(json.contains("subject-one")); assertFalse(json.contains("two@example.com"));
            assertTrue(store.tryRotateProbeGeneration("probe", 1, "generation", "fresh-generation", "provider", "a".repeat(64)));
            feedback.record(link, scope, second);
            assertEquals(2, db.repository.activity(access, null, null, "FAILED", "probe", 0, 20).total());
            assertEquals(0, db.repository.links(access, null, null, false, "ATTENTION", 0, 20, 500).total());
        }
    }

    @Test
    public void legacyFailedAuditTypesAreNeverDisplayedAsSucceeded() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.audit("legacy", "a", null, null, "FAILED", "SUCCESS", 100); db.flush();
            var access = new WorkspaceModels.Scope(Set.of("a"));
            assertEquals("FAILED", db.repository.activity(access, null, null, "FAILED", null, 0, 20).items().get(0).outcome());
            assertEquals(0, db.repository.activity(access, null, null, "SUCCESS", null, 0, 20).total());
        }
    }
    @Test
    public void theExistingOwnerOrganizationPickerAlsoUsesDatabasePaging() {
        try (var db = new Database()) {
            db.realm("a", "alpha");
            for (int i = 0; i < 60; i++) db.organization("org-" + i, String.format("Customer %02d", i), "a");
            db.flush();
            var realm = proxy(org.keycloak.models.RealmModel.class, (p,m,a) -> switch (m.getName()) {
                case "getId" -> "a";
                case "isOrganizationsEnabled" -> true;
                default -> null;
            });
            var context = proxy(org.keycloak.models.KeycloakContext.class, (p,m,a) -> realm);
            var jpa = proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class, (p,m,a) -> db.em);
            var organizations = proxy(org.keycloak.organization.OrganizationProvider.class, (p,m,a) -> {
                if ("getAllStream".equals(m.getName())) throw new AssertionError("Owner browsing must not open the whole directory");
                if ("getById".equals(m.getName())) return proxy(org.keycloak.models.OrganizationModel.class, (p2,m2,a2) -> switch (m2.getName()) {
                    case "getId" -> a[0];
                    case "getName", "getAlias" -> "Customer " + String.format("%02d", Integer.parseInt(((String) a[0]).substring(4)));
                    case "getDomains" -> java.util.stream.Stream.empty();
                    default -> null;
                });
                return null;
            });
            var session = proxy(org.keycloak.models.KeycloakSession.class, (p,m,a) -> switch (m.getName()) {
                case "getContext" -> context;
                case "getProvider" -> a[0] == org.keycloak.connections.jpa.JpaConnectionProvider.class ? jpa : organizations;
                default -> null;
            });
            var service = new us.illimite.keycloak.idpsetup.services.invitations.IdentityProviderSetupService(session);
            var items = service.listOrganizations(new us.illimite.keycloak.idpsetup.security.SetupLinkActor("issuer", true, org -> false),
                    "Customer", 40, 20);
            assertEquals(20, items.size()); assertEquals("Customer 40", items.get(0).name());
            var owner = new us.illimite.keycloak.idpsetup.security.SetupLinkActor("owner", true, org -> false);
            assertTrue(service.listOrganizations(owner, "Customer", 0, 0).isEmpty());
        }
    }

    @Test
    public void reusedProviderIdsCannotExposeRetainedForeignDirectories() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.connection("reused", "a", "customer", "oidc", true, Map.of());
            db.connection("other", "a", "other", "saml", true, Map.of());
            db.provisioning("foreign", "b", "reused", "ACTIVE", 9999);
            db.credential("foreign-token", "foreign", 9999, false);
            db.provisioning("historical", "a", "reused", "DISABLED", 100);
            db.provisioning("latest", "a", "reused", "DISABLED", 101);
            db.em.createNativeQuery("insert into IDP_PROVISION_CONNECTION (ID,REALM_ID,ORG_ID,CLIENT_BINDING_HASH,"
                    + "SCOPES,STATE,TARGET_IDP_ID,EXTERNAL_IS_SUBJECT,STATE_CHANGED_AT,CHECKED_AT,VERSION)"
                    + " select concat('old-',x),'a','org',concat('old-binding-',x),'get:users','DISABLED','reused',false,1,0,0"
                    + " from system_range(1,10001)").executeUpdate();
            db.provisioning("also-old", "a", "other", "DISABLED", 9999);
            db.provisioning("current", "a", "other", "ACTIVE", 99);
            db.credential("local-token", "latest", 200, false);
            db.flush();
            var page = db.provisioningRepository().connections(new WorkspaceModels.Scope(Set.of("a")), "a", null, false, null, 0, 20);
            assertEquals("latest", page.items().get(0).connection().provisioningConnectionId());
            assertEquals(Long.valueOf(200), page.items().get(0).connection().provisioningTokenExpiresAt());
            assertEquals("current", page.items().get(1).connection().provisioningConnectionId());
        }
    }

    @Test
    public void eventEnrichmentNeverLoadsAnotherRealmsLink() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.link("foreign-link", "b", Set.of(), "ACTIVE", 100, 1000);
            db.audit("audit", "a", null, "foreign-link", "LINK_ISSUED", "SUCCESS", 100);
            db.flush(); db.factory.getStatistics().clear();
            var event = db.repository.activity(new WorkspaceModels.Scope(Set.of("a")), null, null, null, null, 0, 20).items().get(0);
            assertNull(event.connectionAlias()); assertNull(event.linkOrganizations());
            assertEquals("Only the authorized audit entity is loaded", 1, db.factory.getStatistics().getEntityLoadCount());
        }
    }
    @Test
    public void oneLinkPageDoesNotFetchEveryOrganizationCollectionSeparately() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.organization("org-a", "Customer", "a");
            for (int i = 0; i < 25; i++) db.link("link-" + i, "a", Set.of("org-a"), "ACTIVE", i, 1000);
            db.flush(); db.factory.getStatistics().clear();
            assertEquals(20, db.repository.links(new WorkspaceModels.Scope(null), null, null, false, "OPEN", 0, 20, 500).items().size());
            assertTrue("A page's scope collections should load in one batch", db.factory.getStatistics().getCollectionFetchCount() <= 1);
        }
    }
    @Test
    public void linksAreAuthorizedAndFilteredBeforeStablePagination() throws Exception {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.organization("org-a", "Customer", "a"); db.organization("org-b", "Customer", "b");
            db.link("link-a", "a", Set.of("org-a"), "ACTIVE", 100, 1000);
            db.link("link-b", "b", Set.of("org-b"), "DRAFT_CREATED", 100, 1000);
            db.link("link-old", "a", Set.of(), "ACTIVE", 99, 499);
            db.link("link-done", "a", Set.of(), "ACTIVATED", 98, 1000);
            db.flush();
            var scope = new WorkspaceModels.Scope(Set.of("a"));
            var page = db.repository.links(scope, null, null, false, "OPEN", 0, 1, 500);
            assertEquals(1, page.total());
            assertEquals("link-a", page.items().get(0).link().getId());
            assertEquals("alpha", page.items().get(0).realm().name());
            assertEquals("Customer", page.items().get(0).organizations().get(0).name());
            assertEquals(0, db.repository.links(scope, "b", null, false, "ALL", 0, 20, 500).total());
            assertEquals(0, db.repository.links(scope, null, "org-b", false, "ALL", 0, 20, 500).total());
            var all = new WorkspaceModels.Scope(null);
            assertEquals("link-b", db.repository.links(all, null, null, false, "OPEN", 0, 1, 500).items().get(0).link().getId());
            assertEquals("link-a", db.repository.links(all, null, null, false, "OPEN", 1, 1, 500).items().get(0).link().getId());
            assertEquals(2, db.repository.links(scope, null, null, true, "ALL", 0, 20, 500).total());
            String json = org.keycloak.util.JsonSerialization.writeValueAsString(page);
            assertFalse(json.contains("private-capability"));
            assertFalse(json.contains("private-profile"));
        }
    }

    @Test
    public void directoriesSearchIdsNamesAndLiteralWildcardsInSqlAtScale() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            for (int i = 0; i < 1200; i++) db.realm("realm-" + i, String.format("tenant-%04d", i));
            for (int i = 0; i < 3000; i++) db.organization("org-" + i, String.format("Customer %04d", i), "a");
            db.organization("special", "100% Trusted", "a"); db.organization("foreign", "100% Trusted", "b");
            db.organization("ordinary", "100x Trusted", "a"); db.flush();
            var allowed = new WorkspaceModels.Scope(Set.of("a"));
            assertEquals(List.of("special"), db.repository.organizations(allowed, null, "%", 0, 20).items().stream().map(WorkspaceModels.Organization::id).toList());
            assertEquals("alpha", db.repository.organizations(allowed, null, "SPECIAL", 0, 20).items().get(0).realm().name());
            assertEquals(0, db.repository.organizations(allowed, "b", "Trusted", 0, 20).total());
            db.factory.getStatistics().clear();
            var realms = db.repository.realms(new WorkspaceModels.Scope(null), "tenant", 1000, 20);
            assertEquals(1200, realms.total()); assertEquals(20, realms.items().size());
            assertEquals("tenant-1000", realms.items().get(0).name());
            long readRows = java.util.Arrays.stream(db.factory.getStatistics().getQueries())
                    .mapToLong(query -> db.factory.getStatistics().getQueryStatistics(query).getExecutionRowCount()).sum();
            assertTrue("Only a page and its count should be read, got " + readRows, readRows <= 21);
            db.factory.getStatistics().clear();
            var orgs = db.repository.organizations(allowed, "a", "Customer", 2000, 20);
            assertEquals(3000, orgs.total()); assertEquals(20, orgs.items().size());
            assertEquals("Customer 2000", orgs.items().get(0).name());
            readRows = java.util.Arrays.stream(db.factory.getStatistics().getQueries())
                    .mapToLong(query -> db.factory.getStatistics().getQueryStatistics(query).getExecutionRowCount()).sum();
            assertTrue("Organization search must not materialize the directory", readRows <= 21);
        }
    }

    @Test
    public void activityPreservesEventScopeSharedLinkScopeAndExactDeliveryIds() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.organization("org-a", "Acme", "a"); db.organization("org-eu", "Acme Europe", "a");
            db.link("shared", "a", Set.of("org-a", "org-eu"), "TEST_STARTED", 100, 1000);
            db.audit("audit-z", "a", "org-eu", "shared", "TEST_FAILED", "FAILED", 200);
            db.audit("audit-y", "a", "org-a", "shared", "TEST_SUCCEEDED", "SUCCESS", 200);
            db.audit("audit-old", "a", "removed-org", null, "LINK_ISSUED", "SUCCESS", 100);
            db.audit("foreign", "b", null, null, "TEST_FAILED", "FAILED", 300);
            var event = new IntegrationEventEntity(); event.id = "audit-z"; event.realmId = "a";
            event.organizationId = "org-eu"; event.resourceId = "shared"; event.category = "SETUP"; event.status = "FAILED";
            db.em.persist(event);
            var delivery = new WebhookDeliveryEntity(); delivery.id = "delivery"; delivery.eventId = "audit-z";
            delivery.realmId = "a"; delivery.organizationId = "org-eu"; delivery.webhookId = "notification";
            delivery.state = "DELIVERED"; delivery.attempts = 2; delivery.lastHttpStatus = 204; db.em.persist(delivery);
            var target = new us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity();
            target.id = "notification"; target.realmId = "a";
            target.targetUrl = "https://hooks.example.com/customer/sso"; target.approvedOrigin = "https://hooks.example.com";
            target.keyCiphertext = "never-expose-signing-key"; db.em.persist(target);
            var foreignTarget = new us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity();
            foreignTarget.id = "foreign-notification"; foreignTarget.realmId = "b";
            foreignTarget.targetUrl = "https://foreign.example.com/private"; foreignTarget.approvedOrigin = "https://foreign.example.com";
            foreignTarget.keyCiphertext = "foreign-signing-key"; db.em.persist(foreignTarget);
            var orphan = new WebhookDeliveryEntity(); orphan.id = "orphan-delivery"; orphan.eventId = "audit-z";
            orphan.realmId = "a"; orphan.webhookId = foreignTarget.id; orphan.state = "DEAD"; db.em.persist(orphan);
            db.flush();
            var scope = new WorkspaceModels.Scope(Set.of("a"));
            var page = db.repository.activity(scope, null, null, null, null, 0, 1);
            assertEquals(3, page.total()); assertEquals("audit-z", page.items().get(0).id());
            assertEquals("Acme Europe", page.items().get(0).organization().name());
            assertEquals(Set.of("org-a", "org-eu"), page.items().get(0).linkOrganizations().stream().map(WorkspaceModels.Organization::id).collect(java.util.stream.Collectors.toSet()));
            assertEquals(1, db.repository.activity(scope, null, "org-eu", "FAILED", "shared", 0, 20).total());
            var detail = db.repository.activityDetail(scope, "audit-z");
            assertTrue(detail.deliveryCorrelationAvailable()); assertEquals(2, detail.deliveries().get(0).attempts());
            assertEquals(Integer.valueOf(204), detail.deliveries().get(0).lastHttpStatus());
            var json = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(detail);
            assertEquals(target.targetUrl, json.path("deliveries").get(0).path("destinationUrl").asText());
            assertTrue(json.path("deliveries").get(1).path("destinationUrl").isNull());
            assertFalse(json.toString().contains("signing-key"));
            assertFalse(json.toString().contains("foreign.example.com"));
            var old = db.repository.activityDetail(scope, "audit-old");
            assertEquals("removed-org", old.event().organization().id()); assertNull(old.event().organization().name());
            assertFalse(old.deliveryCorrelationAvailable());
            assertNull("A missing historical connection has unknown scope", old.event().linkOrganizations());
            assertNull(db.repository.activityDetail(scope, "foreign"));
        }
    }

    // Minimal native directory mappings let the real JPQL run without booting unrelated Keycloak entities.
    @Entity(name = "RealmEntity") @Table(name = "REALM")
    public static class RealmRow {
        @Id public String id;
        @Column(name = "NAME") public String name;
        public String displayName;
    }
    @Entity(name = "OrganizationEntity") @Table(name = "ORG")
    public static class OrganizationRow {
        @Id public String id;
        public String name;
        public String alias;
        public String realmId;
        public boolean enabled = true;
    }
    @Entity(name = "OrganizationIdentityProviderEntity") @Table(name = "ORG_IDP")
    public static class ConnectionOrganizationRow {
        @Id public String id;
        public String identityProviderId;
        @jakarta.persistence.ManyToOne public OrganizationRow organization;
    }
    static final class Database implements AutoCloseable {
        final org.hibernate.service.ServiceRegistry registry;
        final org.hibernate.SessionFactory factory;
        final jakarta.persistence.EntityManager em;
        final WorkspaceRepository repository;
        Database() { this(""); }
        Database(String databaseOptions) {
            registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                // Keycloak's native IDP config table uses VALUE, a reserved word in current H2.
                "hibernate.connection.driver_class", "org.h2.Driver", "hibernate.connection.url", "jdbc:h2:mem:workspace-" + UUID.randomUUID() + ";NON_KEYWORDS=VALUE" + databaseOptions,
                "hibernate.hbm2ddl.auto", "create-drop", "hibernate.generate_statistics", "true")).build();
            factory = new MetadataSources(registry)
                .addAnnotatedClass(RealmRow.class).addAnnotatedClass(OrganizationRow.class)
                .addAnnotatedClass(org.keycloak.models.jpa.entities.IdentityProviderEntity.class).addAnnotatedClass(ConnectionOrganizationRow.class)
                .addAnnotatedClass(IdentityProviderSetupLinkEntity.class).addAnnotatedClass(SetupAuditEventEntity.class)
                .addAnnotatedClass(IntegrationEventEntity.class).addAnnotatedClass(WebhookDeliveryEntity.class)
                .addAnnotatedClass(us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity.class)
                .addAnnotatedClass(us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity.class)
                .addAnnotatedClass(us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity.class)
                .buildMetadata().buildSessionFactory();
            em = factory.createEntityManager();
            repository = new WorkspaceRepository(em);
            em.getTransaction().begin();
        }
        void realm(String id, String name) { var row = new RealmRow(); row.id = id; row.name = name; em.persist(row); }
        void organization(String id, String name, String realm) { var row = new OrganizationRow(); row.id = id; row.name = name; row.alias = name; row.realmId = realm; em.persist(row); }
        void connection(String id, String realm, String alias, String provider, boolean enabled, Map<String, String> config) {
            var row = new org.keycloak.models.jpa.entities.IdentityProviderEntity(); row.setInternalId(id); row.setRealmId(realm); row.setAlias(alias);
            row.setDisplayName("Display " + alias); row.setProviderId(provider); row.setEnabled(enabled); row.setConfig(new java.util.HashMap<>(config)); em.persist(row);
        }
        void associate(String provider, String organization) {
            var row = new ConnectionOrganizationRow(); row.id = UUID.randomUUID().toString(); row.identityProviderId = provider;
            row.organization = em.find(OrganizationRow.class, organization); em.persist(row);
        }
        void link(String id, String realm, Set<String> orgs, String status, int created, int expires) {
            var row = new IdentityProviderSetupLinkEntity(); row.setId(id); row.setRealmId(realm);
            row.setOrganizationIds(orgs); row.setStatus(status); row.setCreatedAt(created); row.setExpiresAt(expires);
            row.setTokenHash("private-capability"); row.setPolicySnapshotJson("private-profile"); em.persist(row);
        }
        void audit(String id, String realm, String org, String link, String type, String outcome, int time) {
            var row = new SetupAuditEventEntity(); row.setId(id); row.setRealmId(realm); row.setOrganizationId(org);
            row.setSetupLinkId(link); row.setEventType(type); row.setOutcome(outcome); row.setCreatedAt(time); em.persist(row);
        }
        WorkspaceRepository provisioningRepository() {
            return new WorkspaceRepository(em, realm -> false, us.illimite.keycloak.idpsetup.config.DeploymentPolicy.fromEnvironment(), true);
        }
        void provisioning(String id, String realm, String provider, String state, long changedAt) {
            var row = new us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity(); row.id = id; row.realmId = realm;
            row.organizationId = "org"; row.targetProviderId = provider; row.state = state; row.stateChangedAt = changedAt;
            row.clientBindingHash = "binding-" + id; em.persist(row);
        }
        void credential(String id, String connection, long expiresAt, boolean revoked) {
            var row = new us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity(); row.id = id; row.realmId = "a";
            row.connectionId = connection; row.secretHash = "hash-" + id; row.expiresAt = expiresAt;
            row.revoked = revoked; em.persist(row);
        }
        void flush() { em.flush(); em.clear(); }
        @Override public void close() { if (em.getTransaction().isActive()) em.getTransaction().rollback(); em.close(); factory.close(); StandardServiceRegistryBuilder.destroy(registry); }
    }
    private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
        return type.cast(java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static org.keycloak.models.KeycloakSession feedbackSession(Database db) {
        var realm = proxy(org.keycloak.models.RealmModel.class, (p,m,a) -> "a");
        var context = proxy(org.keycloak.models.KeycloakContext.class, (p,m,a) -> realm);
        var jpa = proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class, (p,m,a) -> db.em);
        var maintenance = new us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory();
        var factory = proxy(org.keycloak.models.KeycloakSessionFactory.class, (p,m,a) -> maintenance);
        var tx = proxy(org.keycloak.models.KeycloakTransactionManager.class, (p,m,a) -> null);
        var entries = new java.util.HashMap<String, Map<String, String>>();
        var cache = proxy(org.keycloak.models.SingleUseObjectProvider.class, (p,m,a) -> switch(m.getName()) {
            case "get" -> entries.get(a[0]);
            case "contains" -> entries.containsKey(a[0]);
            case "remove" -> entries.remove(a[0]);
            case "putIfAbsent" -> entries.putIfAbsent((String) a[0], new java.util.HashMap<>()) == null;
            case "put" -> { @SuppressWarnings("unchecked") var values = (Map<String, String>) a[2]; entries.put((String) a[0], values); yield null; }
            default -> throw new AssertionError(m.getName());
        });
        return proxy(org.keycloak.models.KeycloakSession.class, (p,m,a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "getProvider" -> a[0] == org.keycloak.models.SingleUseObjectProvider.class ? cache : jpa;
            case "getKeycloakSessionFactory" -> factory;
            case "getTransactionManager" -> tx;
            default -> throw new AssertionError(m.getName());
        });
    }
}
