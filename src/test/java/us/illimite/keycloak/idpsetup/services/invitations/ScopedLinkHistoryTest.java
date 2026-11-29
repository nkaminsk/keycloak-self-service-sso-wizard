package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import jakarta.persistence.EntityManager;
import jakarta.ws.rs.core.Response.Status;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistry;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.controllers.AdminSetupLinksResource;
import us.illimite.keycloak.idpsetup.controllers.SetupIntegrationsResourceTest;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.PagedSetupLinks;
import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class ScopedLinkHistoryTest {
    private StandardServiceRegistry registry;
    private SessionFactory factory;
    private EntityManager em;
    private KeycloakSession session;
    private boolean rollbackOnly;
    private boolean databaseFailure;
    private SetupLinkRepository repository;
    private IdentityProviderSetupService service;
    private final SetupLinkActor owner = new SetupLinkActor("owner", true, ignored -> true);
    private final SetupLinkActor delegate = new SetupLinkActor("delegate", false, org -> org.getId().equals("org-a"));

    @BeforeClass public static void responseRuntime() { SetupIntegrationsResourceTest.responseRuntime(); }
    @AfterClass public static void restoreRuntime() { SetupIntegrationsResourceTest.restoreRuntime(); }

    @Before
    public void database() {
        registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver",
                "hibernate.connection.url", "jdbc:h2:mem:scoped-history-" + UUID.randomUUID(),
                "hibernate.hbm2ddl.auto", "create-drop")).build();
        factory = new MetadataSources(registry).addAnnotatedClass(IdentityProviderSetupLinkEntity.class)
                .buildMetadata().buildSessionFactory();
        em = factory.createEntityManager();
        em.getTransaction().begin();
        var jpa = proxy(JpaConnectionProvider.class, (p, m, a) -> {
            if (databaseFailure) throw new IllegalStateException("private-database-sentinel");
            return em;
        });
        var orgA = organization("org-a");
        var orgB = organization("org-b");
        var organizations = proxy(OrganizationProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getAllStream" -> Stream.of(orgA, orgB);
            case "getById" -> "org-a".equals(a[0]) ? orgA : "org-b".equals(a[0]) ? orgB : null;
            default -> throw new AssertionError(m.getName());
        });
        var realm = proxy(RealmModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId" -> "realm";
            case "isOrganizationsEnabled" -> true;
            default -> throw new AssertionError(m.getName());
        });
        var context = proxy(KeycloakContext.class, (p, m, a) -> realm);
        var transactions = proxy(org.keycloak.models.KeycloakTransactionManager.class, (p, m, a) -> {
            if (m.getName().equals("setRollbackOnly")) rollbackOnly = true;
            return null;
        });
        session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "getProvider" -> a[0] == JpaConnectionProvider.class ? jpa : organizations;
            case "getTransactionManager" -> transactions;
            default -> throw new AssertionError("History must not rediscover live connections: " + m.getName());
        });
        repository = new SetupLinkRepository(session);
        service = new IdentityProviderSetupService(session, new DeploymentPolicy(false));
    }

    @After
    public void closeDatabase() {
        if (em != null) {
            if (em.getTransaction().isActive()) em.getTransaction().rollback();
            em.close();
        }
        if (factory != null) factory.close();
        if (registry != null) StandardServiceRegistryBuilder.destroy(registry);
    }

    @Test
    public void sharedHistoryRequiresEveryScopeBeforeFilteringPaginationCountAndRevoke() {
        row("single", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 10);
        var shared = row("shared", "realm", null, "CREATE", null, "native-id", "ACTIVE", 20);
        shared.setOrganizationIds(Set.of("org-a", "org-b"));
        em.flush(); em.clear();
        assertEquals(List.of("single"), ids(page(Set.of("org-a"), 0, 1, null, "org-a", false, "native-id")));
        assertEquals(1, count(Set.of("org-a"), null, "org-a", false, "native-id"));
        assertEquals(List.of("shared", "single"), ids(page(Set.of("org-a", "org-b"), 0, 10, null, "org-a", false, "native-id")));
        assertEquals(List.of("shared"), ids(page(Set.of("org-a", "org-b"), 0, 10, null, "org-b", false, "native-id")));
        assertEquals(0, count(null, null, null, true, "native-id"));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.revokeSetupLink("shared", delegate));
        assertEquals(IdentityProviderSetupStatus.ACTIVE, repository.getById("shared").getStatus());
        var result = list(owner, 0, 10, null, "org-b", false, null);
        assertEquals(List.of("org-a", "org-b"), result.items().get(0).getOrganizationIds());
        assertNull(result.items().get(0).getOrganizationId());
    }

    @Test
    public void exactOrganizationConnectionAndStatusApplyToSqlPageAndTotal() {
        row("old-create", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 10);
        row("new-update", "realm", "org-a", "ROTATE_CREDENTIALS", "native-id", "scratch-id", "ACTIVE", 20);
        row("failed", "realm", "org-a", "MAINTAIN", "native-id", "scratch-2", "FAILED", 30);
        for (int i = 0; i < 120; i++)
            row("other-" + i, "realm", "org-b", "CREATE", null, "native-id", "ACTIVE", 40 + i);
        row("foreign", "foreign", "org-a", "CREATE", null, "native-id", "ACTIVE", 500);

        assertEquals(List.of("old-create"), ids(page(Set.of("org-a", "org-b"), 1, 1,
                IdentityProviderSetupStatus.ACTIVE, "org-a", false, "native-id")));
        assertEquals(2, count(Set.of("org-a", "org-b"), IdentityProviderSetupStatus.ACTIVE,
                "org-a", false, "native-id"));
    }

    @Test
    public void realmOnlyAndConnectionDoNotIncludeOrganizationLinksOrOtherRealms() {
        row("realm-link", "realm", null, "CREATE", null, "native-id", "ACTIVE", 10);
        row("org-link", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 20);
        row("foreign", "foreign", null, "CREATE", null, "native-id", "ACTIVE", 30);

        assertEquals(List.of("realm-link"), ids(page(null, 0, 10, null, null, true, "native-id")));
        assertEquals(1, count(null, null, null, true, "native-id"));
    }

    @Test
    public void requestedScopesCannotWidenAuthorizedOrganizationsInPageOrCount() {
        row("allowed", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 10);
        row("forbidden", "realm", "org-b", "CREATE", null, "native-id", "ACTIVE", 20);
        row("realm-link", "realm", null, "CREATE", null, "native-id", "ACTIVE", 30);

        assertEquals(List.of(), ids(page(Set.of("org-a"), 0, 10, null, "org-b", false, "native-id")));
        assertEquals(0, count(Set.of("org-a"), null, "org-b", false, "native-id"));
        assertEquals(List.of(), ids(page(Set.of("org-a"), 0, 10, null, null, true, "native-id")));
        assertEquals(0, count(Set.of("org-a"), null, null, true, "native-id"));
        assertEquals(List.of(), ids(page(Set.of(), 0, 10, null, "org-a", false, "native-id")));
        assertEquals(0, count(Set.of(), null, "org-a", false, "native-id"));
    }

    @Test
    public void updateHistoryUsesOriginalTargetAndCreateHistoryUsesItsNativeDraftId() {
        row("rotation", "realm", "org-a", "ROTATE_CREDENTIALS", "native-id", "scratch-id", "DRAFT_CREATED", 10);
        row("maintenance", "realm", "org-a", "MAINTAIN", "native-id", "scratch-id", "ACTIVATED", 20);
        row("creation", "realm", "org-a", "CREATE", null, "native-id", "ACTIVATED", 30);
        row("unassigned", "realm", "org-a", "CREATE", null, null, "ACTIVE", 40);
        var reusedAlias = row("alias-reused", "realm", "org-a", "CREATE", null, "replacement-id", "ACTIVE", 50);
        reusedAlias.setPendingIdentityProviderAlias("native-id");

        assertEquals(List.of("creation", "maintenance", "rotation"), ids(page(null, 0, 10, null, "org-a", false, "native-id")));
        assertEquals(3, count(null, null, "org-a", false, "native-id"));
        assertEquals(List.of(), ids(page(null, 0, 10, null, "org-a", false, "scratch-id")));
        assertEquals(0, count(null, null, "org-a", false, "scratch-id"));
    }

    @Test
    public void serviceIntersectsActorAuthorityBeforeFilteredPaginationAndCount() {
        row("org-a-old", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 10);
        row("org-a-new", "realm", "org-a", "MAINTAIN", "native-id", "scratch-id", "ACTIVE", 20);
        row("org-b", "realm", "org-b", "CREATE", null, "native-id", "ACTIVE", 30);
        row("realm-link", "realm", null, "CREATE", null, "native-id", "ACTIVE", 40);

        var result = list(delegate, 1, 1, "ACTIVE", "org-a", false, "native-id");
        assertEquals(2, result.total());
        assertEquals(List.of("org-a-old"), result.items().stream().map(item -> item.getId()).toList());
        assertEquals(0, list(delegate, 0, 10, null, "org-b", false, "native-id").total());
        assertEquals(0, list(delegate, 0, 10, null, null, true, "native-id").total());
        assertEquals(1, list(owner, 0, 10, null, null, true, "native-id").total());
    }

    @Test
    public void adminHistoryExposesImmutableConnectionIdentityAndPreservesAliasSnapshotsWithoutCapabilities() throws Exception {
        var rotation = row("rotation", "realm", "org-a", "ROTATE_CREDENTIALS", "original-id", "scratch-id", "DRAFT_CREATED", 10);
        rotation.setTargetProviderAliasSnapshot("issued-alias");
        var creation = row("creation", "realm", "org-a", "CREATE", null, "created-id", "ACTIVATED", 20);
        creation.setPendingIdentityProviderAlias("created-alias");
        creation.setTokenHash("capability-hash");
        creation.setSessionTokenHash("session-hash");
        creation.setCsrfTokenHash("csrf-hash");
        row("unassigned", "realm", "org-a", "CREATE", null, null, "ACTIVE", 30);

        var result = list(owner, 0, 10, null, "org-a", false, null);
        var json = JsonSerialization.mapper.readTree(JsonSerialization.writeValueAsString(result));
        assertTrue(json.get("items").get(0).path("connectionId").isMissingNode()
                || json.get("items").get(0).get("connectionId").isNull());
        assertEquals("created-id", json.get("items").get(1).path("connectionId").asText());
        assertEquals("original-id", json.get("items").get(2).path("connectionId").asText());
        assertEquals("issued-alias", result.items().get(2).getTargetIdentityProviderAlias());
        assertEquals("created-alias", result.items().get(1).getPendingIdentityProviderAlias());
        String serialized = json.toString();
        for (String secret : List.of("capability-hash", "session-hash", "csrf-hash", "scratch-id"))
            assertFalse(serialized.contains(secret));
        for (var item : result.items()) {
            assertNull(item.getTicket());
            assertNull(item.getSetupUrl());
        }
    }

    @Test
    public void conflictingScopesAndMalformedOrOversizedIdsAreRejected() {
        assertBadRequest("org-a", true, null);
        for (String invalid : List.of("", " ", "org\n", "org a", "x".repeat(256)))
            assertBadRequest(invalid, false, null);
        for (String invalid : List.of("", " ", "id\n", "id a", "x".repeat(37)))
            assertBadRequest(null, false, invalid);
    }

    @Test
    public void boundedOpaqueIdsAreExactAndDoNotRequireLiveConnectionDiscovery() {
        String orgId = "o".repeat(255), connectionId = "c".repeat(36);
        row("deleted-target", "realm", orgId, "MAINTAIN", connectionId, null, "REVOKED", 10);
        var result = list(owner, 0, 10, null, orgId, false, connectionId);
        assertEquals(1, result.total());
        assertEquals("deleted-target", result.items().get(0).getId());
    }

    @Test
    public void legacyCallsKeepUnfilteredAuthorizedHistory() {
        row("realm-link", "realm", null, "CREATE", null, null, "ACTIVE", 10);
        row("org-a", "realm", "org-a", "CREATE", null, null, "ACTIVE", 20);
        row("org-b", "realm", "org-b", "CREATE", null, null, "ACTIVE", 30);
        row("foreign", "foreign", "org-a", "CREATE", null, null, "ACTIVE", 40);
        assertEquals(3, service.listSetupLinks(owner, 0, 10).total());
        assertEquals(1, service.listSetupLinks(delegate, 0, 10, "ACTIVE").total());
        assertEquals(3, repository.countByRealm("realm", null));
        assertEquals(1, repository.getByRealm("realm", Set.of("org-a"), 0, 10).size());
    }

    @Test
    public void activeOnlyIncludesOpenDraftTestAndActivationStatesButExcludesExpiryBoundaryAndTerminalStates() {
        int now = 1000;
        int createdAt = 10;
        for (var status : IdentityProviderSetupStatus.values()) {
            row("state-" + status, "realm", "org-a", "CREATE", null, "native-id", status.name(), createdAt++)
                    .setExpiresAt(now + 1);
        }
        row("expired", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 100).setExpiresAt(now - 1);
        row("deadline", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 101).setExpiresAt(now);
        row("foreign", "foreign", "org-a", "CREATE", null, "native-id", "ACTIVE", 102).setExpiresAt(now + 1);

        assertEquals(List.of("state-ACTIVATING", "state-TEST_SUCCEEDED", "state-TEST_STARTED", "state-DRAFT_CREATED", "state-ACTIVE"),
                ids(activePage(null, 0, 20, null, "org-a", false, "native-id", now)));
        assertEquals(List.of("state-TEST_SUCCEEDED", "state-TEST_STARTED"),
                ids(activePage(null, 1, 2, null, "org-a", false, "native-id", now)));
        assertEquals(5, activeCount(null, null, "org-a", false, "native-id", now));
        assertEquals(List.of("state-ACTIVE"), ids(activePage(null, 0, 20, IdentityProviderSetupStatus.ACTIVE, "org-a", false, "native-id", now)));
        assertEquals(1, activeCount(null, IdentityProviderSetupStatus.ACTIVE, "org-a", false, "native-id", now));
        assertEquals(3, count(null, IdentityProviderSetupStatus.ACTIVE, "org-a", false, "native-id"));
    }

    @Test
    public void activeOnlyFiltersSqlPageAndTotalWithoutWideningRealmConnectionOrAllOrganizationAuthority() {
        int future = org.keycloak.common.util.Time.currentTime() + 3600;
        row("draft-opened", "realm", "org-a", "CREATE", null, "native-id", "DRAFT_CREATED", 10).setExpiresAt(future);
        row("tested", "realm", "org-a", "MAINTAIN", "native-id", "scratch", "TEST_SUCCEEDED", 20).setExpiresAt(future);
        var shared = row("shared", "realm", null, "CREATE", null, "native-id", "TEST_STARTED", 30);
        shared.setOrganizationIds(Set.of("org-a", "org-b")); shared.setExpiresAt(future);
        row("other-org", "realm", "org-b", "CREATE", null, "native-id", "TEST_STARTED", 40).setExpiresAt(future);
        row("realm-link", "realm", null, "CREATE", null, "native-id", "ACTIVATING", 50).setExpiresAt(future);
        row("other-connection", "realm", "org-a", "CREATE", null, "other-id", "ACTIVE", 60).setExpiresAt(future);
        row("foreign", "foreign", "org-a", "CREATE", null, "native-id", "ACTIVE", 70).setExpiresAt(future);
        row("expired", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 80).setExpiresAt(1);
        row("completed", "realm", "org-a", "CREATE", null, "native-id", "ACTIVATED", 90).setExpiresAt(future);

        var scoped = activeList(delegate, 1, 1, null, "org-a", false, "native-id");
        assertEquals(2, scoped.total());
        assertEquals(List.of("draft-opened"), scoped.items().stream().map(item -> item.getId()).toList());
        var ownerPage = activeList(owner, 1, 1, null, "org-a", false, "native-id");
        assertEquals(3, ownerPage.total());
        assertEquals(List.of("tested"), ownerPage.items().stream().map(item -> item.getId()).toList());
        assertEquals(0, activeList(delegate, 0, 10, null, "org-b", false, "native-id").total());
        assertEquals(0, activeList(delegate, 0, 10, null, null, true, "native-id").total());
        var realm = activeList(owner, 0, 10, null, null, true, "native-id");
        assertEquals(1, realm.total()); assertEquals("realm-link", realm.items().get(0).getId());
        assertEquals(1, activeList(delegate, 0, 10, null, "org-a", false, "other-id").total());
    }

    @Test
    public void restActiveOnlyIsOptionalAndPreservesAuthorizationAndLiteralStatusFiltering() {
        int future = org.keycloak.common.util.Time.currentTime() + 3600;
        row("unstarted", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 10).setExpiresAt(future);
        row("in-progress", "realm", "org-a", "CREATE", null, "native-id", "TEST_STARTED", 20).setExpiresAt(future);
        row("terminal", "realm", "org-a", "CREATE", null, "native-id", "REVOKED", 30).setExpiresAt(future);
        var response = activeRest(resource(false, true), null, true);
        assertEquals(200, response.getStatus()); assertEquals("no-store", response.getHeaderString("Cache-Control"));
        var open = (PagedSetupLinks) response.getEntity();
        assertEquals(2, open.total()); assertEquals("in-progress", open.items().get(0).getId());
        var literal = (PagedSetupLinks) activeRest(resource(false, true), "ACTIVE", true).getEntity();
        assertEquals(1, literal.total()); assertEquals("unstarted", literal.items().get(0).getId());
        assertEquals(3, ((PagedSetupLinks) activeRest(resource(false, true), null, false).getEntity()).total());
        assertEquals(3, ((PagedSetupLinks) activeRest(resource(false, true), null, null).getEntity()).total());
        assertEquals(403, activeRest(resource(false, false), null, true).getStatus());
    }

    @Test
    public void restListForwardsAllHistoryFiltersWithNoStore() {
        row("wanted", "realm", "org-a", "CREATE", null, "native-id", "ACTIVE", 10);
        row("other-connection", "realm", "org-a", "CREATE", null, "other-id", "ACTIVE", 20);
        row("other-status", "realm", "org-a", "CREATE", null, "native-id", "FAILED", 30);
        row("other-org", "realm", "org-b", "CREATE", null, "native-id", "ACTIVE", 40);
        row("realm-link", "realm", null, "CREATE", null, "native-id", "ACTIVE", 50);

        var resource = resource(true, true);
        var response = resource.list(0, 1, "ACTIVE", "org-a", false, "native-id");
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeaderString("Cache-Control"));
        var result = (PagedSetupLinks) response.getEntity();
        assertEquals(1, result.total());
        assertEquals("wanted", result.items().get(0).getId());
        var realmResult = (PagedSetupLinks) resource.list(0, 1, "ACTIVE", null, true, "native-id").getEntity();
        assertEquals(1, realmResult.total());
        assertEquals("realm-link", realmResult.items().get(0).getId());

        var forbiddenScope = (PagedSetupLinks) resource(false, true)
                .list(0, 1, null, "org-b", false, "native-id").getEntity();
        assertEquals(0, forbiddenScope.total());
        assertTrue(forbiddenScope.items().isEmpty());
    }

    @Test
    public void restInvalidAndUnauthorizedHistoryRequestsRemainNoStore() {
        var invalid = resource(true, true).list(0, 10, null, "org-a", true, null);
        assertEquals(400, invalid.getStatus());
        assertEquals("no-store", invalid.getHeaderString("Cache-Control"));
        assertTrue(rollbackOnly);
        var denied = resource(false, false).list(0, 10, null, null, false, "native-id");
        assertEquals(403, denied.getStatus());
        assertEquals("no-store", denied.getHeaderString("Cache-Control"));
    }

    @Test
    public void restUnexpectedHistoryFailuresKeepSanitizedServerErrorsAndNoStore() throws Exception {
        databaseFailure = true;
        var response = resource(true, true).list(0, 10, null, "org-a", false, "native-id");
        assertEquals(500, response.getStatus());
        assertEquals("no-store", response.getHeaderString("Cache-Control"));
        assertTrue(rollbackOnly);
        String body = JsonSerialization.writeValueAsString(response.getEntity());
        assertTrue(body.contains("internal_error"));
        assertFalse(body.contains("private-database-sentinel"));
    }

    private AdminSetupLinksResource resource(boolean owner, boolean permitted) {
        var realm = session.getContext().getRealm();
        var user = proxy(org.keycloak.models.UserModel.class, (p, m, a) -> "issuer");
        var authentication = new org.keycloak.services.resources.admin.AdminAuth(realm, null, user, null) {
            @Override public boolean hasRealmRole(String role) {
                assertEquals("manage-idp-setup-links", role);
                return permitted;
            }
        };
        var realmPermissions = proxy(org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator.class,
                (p, m, a) -> owner);
        var orgPermissions = proxy(org.keycloak.services.resources.admin.fgap.OrganizationPermissionEvaluator.class,
                (p, m, a) -> "org-a".equals(((OrganizationModel) a[0]).getId()));
        var permissions = proxy(org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator.class,
                (p, m, a) -> switch (m.getName()) {
                    case "adminAuth" -> authentication;
                    case "realm" -> realmPermissions;
                    case "orgs" -> orgPermissions;
                    default -> throw new AssertionError(m.getName());
                });
        return new AdminSetupLinksResource(session, permissions, new TestAudit());
    }

    private static class TestAudit extends org.keycloak.services.resources.admin.AdminEventBuilder {
        TestAudit() { super(null, null, null, "test", event()); }
        private static org.keycloak.events.admin.AdminEvent event() {
            var event = new org.keycloak.events.admin.AdminEvent();
            event.setAuthDetails(new org.keycloak.events.admin.AuthDetails());
            return event;
        }
        @Override protected org.keycloak.services.resources.admin.AdminEventBuilder updateStore(KeycloakSession session) { return this; }
        @Override protected org.keycloak.services.resources.admin.AdminEventBuilder addListeners(KeycloakSession session) { return this; }
    }

    private void assertBadRequest(String organizationId, Boolean realmOnly, String connectionId) {
        var failure = assertThrows(IdentityProviderSetupException.class,
                () -> list(owner, 0, 10, null, organizationId, realmOnly, connectionId));
        assertEquals(Status.BAD_REQUEST, failure.getStatus());
    }

    private IdentityProviderSetupLinkEntity row(String id, String realm, String org, String purpose,
            String target, String pending, String status, int createdAt) {
        var row = new IdentityProviderSetupLinkEntity();
        row.setId(id); row.setRealmId(realm); row.setOrganizationId(org); row.setPurpose(purpose);
        row.setTargetProviderInternalId(target); row.setPendingProviderInternalId(pending);
        row.setStatus(status); row.setCreatedAt(createdAt);
        em.persist(row);
        return row;
    }

    private List<IdentityProviderSetupLink> page(Set<String> authorized, int first, int max,
            IdentityProviderSetupStatus status, String organizationId, boolean realmOnly, String connectionId) {
        return repository.getByRealm("realm", authorized, first, max, status, organizationId, realmOnly, connectionId);
    }

    private long count(Set<String> authorized, IdentityProviderSetupStatus status,
            String organizationId, boolean realmOnly, String connectionId) {
        return repository.countByRealm("realm", authorized, status, organizationId, realmOnly, connectionId);
    }

    private PagedSetupLinks list(SetupLinkActor actor, Integer first, Integer max, String status,
            String organizationId, Boolean realmOnly, String connectionId) {
        return service.listSetupLinks(actor, first, max, status, organizationId, realmOnly, connectionId);
    }

    private List<IdentityProviderSetupLink> activePage(Set<String> authorized, int first, int max,
            IdentityProviderSetupStatus status, String organizationId, boolean realmOnly, String connectionId, int now) {
        return repository.getByRealm("realm", authorized, first, max, status, organizationId, realmOnly, connectionId, true, now);
    }
    private long activeCount(Set<String> authorized, IdentityProviderSetupStatus status, String organizationId,
            boolean realmOnly, String connectionId, int now) {
        return repository.countByRealm("realm", authorized, status, organizationId, realmOnly, connectionId, true, now);
    }
    private PagedSetupLinks activeList(SetupLinkActor actor, Integer first, Integer max, String status,
            String organizationId, Boolean realmOnly, String connectionId) {
        return service.listSetupLinks(actor, first, max, status, organizationId, realmOnly, connectionId, true);
    }
    private jakarta.ws.rs.core.Response activeRest(AdminSetupLinksResource resource, String status, Boolean activeOnly) {
        return resource.list(0, 10, status, "org-a", false, "native-id", activeOnly);
    }

    private static List<String> ids(List<IdentityProviderSetupLink> links) {
        return links.stream().map(IdentityProviderSetupLink::getId).toList();
    }

    private static OrganizationModel organization(String id) {
        return proxy(OrganizationModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId", "getName" -> id;
            default -> throw new AssertionError(m.getName());
        });
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
