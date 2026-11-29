package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.ws.rs.core.Response.Status;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.jpa.entities.IdentityProviderEntity;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.controllers.AdminSetupLinksResource;
import us.illimite.keycloak.idpsetup.controllers.SetupIntegrationsResourceTest;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest;
import us.illimite.keycloak.idpsetup.models.api.OrganizationSummary;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class AdminConnectionBrowserTest {
    private final SetupLinkActor owner = new SetupLinkActor("owner", true, ignored -> true);
    private final SetupLinkActor delegate = new SetupLinkActor("delegate", false, org -> org.getId().equals("org-a"));
    private final List<IdentityProviderModel> providers = new ArrayList<>();
    private final List<OrganizationModel> organizations = new ArrayList<>(List.of(
            organization("org-a", "Alpha", "alpha"), organization("org-b", "Beta", "beta")));
    private int storageScans;
    private int organizationScans;
    private final List<String> providerReads = new ArrayList<>();
    private final List<String> organizationReads = new ArrayList<>();
    private boolean organizationsEnabled = true;
    private Class<?> customDirectory;
    private boolean trustOnlySaml;
    private int largestIdBinding;
    private KeycloakSession session;

    @BeforeClass public static void responseRuntime() { SetupIntegrationsResourceTest.responseRuntime(); }
    @AfterClass public static void restoreRuntime() { SetupIntegrationsResourceTest.restoreRuntime(); }

    @Test
    public void organizationBrowserAndUpdatePickerIncludeFullyAuthorizedSharedConnections() {
        provider("shared", "a-shared", "oidc", Set.of("org-a", "org-b"));
        provider("single", "b-single", "saml", Set.of("org-a"));
        var draft = provider("draft", "c-draft", "oidc", Set.of("org-a"));
        draft.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY, "draft-owner");
        provider("social", "d-social", "github", Set.of("org-a"));
        provider("realm-only", "e-realm", "oidc", Set.of());
        var service = service(false);

        var result = browse(service, owner, "org-a", false, null, 0, 50);
        assertEquals(List.of("shared", "single"), ids(result));
        assertEquals(2, result.path("total").asInt());
        assertTrue(result.path("items").get(0).path("shared").asBoolean());
        assertTrue(result.path("items").get(0).path("updateAllowed").asBoolean());
        assertEquals(List.of("org-a", "org-b"), strings(result.path("items").get(0).path("organizationIds")));
        assertEquals(List.of("shared", "single"), service.listTargets(owner, "org-a", 0, 50).stream().map(item -> item.id()).toList());
    }

    @Test
    public void delegatedBrowserOnlyReturnsAuthorizedAssociationsAndNeverLeaksOtherOrganizationIds() {
        provider("shared", "a-shared", "oidc", Set.of("org-a", "org-b"));
        // Established through a setup link, so an organization issuer may offer updates for it.
        provider("single", "b-single", "saml", Set.of("org-a")).setConfig(new java.util.HashMap<>(java.util.Map.of(
                us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY, "true")));
        provider("forbidden", "c-hidden", "oidc", Set.of("org-b"));
        provider("realm-only", "d-realm", "oidc", Set.of());
        var result = browse(service(false), delegate, null, false, null, 0, 50);

        assertEquals(List.of("shared", "single"), ids(result));
        assertEquals(2, result.path("total").asInt());
        assertEquals(List.of("org-a"), strings(result.path("items").get(0).path("organizationIds")));
        assertTrue(result.path("items").get(0).path("shared").asBoolean());
        assertFalse(result.path("items").get(0).path("updateAllowed").asBoolean());
        assertTrue(result.path("items").get(1).path("updateAllowed").asBoolean());
        assertFalse(result.toString().contains("org-b"));
    }

    @Test
    public void explicitOrganizationAndRealmOnlyScopesRequireAuthorityBeforeNativeDiscovery() {
        var service = service(false);
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> browse(service, delegate, "org-b", false, null, 0, 50));
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> browse(service, delegate, null, true, null, 0, 50));
        assertEquals(0, storageScans);
    }

    @Test
    public void ownerCanBrowseRealmConnectionsEvenWhenRealmWideInvitationsAreDisabled() {
        provider("realm", "a-realm", "oidc", Set.of());
        provider("scoped", "b-scoped", "oidc", Set.of("org-a"));
        var disabledInvitations = browse(service(false), owner, null, true, null, 0, 50);
        assertEquals(List.of("realm"), ids(disabledInvitations));
        assertFalse(disabledInvitations.path("items").get(0).path("updateAllowed").asBoolean());
        var enabledInvitations = browse(service(true), owner, null, true, null, 0, 50);
        assertTrue(enabledInvitations.path("items").get(0).path("updateAllowed").asBoolean());
        assertEquals(List.of(), strings(enabledInvitations.path("items").get(0).path("organizationIds")));
    }

    @Test
    public void searchAuthorizationAndDraftFilteringPrecedeStablePaginationAndTotal() {
        for (int i = 0; i < 210; i++) provider("excluded-" + i, "excluded-" + i, "oidc", Set.of("org-b"));
        var first = provider("a", "same", "oidc", Set.of("org-a")); first.setDisplayName("Enterprise MATCH");
        var second = provider("b", "same", "saml", Set.of("org-a", "org-b")); second.setDisplayName("Enterprise Match");
        provider("c", "z-match", "saml", Set.of("org-a"));
        var draft = provider("hidden-draft", "match", "oidc", Set.of("org-a"));
        draft.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY, "link");
        Collections.reverse(providers);

        var result = browse(service(false), delegate, null, false, "  mAtCh  ", 1, 1);
        assertEquals(List.of("b"), ids(result));
        assertEquals(3, result.path("total").asInt());
        assertEquals(1, result.path("first").asInt());
        assertEquals(1, result.path("max").asInt());
        assertEquals(List.of("c"), ids(browse(service(false), delegate, null, false, "match", 2, 1)));
        var beyond = browse(service(false), delegate, null, false, "match", 100, 10);
        assertEquals(List.of(), ids(beyond));
        assertEquals(3, beyond.path("total").asInt());
        var zero = browse(service(false), delegate, null, false, "match", 0, 0);
        assertEquals(List.of(), ids(zero));
        assertEquals(3, zero.path("total").asInt());
    }

    @Test
    public void catalogueReadsOnlyPageModelsAndChecksOnlyRelatedOrganizations() {
        String northstar = "88ac0c41-7bf8-459e-b1e4-faa1caf8dbc6";
        String meridian = "0f722c88-75ca-4705-9665-0472dc6ee96e";
        String unrelated = "62a6e698-eb78-4231-9426-5955a0a68c77";
        organizations.add(organization(northstar, "Northstar", "northstar"));
        organizations.add(organization(meridian, "Meridian", "meridian"));
        organizations.add(organization(unrelated, "Horizon", "horizon"));
        String first = "2414a9e1-2f55-488c-8882-4c37049bfcb7";
        String last = "723ee64a-c2cd-4fca-bf2d-3e64da546031";
        provider(first, "Z-directory", "saml", Set.of(northstar)).setDisplayName("North_50%!");
        provider(last, "a-directory", "oidc", Set.of(northstar, meridian)).setDisplayName("North_50%!");
        provider("0ec03fc1-36cf-4247-a0a1-e7f85406752a", "hidden", "oidc", Set.of(meridian))
                .setDisplayName("North_50%!");
        var draft = provider("5ae61e0f-8fc8-46db-b15e-5ca63c87e36c", "draft", "oidc", Set.of(northstar));
        draft.setDisplayName("North_50%!");
        draft.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY, "");
        provider("cc1392cf-c8c4-461e-8afc-9dc82cb57c44", "similar", "oidc", Set.of(unrelated))
                .setDisplayName("NorthX500!");
        var actor = new SetupLinkActor("northstar-admin", false, org -> org.getId().equals(northstar));
        var service = service(false);

        var page = browse(service, actor, null, false, "  NORTH_50%!  ", 1, 1);
        assertEquals(List.of(last), ids(page));
        assertEquals(2, page.path("total").asInt());
        assertEquals(List.of(northstar), strings(page.path("items").get(0).path("organizationIds")));
        assertEquals(0, storageScans);
        assertEquals(0, organizationScans);
        assertFalse(organizationReads.contains(unrelated));
        assertEquals(List.of(last), providerReads);
        for (int[] bounds : List.of(new int[]{0, 0}, new int[]{2, 1}, new int[]{Integer.MAX_VALUE, 1})) {
            var empty = browse(service, owner, northstar, false, null, bounds[0], bounds[1]);
            assertEquals(List.of(), ids(empty));
            assertEquals(2, empty.path("total").asInt());
        }
        assertEquals(List.of(last), providerReads);
    }

    @Test
    public void countAndReturnedPageUseTheSameDatabaseCollation() {
        var cafe = provider("5f603a91-3878-4a62-b685-ac1708884e97", "northstar", "oidc", Set.of());
        cafe.setDisplayName("Café Northstar");
        catalogue = new us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture(
                providers, organizations, ";COLLATION=ENGLISH STRENGTH PRIMARY");
        var result = browse(service(false), owner, null, true, "cafe", 0, 1);
        assertEquals(1, result.path("total").asInt());
        assertEquals(List.of(cafe.getInternalId()), ids(result));
    }

    @Test
    public void nativeCatalogExcludesInstalledProtocolsThatCannotAuthenticateUsers() {
        trustOnlySaml = true;
        String trust = "7368f6b4-e23f-4ac4-ab34-db6ade73afa6";
        String broker = "6fba0016-f09c-41c5-9dad-2177f4ff929f";
        provider(trust, "a-certificate-directory", "saml", Set.of("org-a"));
        provider(broker, "b-workforce-directory", "oidc", Set.of("org-a"));
        var result = browse(service(false), owner, "org-a", false, "directory", 0, 1);
        assertEquals(List.of(broker), ids(result));
        assertEquals(1, result.path("total").asInt());
        assertEquals(0, storageScans);
    }

    @Test
    public void largeDelegatedScopesKeepSqlBindingsBoundedAndCountSharedProvidersOnce() {
        var allOrganizations = new SetupLinkActor("portfolio-admin", false, org -> true);
        for (int directory = 0; directory < 53; directory++) {
            Set<String> associations = new HashSet<>();
            for (int regional = 0; regional < 40; regional++) {
                String id = java.util.UUID.nameUUIDFromBytes(("org-" + directory + "-" + regional)
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString();
                organizations.add(organization(id, "Region " + regional, id));
                associations.add(id);
            }
            String alias = String.format(Locale.ROOT, "directory-%02d", directory);
            provider(alias, alias, "oidc", associations);
        }
        var result = browse(service(false), allOrganizations, null, false, "DIRECTORY", 52, 1);
        assertEquals(List.of("directory-52"), ids(result));
        assertEquals(53, result.path("total").asInt());
        assertEquals(List.of("directory-52"), providerReads);
        assertTrue("A 2,100-parameter driver must accept each catalog query: " + largestIdBinding, largestIdBinding < 2100);
    }

    @Test
    public void customProviderAndOrganizationStoresCanExposeConnectionsAbsentFromJpa() {
        catalogue = new us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture(List.of(), List.of());
        String id = "e942f543-9cee-4f1e-a6dd-b51b56f14eeb";
        provider(id, "northstar-saml", "saml", Set.of("org-a", "org-b"));
        for (Class<?> custom : List.of(IdentityProviderStorageProvider.class, OrganizationProvider.class)) {
            customDirectory = custom;
            var result = browse(service(false), delegate, "org-a", false, "northstar", 0, 1);
            assertEquals(custom.getSimpleName(), List.of(id), ids(result));
            assertEquals(1, result.path("total").asInt());
            assertEquals(List.of("org-a"), strings(result.path("items").get(0).path("organizationIds")));
            assertFalse(result.path("items").get(0).path("updateAllowed").asBoolean());
        }
    }

    @Test
    public void summariesExposeOnlyBrowseMetadataAndNeverNativeConfiguration() {
        var provider = provider("native", "safe-alias", "oidc", Set.of("org-a"));
        provider.setDisplayName("Safe name"); provider.setEnabled(false);
        provider.getConfig().putAll(Map.of("clientSecret", "secret-sentinel", "clientId", "client-sentinel",
                "authorizationUrl", "https://private-endpoint.example"));
        var result = browse(service(false), owner, "org-a", false, null, 0, 50);
        var item = result.path("items").get(0);
        Set<String> fields = new HashSet<>(); item.fieldNames().forEachRemaining(fields::add);
        assertEquals(Set.of("id", "alias", "displayName", "providerType", "organizationIds", "shared", "updateAllowed", "enabled", "linkOrganizationsAllowed"), fields);
        assertEquals("native", item.path("id").asText());
        assertEquals("safe-alias", item.path("alias").asText());
        assertEquals("Safe name", item.path("displayName").asText());
        assertEquals("oidc", item.path("providerType").asText());
        assertFalse(item.path("enabled").asBoolean());
        assertTrue(item.path("updateAllowed").asBoolean());
        assertFalse(result.toString().contains("sentinel"));
        assertFalse(result.toString().contains("private-endpoint"));
    }

    @Test
    public void unavailableOrganizationSupportDoesNotGrantDelegatedBrowseVisibility() {
        organizationsEnabled = false;
        provider("stored", "stored", "oidc", Set.of("org-a"));
        assertEquals(0, browse(service(false), delegate, null, false, null, 0, 50).path("total").asInt());
        assertEquals(List.of(), ids(browse(service(false), delegate, null, false, null, 0, 50)));
    }

    @Test
    public void browserRejectsConflictingScopesInvalidIdsSearchAndNegativePagination() {
        var service = service(false);
        assertBadRequest(() -> browse(service, owner, "org-a", true, null, 0, 50));
        for (String invalid : List.of("", " ", "org\n", "x".repeat(256)))
            assertBadRequest(() -> browse(service, owner, invalid, false, null, 0, 50));
        for (String invalid : List.of("x".repeat(256), "control\n")) {
            assertBadRequest(() -> browse(service, owner, null, false, invalid, 0, 50));
            assertBadRequest(() -> orgSearch(service, owner, invalid, 0, 50));
        }
        assertBadRequest(() -> browse(service, owner, null, false, null, -1, 50));
        assertBadRequest(() -> browse(service, owner, null, false, null, 0, -1));
    }

    @Test
    public void organizationSearchRunsBeforeAuthorizationPaginationAndStableOrdering() {
        organizations.clear();
        for (int i = 0; i < 205; i++) organizations.add(organization("old-" + i, "Aardvark " + i, "other"));
        organizations.add(organization("hidden", "Match hidden", "hidden"));
        organizations.add(organization("b", "Match enterprise", "second"));
        organizations.add(organization("a", "Match enterprise", "first"));
        organizations.add(organization("c", "Zulu", "alias-match"));
        var actor = new SetupLinkActor("delegate", false, org -> !org.getId().equals("hidden"));
        var service = service(false);

        assertEquals(List.of("a", "b"), orgSearch(service, actor, "  MaTcH  ", 0, 2).stream().map(OrganizationSummary::id).toList());
        assertEquals(List.of("c"), orgSearch(service, actor, "match", 2, 2).stream().map(OrganizationSummary::id).toList());
        assertEquals(200, service.listOrganizations(actor, 0, 500).size());
        assertEquals(2, service.listOrganizations(actor, 0, 2).size());
    }

    @Test
    public void sharedConnectionsRequireEveryOrganizationForInspectionAndBothUpdateInvitationPurposes() {
        provider("shared", "shared", "oidc", Set.of("org-a", "org-b"));
        var service = service(false);
        assertNotNull(service.inspectTarget("shared", "org-a", owner));
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.inspectTarget("shared", "org-a", delegate));
        for (String purpose : List.of("ROTATE_CREDENTIALS", "MAINTAIN")) {
            var request = new CreateIdentityProviderSetupLinkRequest();
            request.setPurpose(purpose); request.setTargetIdentityProviderId("shared");
            assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.createSetupLink(request, delegate));
        }
    }

    @Test
    public void additiveRestEndpointRejectsMalformedBodiesAndAuthenticatesBeforeReading() {
        service(false);
        for (String json : List.of("null", "{}", "{\"organizationIds\":[]}", "{\"organizationIds\":[1]}",
                "{\"organizationIds\":[\"org-a\"],\"replace\":true}")) {
            var response = resource(true, true).addConnectionOrganizations("provider",
                    new java.io.ByteArrayInputStream(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            assertEquals(json, 400, response.getStatus());
            assertEquals("no-store", response.getHeaderString("Cache-Control"));
        }
        var denied = resource(false, false).addConnectionOrganizations("provider", new java.io.InputStream() {
            @Override public int read() { throw new AssertionError("Unauthorized body read"); }
        });
        assertEquals(403, denied.getStatus());
    }

    @Test
    public void restBrowseAndOrganizationSearchForwardFiltersAndKeepNoStore() {
        provider("shared", "shared", "oidc", Set.of("org-a", "org-b"));
        provider("single", "single", "saml", Set.of("org-a"));
        service(false);
        var resource = resource(true, true);
        var connections = resource.connections("org-a", false, "SHARED", 0, 1);
        assertEquals(200, connections.getStatus());
        assertEquals("no-store", connections.getHeaderString("Cache-Control"));
        var json = JsonSerialization.mapper.valueToTree(connections.getEntity());
        assertEquals(List.of("shared"), ids(json));
        assertEquals(1, json.path("total").asInt());
        var delegated = resource(false, true);
        var organizations = delegated.organizations(0, 1, "alpha");
        assertEquals(200, organizations.getStatus());
        assertEquals("no-store", organizations.getHeaderString("Cache-Control"));
        var orgJson = JsonSerialization.mapper.valueToTree(organizations.getEntity());
        assertTrue(orgJson.isArray());
        assertEquals("org-a", orgJson.get(0).path("id").asText());
        assertEquals(1, ((List<?>) delegated.organizations(0, 1).getEntity()).size());
    }

    @Test
    public void restBrowseEnforcesRoleAndScopeAndReturnsNoStoreForInvalidFilters() {
        service(false);
        var deniedRole = resource(false, false).connections("org-a", false, null, 0, 10);
        assertEquals(403, deniedRole.getStatus());
        assertEquals("no-store", deniedRole.getHeaderString("Cache-Control"));
        var deniedScope = resource(false, true).connections("org-b", false, null, 0, 10);
        assertEquals(403, deniedScope.getStatus());
        assertEquals("no-store", deniedScope.getHeaderString("Cache-Control"));
        var invalid = resource(true, true).connections("org-a", true, null, 0, 10);
        assertEquals(400, invalid.getStatus());
        assertEquals("no-store", invalid.getHeaderString("Cache-Control"));
        assertEquals(400, resource(true, true).organizations(0, 10, "x".repeat(256)).getStatus());
        assertEquals(0, storageScans);
    }

    private us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture catalogue;
    @org.junit.After public void closeCatalogue() { if (catalogue != null) catalogue.close(); }

    @Test public void directTargetLookupChecksScopeAndDelegatedAuthorityWithoutEnumeratingProviders() {
        var target = provider("chosen", "Chosen", "oidc", Set.of("org-a","org-b"));
        var service = service(false);
        assertEquals("chosen", service.target(owner, "org-a", "chosen").id());
        assertThrows(IdentityProviderSetupException.class, () -> service.target(delegate, "org-a", "chosen"));
        target.setOrganizationIds(Set.of("org-a"));
        assertThrows(IdentityProviderSetupException.class, () -> service.target(delegate, "org-a", "chosen"));
        target.getConfig().put(us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY, "true");
        assertEquals("chosen", service.target(delegate, "org-a", "chosen").id());
        assertThrows(IdentityProviderSetupException.class, () -> service.target(owner, null, "chosen"));
        assertEquals(0, storageScans);
    }

    private AdminSetupLinksResource resource(boolean owner, boolean permitted) {
        var realm = session.getContext().getRealm();
        var user = proxy(org.keycloak.models.UserModel.class, (p, m, a) -> "issuer");
        var authentication = new org.keycloak.services.resources.admin.AdminAuth(realm, null, user, null) {
            @Override public boolean hasRealmRole(String role) {
                assertEquals("manage-idp-setup-links", role); return permitted;
            }
        };
        var realmPermissions = proxy(org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator.class,
                (p, m, a) -> owner);
        var orgPermissions = proxy(org.keycloak.services.resources.admin.fgap.OrganizationPermissionEvaluator.class,
                (p, m, a) -> "org-a".equals(((OrganizationModel) a[0]).getId()));
        var permissions = proxy(org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator.class,
                (p, m, a) -> switch (m.getName()) {
                    case "adminAuth" -> authentication; case "realm" -> realmPermissions; case "orgs" -> orgPermissions;
                    default -> throw new AssertionError(m.getName());
                });
        return new AdminSetupLinksResource(session, permissions, new TestAudit());
    }

    private static class TestAudit extends org.keycloak.services.resources.admin.AdminEventBuilder {
        TestAudit() { super(null, null, null, "test", event()); }
        private static org.keycloak.events.admin.AdminEvent event() {
            var event = new org.keycloak.events.admin.AdminEvent();
            event.setAuthDetails(new org.keycloak.events.admin.AuthDetails()); return event;
        }
        @Override protected org.keycloak.services.resources.admin.AdminEventBuilder updateStore(KeycloakSession session) { return this; }
        @Override protected org.keycloak.services.resources.admin.AdminEventBuilder addListeners(KeycloakSession session) { return this; }
    }

    private IdentityProviderModel provider(String id, String alias, String type, Set<String> organizationIds) {
        var provider = new IdentityProviderModel();
        provider.setInternalId(id); provider.setAlias(alias); provider.setProviderId(type);
        provider.setOrganizationIds(organizationIds); provider.setEnabled(true);
        providers.add(provider);
        return provider;
    }

    private IdentityProviderSetupService service(boolean realmInvitations) {
        var storage = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getAllStream", "getByOrganization" -> {
                storageScans++;
                int first = a[1] == null ? 0 : (Integer) a[1];
                int max = a[2] == null ? Integer.MAX_VALUE : (Integer) a[2];
                yield providers.stream().filter(provider -> !m.getName().equals("getByOrganization")
                        || provider.getOrganizationIds().contains(a[0])).skip(first).limit(max);
            }
            case "getById" -> {
                providerReads.add((String) a[0]);
                yield providers.stream().filter(provider -> provider.getInternalId().equals(a[0])).findFirst().orElse(null);
            }
            default -> throw new AssertionError("Browser must not read mappers or mutate native providers: " + m.getName());
        });
        var orgProvider = proxy(OrganizationProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getAllStream" -> {
                organizationScans++;
                yield a == null ? organizations.stream() : organizations.stream().skip((int) a[2]).limit((int) a[3]);
            }
            case "getById" -> {
                organizationReads.add((String) a[0]);
                yield organizations.stream().filter(org -> org.getId().equals(a[0])).findFirst().orElse(null);
            }
            default -> throw new AssertionError(m.getName());
        });
        var realm = proxy(RealmModel.class, (p, m, a) -> m.getName().equals("isOrganizationsEnabled") ? organizationsEnabled : m.getName().equals("isAdminPermissionsEnabled") ? false : "realm");
        var context = proxy(KeycloakContext.class, (p, m, a) -> realm);
        var mapperQuery = proxy(TypedQuery.class, (p, m, a) -> m.getName().equals("getResultList") ? List.of() : p);
        var em = proxy(EntityManager.class, (p, m, a) -> switch (m.getName()) {
            case "find" -> {
                var entity = new IdentityProviderEntity(); entity.setInternalId((String) a[1]);
                entity.setRealmId("realm"); entity.setAlias("shared"); yield entity;
            }
            case "refresh" -> null;
            case "getCriteriaBuilder", "getMetamodel" -> {
                if (catalogue == null) catalogue = new us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture(providers, organizations);
                yield m.invoke(catalogue.em(), a);
            }
            case "createQuery" -> {
                if (a[0] instanceof jakarta.persistence.criteria.CriteriaQuery<?> query) yield catalogue.em().createQuery(query);
                String hql = (String) a[0];
                if (hql.contains(" from OrganizationEntity o") || hql.contains(" from IdentityProviderEntity p")
                        || hql.contains(" from OrganizationIdentityProviderEntity ")) {
                    if (catalogue == null) catalogue = new us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture(providers, organizations);
                    var actual = catalogue.em().createQuery(hql, (Class<?>) a[1]);
                    yield proxy(TypedQuery.class, (self, method, args) -> {
                        if (method.getName().equals("setParameter") && args[1] instanceof java.util.Collection<?> ids)
                            largestIdBinding = Math.max(largestIdBinding, ids.size());
                        Object value = method.invoke(actual, args);
                        return value == actual ? self : value;
                    });
                }
                yield mapperQuery;
            }
            default -> throw new AssertionError("Browser must not persist data: " + m.getName());
        });
        var jpa = proxy(JpaConnectionProvider.class, (p, m, a) -> em);
        var transactions = proxy(org.keycloak.models.KeycloakTransactionManager.class, (p, m, a) -> null);
        var factories = proxy(org.keycloak.models.KeycloakSessionFactory.class, (p, m, a) -> {
            if (m.getName().equals("getProviderFactoriesStream")) {
                if (a[0] != org.keycloak.broker.provider.IdentityProvider.class) return Stream.empty();
                var saml = trustOnlySaml ? new org.keycloak.broker.trust.DefaultTrustIdentityProviderFactory() {
                    @Override public String getId() { return "saml"; }
                } : new org.keycloak.broker.saml.SAMLIdentityProviderFactory();
                return Stream.of(new org.keycloak.broker.oidc.OIDCIdentityProviderFactory(), saml);
            }
            if (!m.getName().equals("getProviderFactory")) throw new AssertionError(m.getName());
            if (a[0] == customDirectory) return proxy(org.keycloak.provider.ProviderFactory.class, (fp, fm, fa) -> "jpa");
            if (a[0] == OrganizationProvider.class) return new org.keycloak.organization.jpa.JpaOrganizationProviderFactory();
            if (a[0] == IdentityProviderStorageProvider.class) return new org.keycloak.models.jpa.JpaIdentityProviderStorageProviderFactory();
            return null;
        });
        session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "identityProviders" -> storage;
            case "getKeycloakSessionFactory" -> factories;
            case "getTransactionManager" -> transactions;
            case "getProvider" -> a[0] == OrganizationProvider.class ? orgProvider
                    : a[0] == JpaConnectionProvider.class ? jpa : a[0] == IdentityProviderStorageProvider.class ? storage : null;
            default -> throw new AssertionError(m.getName());
        });
        return new IdentityProviderSetupService(session, new DeploymentPolicy(realmInvitations));
    }

    private static JsonNode browse(IdentityProviderSetupService service, SetupLinkActor actor, String organizationId,
            Boolean realmOnly, String search, Integer first, Integer max) {
        return JsonSerialization.mapper.valueToTree(service.listConnections(actor, organizationId, realmOnly, search, first, max));
    }

    private static List<OrganizationSummary> orgSearch(IdentityProviderSetupService service, SetupLinkActor actor,
            String search, Integer first, Integer max) {
        return service.listOrganizations(actor, search, first, max);
    }

    private static List<String> ids(JsonNode result) {
        List<String> ids = new ArrayList<>(); result.path("items").forEach(item -> ids.add(item.path("id").asText())); return ids;
    }

    private static List<String> strings(JsonNode array) {
        List<String> values = new ArrayList<>(); array.forEach(value -> values.add(value.asText())); return values;
    }

    private static OrganizationModel organization(String id, String name, String alias) {
        return proxy(OrganizationModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId" -> id; case "getName" -> name; case "getAlias" -> alias;
            case "getDomains" -> Stream.empty(); case "isEnabled" -> true;
            default -> throw new AssertionError(m.getName());
        });
    }

    private static void assertBadRequest(org.junit.function.ThrowingRunnable action) {
        assertEquals(Status.BAD_REQUEST, assertThrows(IdentityProviderSetupException.class, action).getStatus());
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
