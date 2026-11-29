package us.illimite.keycloak.idpsetup.repositories.workspace;

import static org.junit.Assert.*;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Test;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import us.illimite.keycloak.idpsetup.models.workspace.WorkspaceModels;
import us.illimite.keycloak.idpsetup.repositories.workspace.WorkspaceRepositoryTest.Database;
import us.illimite.keycloak.idpsetup.services.invitations.IdentityProviderSetupService;

public class WorkspaceConnectionsTest {
    @Test
    public void connectionIdSearchFindsTheExactTargetAcrossDuplicateAliases() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.connection("exact-target", "a", "same", "oidc", true, Map.of());
            db.connection("other-target", "b", "same", "oidc", true, Map.of()); db.flush();
            var page = connections(db.repository, null, null, null, false, "EXACT-TARGET", 0, 1);
            assertEquals(1, page.path("total").asInt()); assertEquals("exact-target", id(page, 0));
            assertEquals("a", page.path("items").get(0).path("realm").path("id").asText());
            assertEquals(0, connections(db.repository, Set.of("b"), null, null, false, "exact-target", 0, 20).path("total").asInt());
        }
    }

    @Test
    public void scopeDraftAndSupportedProtocolsAreFilteredBeforeCountAndPaging() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.connection("draft", "a", "aaa", "oidc", false, Map.of(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY, ""));
            db.connection("social", "a", "aaa", "google", true, Map.of());
            db.connection("private", "b", "aaa", "oidc", true, Map.of());
            db.connection("one", "a", "same", "oidc", true, Map.of("clientSecret", "private-secret"));
            db.connection("two", "a", "same", "saml", false, Map.of()); db.flush();
            var first = connections(db.repository, Set.of("a"), null, null, false, null, 0, 1);
            assertEquals(2, first.path("total").asInt()); assertEquals("one", id(first, 0));
            assertEquals("two", id(connections(db.repository, Set.of("a"), null, null, false, null, 1, 1), 0));
            assertEquals(0, connections(db.repository, Set.of("a"), "b", null, false, null, 0, 20).path("total").asInt());
            assertEquals(0, connections(db.repository, Set.of(), null, null, false, null, 0, 20).path("total").asInt());
            assertEquals(0, connections(db.repository, Set.of("missing"), null, null, false, null, 0, 20).path("total").asInt());
            assertEquals(3, connections(db.repository, null, null, null, false, null, 0, 20).path("total").asInt());
            assertFalse(first.toString().contains("private-secret"));
        }
    }

    @Test
    public void sharedConnectionsHaveOneRowAndExactInternalIdRealmAndOrganizationMetadata() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.organization("acme", "Acme", "a"); db.organization("eu", "Europe", "a"); db.organization("foreign", "Private", "b");
            db.connection("one", "a", "same", "oidc", true, Map.of());
            db.connection("two", "b", "same", "oidc", true, Map.of());
            db.connection("zero", "a", "zero", "saml", false, Map.of());
            db.associate("one", "acme"); db.associate("one", "eu"); db.associate("two", "foreign"); db.flush();
            var all = connections(db.repository, null, null, null, false, null, 0, 20);
            assertEquals(3, all.path("total").asInt());
            var one = all.path("items").get(0);
            assertEquals("one", one.path("connection").path("id").asText());
            assertEquals("alpha", one.path("realm").path("name").asText());
            assertEquals(List.of("acme", "eu"), new ObjectMapper().convertValue(one.path("connection").path("organizationIds"), List.class));
            assertEquals("Acme", one.path("organizations").get(0).path("name").asText());
            assertTrue(one.path("connection").path("shared").asBoolean());
            assertEquals("beta", all.path("items").get(1).path("realm").path("name").asText());
            assertEquals(1, connections(db.repository, Set.of("a"), null, "eu", false, null, 0, 1).path("total").asInt());
            assertEquals(0, connections(db.repository, Set.of("a"), null, "foreign", false, null, 0, 20).path("total").asInt());
            var onlyRealm = connections(db.repository, Set.of("a"), null, null, true, null, 0, 20);
            assertEquals(1, onlyRealm.path("total").asInt()); assertEquals("zero", id(onlyRealm, 0));
            assertEquals(0, onlyRealm.path("items").get(0).path("organizations").size());
        }
    }

    @Test
    public void searchTreatsWildcardsLiterallyAndPayloadLoadsNoCredentialEntities() {
        try (var db = new Database()) {
            db.realm("a", "alpha");
            db.connection("literal", "a", "100%_!", "oidc", true, Map.of("clientSecret", "private-secret", "password", "private-password"));
            db.connection("ordinary", "a", "100xyz", "oidc", true, Map.of()); db.flush();
            for (String search : List.of("%", "_", "!", "DISPLAY 100%")) {
                db.factory.getStatistics().clear();
                var page = connections(db.repository, Set.of("a"), null, null, false, search, 0, 20);
                assertEquals(1, page.path("total").asInt()); assertEquals("literal", id(page, 0));
                assertEquals(0, db.factory.getStatistics().getEntityLoadCount());
                assertEquals(0, db.factory.getStatistics().getCollectionLoadCount());
                var summary = page.path("items").get(0).path("connection");
                assertEquals(12, summary.size()); assertTrue(summary.path("provisioningState").isNull()); assertFalse(page.toString().contains("private-"));
                assertFalse(summary.has("config"));
            }
        }
    }

    @Test
    public void foreignAssociationsNeverLeakAndCannotAuthorizeWrites() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta"); db.organization("private", "Private", "b");
            db.connection("one", "a", "same", "oidc", true, Map.of()); db.associate("one", "private"); db.flush();
            var page = connections(db.repository, Set.of("a"), null, null, false, null, 0, 20);
            var item = page.path("items").get(0);
            assertEquals(0, item.path("organizations").size()); assertEquals(0, item.path("connection").path("organizationIds").size());
            assertFalse(item.path("connection").path("updateAllowed").asBoolean());
            assertFalse(item.path("connection").path("linkOrganizationsAllowed").asBoolean());
            assertFalse(page.toString().contains("Private"));
            assertEquals(0, connections(db.repository, Set.of("a"), null, "private", false, null, 0, 20).path("total").asInt());
            assertEquals(0, connections(db.repository, Set.of("a"), null, null, true, null, 0, 20).path("total").asInt());
        }
    }

    @Test
    public void twentyRowsAtScaleReadOnlyThePageAndItsAssociations() {
        try (var db = new Database()) {
            for (int i = 0; i < 1200; i++) {
                String realm = "r-" + i; db.realm(realm, "Tenant " + i);
                String provider = "p-" + i; db.connection(provider, realm, String.format("connection-%04d", i), "oidc", true, Map.of("clientSecret", "secret"));
                for (int n = 0; n < 3; n++) { String org = realm + "-" + n; db.organization(org, "Customer " + n, realm); db.associate(provider, org); }
            }
            db.flush(); db.factory.getStatistics().clear();
            var page = connections(db.repository, null, null, null, false, "connection", 1000, 20);
            assertEquals(1200, page.path("total").asInt()); assertEquals(20, page.path("items").size());
            assertEquals("p-1000", id(page, 0));
            long readRows = java.util.Arrays.stream(db.factory.getStatistics().getQueries())
                    .mapToLong(query -> db.factory.getStatistics().getQueryStatistics(query).getExecutionRowCount()).sum();
            assertTrue("Only the page, 20 realms, 60 associations and count may be read: " + readRows, readRows <= 101);
            assertEquals(0, db.factory.getStatistics().getEntityLoadCount());
            assertEquals(0, db.factory.getStatistics().getCollectionLoadCount());
        }
    }

    @Test
    public void connectionsCarryProvisioningStateAndTokenExpiryOnlyWhenTheFeatureIsOn() {
        try (var db = new Database()) {
            db.realm("a", "alpha");
            db.connection("provisioned", "a", "acme", "saml", true, Map.of());
            db.connection("plain", "a", "plain", "oidc", true, Map.of());
            db.provisioning("scim-old", "a", "provisioned", "DISABLED", 50L);
            db.provisioning("scim-1", "a", "provisioned", "ACTIVE", 100L);
            db.credential("current", "scim-1", 1_900_000_000L, false);
            db.credential("revoked", "scim-1", 2_000_000_000L, true);
            db.flush();
            var page = connections(db.provisioningRepository(), null, null, null, false, null, 0, 20);
            var provisioned = byId(page, "provisioned").path("connection");
            assertEquals("ACTIVE", provisioned.path("provisioningState").asText());
            assertEquals("scim-1", provisioned.path("provisioningConnectionId").asText());
            assertEquals(1_900_000_000L, provisioned.path("provisioningTokenExpiresAt").asLong());
            assertFalse("a provisioned connection cannot be shared", provisioned.path("linkOrganizationsAllowed").asBoolean());
            assertTrue(byId(page, "plain").path("connection").path("provisioningState").isNull());
            var off = connections(db.repository, null, null, null, false, null, 0, 20);
            assertTrue(byId(off, "provisioned").path("connection").path("provisioningState").isNull());
        }
    }

    private static JsonNode byId(JsonNode page, String id) {
        for (JsonNode item : page.path("items")) if (id.equals(item.path("connection").path("id").asText())) return item;
        throw new AssertionError("missing " + id);
    }

    static JsonNode connections(WorkspaceRepository repository, Set<String> realms, String realm, String organization,
            boolean realmOnly, String search, int first, int max) {
        return new ObjectMapper().valueToTree(repository.connections(new WorkspaceModels.Scope(realms), realm,
                organization, realmOnly, search, first, max));
    }
    static String id(JsonNode page, int index) { return page.path("items").get(index).path("connection").path("id").asText(); }
}
