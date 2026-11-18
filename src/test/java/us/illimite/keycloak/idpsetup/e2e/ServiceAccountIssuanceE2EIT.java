package us.illimite.keycloak.idpsetup.e2e;

import static org.junit.Assert.*;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import com.fasterxml.jackson.databind.JsonNode;

/** Native OAuth client credentials and organization FGAP, without an interactive issuer. */
public class ServiceAccountIssuanceE2EIT {
    private static KeycloakContainer container;
    private static Rest rest;
    private static String admin, realm, api, links, organization, foreignOrganization;
    private static JsonNode role;
    private static String authz;
    private static String organizationPolicyId;
    private static final List<String> authorizedSubjects = new java.util.ArrayList<>();
    private record Issuer(String token, String userId) {}

    @BeforeClass public static void start() {
        assertTrue("Docker is required for -Pe2e. Install the Docker CLI and start a reachable daemon, "
                + "or omit -Pe2e to run unit tests only.", KeycloakContainer.isDockerAvailable());
        container = new KeycloakContainer(); container.start();
        rest = new Rest(container.baseUrl()); admin = rest.adminToken();
        realm = "machine-issuer-" + UUID.randomUUID().toString().substring(0, 8);
        api = "/admin/realms/" + realm; links = api + "/idp-setup-links";
        status(201, rest.postJson("/admin/realms", admin, Rest.json(Map.of(
                "realm", realm, "enabled", true, "sslRequired", "none",
                "organizationsEnabled", true, "adminPermissionsEnabled", true))));
        organization = organization("acme"); foreignOrganization = organization("other");
        status(201, rest.postJson(api + "/roles", admin, Rest.json(Map.of("name", "manage-idp-setup-links"))));
        role = rest.get(api + "/roles/manage-idp-setup-links", admin).json();
        var permissionClients = rest.get(api + "/clients?clientId=admin-permissions", admin);
        status(200, permissionClients);
        authz = api + "/clients/" + permissionClients.json().get(0).path("id").asText() + "/authz/resource-server";
        status(201, rest.postJson(api + "/identity-provider/instances", admin, Rest.json(Map.of(
                "alias", "acme-oidc", "providerId", "oidc", "enabled", true,
                "config", Map.of("clientId", "customer", "clientSecret", "native-provider-secret",
                        "authorizationUrl", "https://idp.example.com/auth", "tokenUrl", "https://idp.example.com/token")))));
        status(204, rest.postJson(api + "/organizations/" + organization + "/identity-providers", admin, Rest.json("acme-oidc")));
    }

    @AfterClass public static void stop() {
        if (container != null) container.stop();
    }

    @Before public void authenticate() { admin = rest.adminToken(); }

    @Test public void scopedMachineCanIssueListDiscoverAndRevokeWithoutNativeProviderAdministration() {
        Issuer issuer = issuer(true, true);
        status(200, rest.get(api + "/organizations/" + organization, issuer.token()));
        var created = rest.postJson(links, issuer.token(), request(organization)); status(201, created);
        String id = created.json().path("id").asText(), ticket = created.json().path("ticket").asText();
        assertFalse(ticket.isBlank());
        assertTrue(created.json().path("setupUrl").asText().contains("#ticket=" + ticket));
        assertEquals(issuer.userId(), created.json().path("createdByUserId").asText());
        assertTrue(created.json().path("requireTwoSuccessfulTests").asBoolean());
        var listed = rest.get(links, issuer.token()); status(200, listed);
        assertFalse("Raw capability must never appear in list", listed.body.contains(ticket));
        JsonNode record = find(listed.json(), id);
        assertTrue(record.path("ticket").isNull() || record.path("ticket").isMissingNode());
        assertTrue(record.path("setupUrl").isNull() || record.path("setupUrl").isMissingNode());
        assertEquals(issuer.userId(), record.path("createdByUserId").asText());
        var orgs = rest.get(links + "/organizations", issuer.token()); status(200, orgs);
        assertEquals(1, orgs.json().size()); assertEquals(organization, orgs.json().get(0).path("id").asText());
        var targets = rest.get(links + "/targets?organizationId=" + organization, issuer.token()); status(200, targets);
        assertEquals("Native connections require owner approval for delegated updates", 0, targets.json().size());
        String targetPath = api + "/identity-provider/instances/acme-oidc";
        var nativeTarget = rest.get(targetPath, admin).json();
        String rotation = Rest.json(Map.of("purpose", "ROTATE_CREDENTIALS",
                "targetIdentityProviderId", nativeTarget.path("internalId").asText()));
        status(403, rest.postJson(links, issuer.token(), rotation));
        var optedIn = (com.fasterxml.jackson.databind.node.ObjectNode) nativeTarget.deepCopy();
        ((com.fasterxml.jackson.databind.node.ObjectNode) optedIn.path("config")).put("kc.setup.delegated-updates", "true");
        try {
            status(204, rest.putJson(targetPath, admin, optedIn.toString()));
            targets = rest.get(links + "/targets?organizationId=" + organization, issuer.token()); status(200, targets);
            assertEquals(1, targets.json().size());
            assertEquals("acme-oidc", targets.json().get(0).path("alias").asText());
            assertFalse(targets.body.contains("native-provider-secret")); assertFalse(targets.body.contains("https://idp.example.com"));
            var update = rest.postJson(links, issuer.token(), rotation); status(201, update);
            status(204, rest.delete(links + "/" + update.json().path("id").asText(), issuer.token()));
        } finally {
            status(204, rest.putJson(targetPath, admin, nativeTarget.toString()));
        }
        status(403, rest.get(api + "/identity-provider/instances", issuer.token()));
        status(403, rest.get(links + "/profiles", issuer.token()));
        status(204, rest.delete(links + "/" + id, issuer.token()));
        assertEquals("REVOKED", find(rest.get(links, issuer.token()).json(), id).path("status").asText());
    }

    @Test public void foreignOrganizationAndRealmWideOperationsAreDeniedToScopedMachine() {
        Issuer issuer = issuer(true, true);
        status(403, rest.postJson(links, issuer.token(), request(foreignOrganization)));
        status(403, rest.postJson(links, issuer.token(), Rest.json(Map.of("purpose", "CREATE"))));
        status(403, rest.get(links + "/targets?organizationId=" + foreignOrganization, issuer.token()));
        var foreign = rest.postJson(links, admin, request(foreignOrganization)); status(201, foreign);
        String foreignId = foreign.json().path("id").asText();
        var listed = rest.get(links, issuer.token()); status(200, listed);
        assertFalse(listed.body.contains(foreignId));
        status(403, rest.delete(links + "/" + foreignId, issuer.token()));
        assertEquals("ACTIVE", find(rest.get(links, admin).json(), foreignId).path("status").asText());
    }

    @Test public void pluginRoleAndNativeOrganizationPermissionAreBothRequired() {
        Issuer roleOnly = issuer(true, false);
        status(403, rest.postJson(links, roleOnly.token(), request(organization)));
        Issuer permissionOnly = issuer(false, true);
        status(403, rest.postJson(links, permissionOnly.token(), request(organization)));
        status(403, rest.get(links, permissionOnly.token()));
        status(401, rest.postJson(links, null, request(organization)));
    }

    private static Issuer issuer(boolean pluginRole, boolean permission) {
        String name = "link-service-" + UUID.randomUUID(), secret = UUID.randomUUID().toString();
        status(201, rest.postJson(api + "/clients", admin, Rest.json(Map.of(
                "clientId", name, "enabled", true, "publicClient", false, "secret", secret,
                "serviceAccountsEnabled", true, "standardFlowEnabled", false,
                "directAccessGrantsEnabled", false, "fullScopeAllowed", false, "protocol", "openid-connect",
                "defaultClientScopes", List.of("roles", "kc-admin-api")))));
        String clientId = rest.get(api + "/clients?clientId=" + name, admin).json().get(0).path("id").asText();
        var serviceUser = rest.get(api + "/clients/" + clientId + "/service-account-user", admin); status(200, serviceUser);
        String userId = serviceUser.json().path("id").asText();
        if (pluginRole) {
            status(204, rest.postJson(api + "/users/" + userId + "/role-mappings/realm", admin, Rest.json(List.of(role))));
            status(204, rest.postJson(api + "/clients/" + clientId + "/scope-mappings/realm", admin, Rest.json(List.of(role))));
            assertTrue("Assigned native service-account role", rest.get(api + "/users/" + userId + "/role-mappings/realm", admin).body.contains("manage-idp-setup-links"));
            assertTrue("Assigned native client role scope", rest.get(api + "/clients/" + clientId + "/scope-mappings/realm", admin).body.contains("manage-idp-setup-links"));
        }
        if (permission) {
            authorizedSubjects.add(userId);
            String policyBody = Rest.json(Map.of("name", "Organization link issuers", "type", "user",
                    "logic", "POSITIVE", "decisionStrategy", "UNANIMOUS", "users", authorizedSubjects));
            if (organizationPolicyId == null) {
                var policy = rest.postJson(authz + "/policy/user", admin, policyBody); status(201, policy);
                organizationPolicyId = policy.json().path("id").asText();
                status(201, rest.postJson(authz + "/permission/scope", admin, Rest.json(Map.of(
                        "name", "Organization link management", "type", "scope", "logic", "POSITIVE", "decisionStrategy", "UNANIMOUS",
                        "resourceType", "Organizations", "resources", List.of(organization),
                        "scopes", List.of("manage", "view"), "policies", List.of(organizationPolicyId)))));
            } else {
                // Extend one grant, rather than stacking competing native permission policies per test.
                status(201, rest.putJson(authz + "/policy/user/" + organizationPolicyId, admin, policyBody));
            }
        }
        var token = rest.send(HttpRequest.newBuilder(URI.create(container.baseUrl() + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(BodyPublishers.ofString(Rest.formEncode(Map.of("grant_type", "client_credentials", "client_id", name, "client_secret", secret)))).build());
        assertEquals("Client credentials grant", 200, token.status);
        String accessToken = token.json().path("access_token").asText();
        try {
            var claims = new com.fasterxml.jackson.databind.ObjectMapper().readTree(java.util.Base64.getUrlDecoder()
                    .decode(accessToken.split("\\.")[1]));
            assertEquals("Native token subject", userId, claims.path("sub").asText());
            assertTrue("Native Admin API scope is required", List.of(claims.path("scope").asText().split(" ")).contains("kc-admin-api"));
            String expectedAudience = container.baseUrl() + api;
            var audience = claims.path("aud");
            assertTrue("Native Admin API audience is required", audience.isArray()
                    ? java.util.stream.StreamSupport.stream(audience.spliterator(), false).anyMatch(value -> expectedAudience.equals(value.asText()))
                    : expectedAudience.equals(audience.asText()));
            if (pluginRole) assertTrue("Native token must include plugin realm role",
                    claims.path("realm_access").path("roles").toString().contains("manage-idp-setup-links"));
        } catch (java.io.IOException invalid) { throw new AssertionError(invalid); }
        return new Issuer(accessToken, userId);
    }

    private static String organization(String name) {
        status(201, rest.postJson(api + "/organizations", admin, Rest.json(Map.of(
                "name", name, "alias", name, "enabled", true, "domains", List.of(Map.of("name", name + ".example"))))));
        return rest.get(api + "/organizations?search=" + name, admin).json().get(0).path("id").asText();
    }
    private static String request(String org) {
        return Rest.json(Map.of("purpose", "CREATE", "organizationId", org, "requireTwoSuccessfulTests", true));
    }
    private static JsonNode find(JsonNode records, String id) {
        for (var record : records.path("items")) if (id.equals(record.path("id").asText())) return record;
        throw new AssertionError("Link missing: " + id);
    }
    private static void status(int expected, Rest.Resp response) {
        assertEquals(response.body, expected, response.status);
    }
}
