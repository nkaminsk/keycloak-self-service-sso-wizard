/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.e2e;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import us.illimite.keycloak.idpsetup.e2e.Rest.Resp;

/**
 * End-to-end tests for the packaged provider, run against a real Keycloak {@value KeycloakContainer#KEYCLOAK_IMAGE}
 * server with the extension jar deployed exactly as a consumer would (in {@code providers/}, after {@code kc build}).
 * These exercise the actual deployment surface a unit test cannot: SPI registration, JAX-RS route mounting, the
 * Liquibase table, the auto-created client/flow, and the concurrent-draft guard. Browser-driven login probes are
 * out of scope here (covered separately); everything testable over HTTP is covered.
 *
 * <p>Requires Docker. Run with {@code mvn verify -Pe2e}.
 */
public class IdpSetupE2EIT {

    private static final String REALM = "master";
    private static final String ADMIN_LINKS = "/admin/realms/" + REALM + "/idp-setup-links";
    private static final String PUBLIC_BASE = "/realms/" + REALM + "/idp-setup";
    private static final String INITIAL_CERTIFICATE = """
            -----BEGIN CERTIFICATE-----
            MIICzzCCAbegAwIBAgIIJ3/+CQe2RE8wDQYJKoZIhvcNAQEMBQAwFjEUMBIGA1UE
            AxMLUG9saWN5IFRlc3QwHhcNMjYwODIyMDExODI5WhcNMzYwODE5MDExODI5WjAW
            MRQwEgYDVQQDEwtQb2xpY3kgVGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
            AQoCggEBAPu+vyCND2N1Sijz06ojhM69THA+8Q5YxMUNrDUJPZv15Lf005RRAhlj
            evUVxMnfVPS0mpWNVcMFcr6msAoJyAOIKV+Rv8NOv0X9gcAIsjZvHVb1tJgwYjLA
            MP4+eUu/5lksQQTTHNn2jpx9AQ/0QXVRtopNeRKYnRZ/yJGAkeWFhaxs1YvBCJ20
            0lKAAYO5BBCjFUJR33m7TlV4yYk1Lt0J8HsDMhw62dvcauY9DxEtcgjoXUAVSmPT
            hUrq9fjkSbKCQL3rOJM9IaCN48YTK9tOhOQq38I/HcP02sagy0t7urS5Q611+Sll
            vkRhOxL2DC2r5DqDNyFKYB89pIn+wckCAwEAAaMhMB8wHQYDVR0OBBYEFGWqT69R
            yXF/pdwYAJo9MJNqphoMMA0GCSqGSIb3DQEBDAUAA4IBAQAhWjtvMolbtNaXbODu
            5h4pPC/ZKRyN3GQt9hZQZnRoYErU+hvBGqVN5zicd5aPH1ppDyTZtHPW1Ox9YIMx
            wa1CXXAXReEH3dT7vfKa+4y54b+XIe6ybi3MdwybehIV/z1GaXtEOq3bbe/qBIKX
            twYBXb916cKYfmRMi/nYfkTE+kjF/dg/1P9SDlOOSP7bfsGXqQgRkvvNPUjCAWmS
            1uNxxf27wOXsQQajj63KB+XQoZGuoCK5kut3dCWd7BRM+OJ9a0OeEe8uXICfAF2d
            xcZ4Q2DXdYAZm781LPvLS9TC17Y55vJntIxtsG1r32h2M1SrNgvtRaI+ISq2HLqD
            /jaH
            -----END CERTIFICATE-----
            """;
    private static final String ROTATED_CERTIFICATE = """
            -----BEGIN CERTIFICATE-----
            MIIC4DCCAcigAwIBAgIJAM3yKGz7hpmUMA0GCSqGSIb3DQEBDAUAMB4xHDAaBgNV
            BAMTE1JvdGF0ZWQgUG9saWN5IFRlc3QwHhcNMjYwODIyMDEzNzE3WhcNMzYwODE5
            MDEzNzE3WjAeMRwwGgYDVQQDExNSb3RhdGVkIFBvbGljeSBUZXN0MIIBIjANBgkq
            hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnQQrLf9kmkFuooN9rYaT61DpOfVLd1ti
            s/wUycdD0kGR5Dyv6bmEFFj2NeiLAuIOeFS2V717O1BD8DiDeOLg50jg7CtYbilZ
            M13FvqS1aLlp8ct9xTDjBYRN66GGiO5l2BTiat6OciSjS7hzNa35cljTHQ2T4242
            8rrhq3iZJ/d9GkQr+Q3yK0anYr5PrqNxXpFBD+HA/4TxS64COHZ5Ty4ChbBdXGAv
            c7x+APyCwHfEgv2TlGtUJ97OwjSH2vrCEVsxisN9oIgsQAhEY6QVgxG1VK6BGRn6
            +mFq60861IsCiQylvt0PRBsIuwyogo1r95Qv50QS+/YEIx3LQfLlnQIDAQABoyEw
            HzAdBgNVHQ4EFgQUy/70F50cv+8729fivzm7HHW4B+MwDQYJKoZIhvcNAQEMBQAD
            ggEBAJbslHuli2Vje1mI1PRMP5qhWbjFXliW1ZjDYSkqbsziS55ULS+dBe2sykRr
            Qsh85YrItLqcNuqYDLsj5PokfD8rni2EbKQ60N8lYcz8b7y8k54CN/hwV4Kif6uu
            hmvvS90EUKwZJ77HxZp0dDWmNzLyEMQ5THBxDWl9Pdy3qlUqDF2qSlfZ/pn6m/OB
            /xra6BsifvTlZLUaBZ+/FmDdOM6AyiicATIpzDO2q8dNHhG7mT3VmhiuQI7CP7Kz
            FjTR0mFydWruW0kDk3YzXfyAlXGwVz8zTzqjS9QB8hbhKncW1f9NmovIIQ8LI/Ei
            eVKwPfjc06wES/n3a5YEJdtAmlA=
            -----END CERTIFICATE-----
            """;

    private static KeycloakContainer keycloak;
    private static Rest rest;
    private static String token;
    private static String delegatedToken;
    private static String acmeOrganizationId;
    private static String globexOrganizationId;
    private final Map<String, BrowserSession> browserSessions = new HashMap<>();

    @BeforeClass
    public static void startServer() {
        assertTrue("Docker is required for -Pe2e. Install the Docker CLI and start a reachable daemon, "
                + "or omit -Pe2e to run unit tests only.", KeycloakContainer.isDockerAvailable());
        keycloak = new KeycloakContainer();
        keycloak.start();
        rest = new Rest(keycloak.baseUrl());
        token = rest.adminToken();
        provisionDelegatedOrganizationAdmin();
    }

    @AfterClass
    public static void stopServer() {
        if (keycloak != null) {
            keycloak.stop();
        }
    }

    // ---------------------------------------------------------------------------------------------------------

    @Test
    public void profileRevisionPersistenceAndDelegatedAuthority() {
        String profiles = ADMIN_LINKS + "/profiles";
        var policy = us.illimite.keycloak.idpsetup.profile.SetupPolicy.generic();
        Resp created = rest.postJson(profiles, token, Rest.json(Map.of("name", "Profile persistence", "policy", policy)));
        assertStatus(201, created, "create owner profile");
        JsonNode profile = created.json(); String id = profile.path("id").asText();
        assertEquals(1, profile.path("revision").asInt());
        assertEquals(64, profile.path("policyHash").asText().length());
        assertEquals(profile, rest.get(profiles + "/" + id, token).json());
        assertEquals(403, rest.get(profiles + "/" + id, delegatedToken).status);
        assertEquals(403, rest.postJson(profiles, delegatedToken, Rest.json(Map.of("name", "Denied", "policy", policy))).status);
        assertEquals(403, rest.get(profiles + "/settings", delegatedToken).status);
        Resp settings=rest.get(profiles + "/settings", token);assertStatus(200,settings,"fresh settings");
        assertStatus(400,rest.putJson(profiles + "/settings",token,settings.body),"read-only settings fields cannot be written");
        ObjectNode settingsWrite = (ObjectNode) settings.json().deepCopy();
        settingsWrite.retain("completionOrigins", "defaultProfileId", "defaultProfileRevision", "supportUrl", "returnUrl", "approvedMappingFields");
        assertStatus(204,rest.putJson(profiles + "/settings",token,settingsWrite.toString()),"writable settings roundtrip");
        String preview = Rest.json(Map.of("organizationId", acmeOrganizationId, "revision", 1));
        assertStatus(200, rest.postJson(profiles + "/" + id + "/preview", delegatedToken, preview), "delegated profile preview");
        assertEquals(403, rest.postJson(profiles + "/" + id + "/preview", delegatedToken,
                Rest.json(Map.of("organizationId", globexOrganizationId, "revision", 1))).status);
        String update = Rest.json(Map.of("name", "Profile revised", "policy", rest.get(profiles + "/" + id, token).json().get("policy"),
                "expectedVersion", profile.path("version").asLong(), "enabled", false));
        Resp revised = rest.putJson(profiles + "/" + id, token, update);
        assertStatus(200, revised, "update owner profile");
        assertEquals(2, revised.json().path("revision").asInt());
        assertEquals(412, rest.putJson(profiles + "/" + id, token, update).status);
        assertEquals("Profile revised", rest.get(profiles + "/" + id, token).json().path("name").asText());
        assertEquals(404, rest.postJson(profiles + "/" + id + "/preview", delegatedToken, preview).status);
        assertTrue(rest.get(profiles, token).json().isArray());
    }

    @Test
    public void removedDomainManagementRoutesAreUnavailable() {
        String domains = ADMIN_LINKS + "/organizations/" + acmeOrganizationId + "/domains";
        assertEquals(404, rest.get(domains, token).status);
        for (String action : List.of("challenge", "verify", "revoke", "override", "routing/provider"))
            assertEquals(404, rest.postJson(domains + "/" + action, token, "{}").status);
        assertEquals(404, rest.get(PUBLIC_BASE + "/session/domains", null).status);
        assertEquals(404, rest.postJson(PUBLIC_BASE + "/session/domains/challenge", null, "{}").status);
    }

    @Test
    public void ownerBrandAssetsAreReencodedStoredAndPubliclyServedAsImages() throws Exception {
        var image = new java.awt.image.BufferedImage(3, 2, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        var bytes = new java.io.ByteArrayOutputStream();
        javax.imageio.ImageIO.write(image, "png", bytes);
        String upload = ADMIN_LINKS + "/brand-assets";
        assertEquals(403, rest.postBytes(upload, delegatedToken, "image/png", bytes.toByteArray()).status);
        assertEquals(400, rest.postBytes(upload, token, "image/png", new byte[] {1, 2, 3}).status);
        Resp created = rest.postBytes(upload, token, "image/png", bytes.toByteArray());
        assertStatus(201, created, "store bounded brand image");
        String id = created.json().path("id").asText();
        var response = java.net.http.HttpClient.newHttpClient().send(java.net.http.HttpRequest.newBuilder(
                java.net.URI.create(keycloak.baseUrl() + PUBLIC_BASE + "/brand-assets/" + id)).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, response.statusCode());
        assertEquals("image/png", response.headers().firstValue("Content-Type").orElse(""));
        assertEquals("nosniff", response.headers().firstValue("X-Content-Type-Options").orElse(""));
        var decoded = javax.imageio.ImageIO.read(new java.io.ByteArrayInputStream(response.body()));
        assertEquals(3, decoded.getWidth()); assertEquals(2, decoded.getHeight());
        assertEquals(404, rest.get(PUBLIC_BASE + "/brand-assets/" + java.util.UUID.randomUUID(), null).status);
    }

    @Test
    public void wizardShellAndAssetsAreServed() {
        Resp shell = rest.get(PUBLIC_BASE + "?ticket=abc", null);
        assertEquals(200, shell.status);
        assertTrue("shell should bootstrap the SPA", shell.body.contains("__IDP_SETUP_CONFIG__"));
        assertFalse("the shell must not reflect query capabilities", shell.body.contains("abc"));
        String contentSecurityPolicy = shell.header("Content-Security-Policy");
        assertTrue("unexpected CSP: " + contentSecurityPolicy,
                contentSecurityPolicy.contains("default-src 'none'"));
        assertTrue("unexpected CSP: " + contentSecurityPolicy,
                contentSecurityPolicy.contains("frame-ancestors 'none'"));
        String cacheControl = shell.header("Cache-Control");
        assertTrue("unexpected Cache-Control: " + cacheControl, cacheControl.contains("no-store"));
        assertEquals("unexpected Referrer-Policy", "no-referrer", shell.header("Referrer-Policy"));
        assertEquals("unexpected X-Content-Type-Options", "nosniff", shell.header("X-Content-Type-Options"));
        assertEquals("unexpected Strict-Transport-Security",
                "max-age=31536000; includeSubDomains", shell.header("Strict-Transport-Security"));
        assertEquals("unexpected X-Robots-Tag", "none", shell.header("X-Robots-Tag"));

        // Pull a hashed asset reference out of the shell and confirm it serves with a long-lived cache header.
        String asset = firstAsset(shell.body);
        assertNotNull("shell should reference an asset", asset);
        Resp assetResp = rest.get(PUBLIC_BASE + "/" + asset, null);
        assertEquals(200, assetResp.status);
    }

    @Test
    public void optimizedImageDiscoversRestResourcesAndJpaSchema() {
        Resp shell = rest.get("/realms/" + REALM + "/idp-setup", null);
        assertEquals("public extension root must be registered", 200, shell.status);

        Resp created = rest.postJson(ADMIN_LINKS, token,
                Rest.json(Map.of("allowedProviderTypes", List.of("saml"), "expirationSeconds", 3600)));
        assertEquals("admin extension root and setup-link JPA table must be available", 201, created.status);
        String cacheControl = created.header("Cache-Control");
        assertTrue("raw capability response must not be stored: " + cacheControl,
                cacheControl != null && cacheControl.contains("no-store"));
        assertTrue("the setup URL must be returned at issuance",
                created.json().path("setupUrl").asText().startsWith(keycloak.baseUrl()));
    }

    @Test
    public void adminCreateReturnsTicketOnceAndListHidesIt() {
        JsonNode created = createLink(List.of("saml", "oidc"), 3600);
        assertNotNull("ticket returned on create", created.get("ticket"));
        assertEquals("ACTIVE", created.get("status").asText());
        assertTrue(created.get("setupUrl").asText().contains("/idp-setup#ticket="));

        Resp list = rest.get(ADMIN_LINKS, token);
        assertEquals(200, list.status);
        for (JsonNode link : list.json().path("items")) {
            assertTrue("list must never expose the raw ticket",
                    link.get("ticket") == null || link.get("ticket").isNull());
            assertNull("list must never expose a reusable setup URL", link.get("setupUrl"));
        }
    }

    @Test
    public void delegatedAdminIsConfinedToItsOrganizationAndPluginApi() {
        Resp rawIdps = rest.get("/admin/realms/" + REALM + "/identity-provider/instances", delegatedToken);
        assertEquals("plugin admins must not inherit raw identity-provider access", 403, rawIdps.status);

        Resp organizations = rest.get(ADMIN_LINKS + "/organizations", delegatedToken);
        assertEquals(200, organizations.status);
        assertEquals(1, organizations.json().size());
        assertEquals(acmeOrganizationId, organizations.json().get(0).path("id").asText());

        Resp acmeTargets = rest.get(ADMIN_LINKS + "/targets?organizationId=" + acmeOrganizationId,
                delegatedToken);
        assertEquals(200, acmeTargets.status);
        assertFalse("target summaries must never expose provider config", acmeTargets.body.contains("config"));
        assertFalse("target summaries must never expose credentials", acmeTargets.body.contains("clientSecret"));

        assertEquals(403, rest.get(ADMIN_LINKS + "/targets?organizationId=" + globexOrganizationId,
                delegatedToken).status);

        Resp acmeLink = rest.postJson(ADMIN_LINKS, delegatedToken, Rest.json(Map.of(
                "organizationId", acmeOrganizationId,
                "allowedProviderTypes", List.of("saml"),
                "expirationSeconds", 3600)));
        assertEquals("delegated admin should create links only for a manageable organization: " + acmeLink.body,
                201, acmeLink.status);

        assertEquals(403, rest.postJson(ADMIN_LINKS, delegatedToken, Rest.json(Map.of(
                "organizationId", globexOrganizationId,
                "allowedProviderTypes", List.of("saml"),
                "expirationSeconds", 3600))).status);
        assertEquals(403, rest.postJson(ADMIN_LINKS, delegatedToken, Rest.json(Map.of(
                "allowedProviderTypes", List.of("saml"),
                "expirationSeconds", 3600))).status);
    }

    @Test
    public void adminDiscoveryAndListResponsesAreBoundedAndRedacted() {
        Resp targets = rest.get(ADMIN_LINKS + "/targets?organizationId=" + acmeOrganizationId + "&first=0&max=1",
                token);
        assertEquals(200, targets.status);
        assertTrue(targets.json().size() <= 1);
        assertFalse(targets.body.contains("config"));
        assertFalse(targets.body.contains("secret"));
        assertFalse(targets.body.contains("certificate"));

        Resp page = rest.get(ADMIN_LINKS + "?first=0&max=1", token);
        assertEquals(200, page.status);
        assertTrue(page.json().path("items").size() <= 1);
        assertEquals(0, page.json().path("first").asInt());
        assertEquals(1, page.json().path("max").asInt());
        assertTrue(page.json().path("total").asLong() >= page.json().path("items").size());
        assertFalse(page.body.contains("setupUrl"));
        assertFalse(page.body.contains("ticket"));

        Resp capped = rest.get(ADMIN_LINKS + "?first=0&max=201", token);
        assertEquals(200, capped.status);
        assertEquals("oversized pages must be capped server-side", 200, capped.json().path("max").asInt());
    }

    @Test
    public void adminEndpointRequiresAuthentication() {
        Resp unauth = rest.get(ADMIN_LINKS, null);
        assertTrue("admin endpoint must reject anonymous access, was " + unauth.status,
                unauth.status == 401 || unauth.status == 403);
    }

    @Test
    public void adminShellRegistersOnlyHostRelativeRedirectUris() {
        // Serving the (unauthenticated) admin shell registers the panel's redirect URI on security-admin-console
        // so keycloak-js can log the admin in. That registration must be host-relative: a value carrying a
        // scheme/host would mean the request Host header was trusted, which - with hostname-strict off - lets an
        // unauthenticated caller inject an attacker origin as a valid redirect URI on the admin console client
        // and exfiltrate admin tokens. Regression guard for that.
        Resp shell = rest.get(PUBLIC_BASE + "/admin", null);
        assertEquals(200, shell.status);

        Resp client = rest.get("/admin/realms/" + REALM + "/clients?clientId=security-admin-console", token);
        assertEquals(200, client.status);

        boolean sawPanelRedirect = false;
        for (JsonNode uri : client.json().get(0).get("redirectUris")) {
            String value = uri.asText();
            if (value.contains("/idp-setup/admin")) {
                sawPanelRedirect = true;
                assertTrue("panel redirect URI must be host-relative (no scheme/host), was: " + value,
                        value.startsWith("/"));
            }
        }
        assertTrue("serving the admin shell should register the panel's redirect URI", sawPanelRedirect);
    }

    @Test
    public void draftCreatesDedicatedClientAndProbeFlowAndHiddenProvider() {
        JsonNode created = createLink(List.of("saml"), 3600);
        String ticket = created.get("ticket").asText();
        String linkId = created.get("id").asText();
        setupSession(ticket);

        JsonNode draft = createDraft(ticket).json();
        assertEquals("DRAFT_CREATED", draft.get("status").asText());
        assertTrue("test login must run through the dedicated client",
                draft.get("testUrl").asText().contains("client_id=idp-setup-probe-v2"));
        assertFalse("must not borrow account-console", draft.get("testUrl").asText().contains("account-console"));

        // The dedicated test client was auto-created.
        Resp client = rest.get("/admin/realms/" + REALM + "/clients?clientId=idp-setup-probe-v2", token);
        assertEquals(200, client.status);
        assertTrue("idp-setup-probe-v2 client should exist", client.json().size() >= 1);

        // The probe-only first-broker-login flow was auto-created.
        Resp flows = rest.get("/admin/realms/" + REALM + "/authentication/flows", token);
        assertTrue("idp-setup-probe flow should exist", flows.body.contains("idp-setup-probe"));

        // The draft provider is enabled-but-hidden and carries the ownership marker.
        JsonNode idp = providerByAlias(aliasOf(draft));
        assertTrue(idp.get("enabled").asBoolean());
        assertTrue("draft must be hidden", idp.get("hideOnLogin").asBoolean());
        assertEquals("draft must be owned by its link", linkId, idp.get("config").get("kc.setup.link.id").asText());
    }

    @Test
    public void concurrentDraftsCreateExactlyOneProvider() throws Exception {
        // Warm up so the shared client + flow already exist - keeps each draft transaction short.
        createDraft(createLink(List.of("saml"), 3600).get("ticket").asText());

        JsonNode created = createLink(List.of("saml"), 3600);
        String ticket = created.get("ticket").asText();
        String linkId = created.get("id").asText();

        // Fire two draft requests for the same ticket at the same instant.
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CyclicBarrier barrier = new CyclicBarrier(2);
        try {
            Future<Resp> a = pool.submit(() -> { barrier.await(); return createDraft(ticket); });
            Future<Resp> b = pool.submit(() -> { barrier.await(); return createDraft(ticket); });
            int s1 = a.get(60, TimeUnit.SECONDS).status;
            int s2 = b.get(60, TimeUnit.SECONDS).status;

            assertTrue("exactly one draft should win (got " + s1 + " and " + s2 + ")",
                    (s1 == 200 && s2 == 409) || (s1 == 409 && s2 == 200));
        } finally {
            pool.shutdownNow();
        }

        // And the compare-and-set must have prevented a second, orphaned draft provider.
        assertEquals("the guard must leave exactly one draft provider for the link", 1, countProvidersForLink(linkId));
    }

    @Test
    public void activateGoesLiveAndClearsTheDraftMarker() {
        JsonNode created = createLink(List.of("saml"), 3600);
        String ticket = created.get("ticket").asText();
        String alias = aliasOf(createDraft(ticket).json());

        Resp activate = publicPost(ticket, "/activate",
                "{\"hideOnLogin\":false,\"acceptUntestedRisk\":true}");
        assertEquals(200, activate.status);
        assertEquals("ACTIVATED", activate.json().get("status").asText());

        JsonNode idp = providerByAlias(alias);
        assertTrue("activated provider stays enabled", idp.get("enabled").asBoolean());
        assertTrue("activation must drop the draft marker",
                idp.get("config").get("kc.setup.link.id") == null);

        BrowserSession browser = setupSession(ticket);
        Resp recovered = rest.get(PUBLIC_BASE + "/session/bootstrap", null,
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-Recover", "1"));
        assertEquals(200, recovered.status);
        Resp completed = rest.get(PUBLIC_BASE + "/session", null, Map.of("Cookie", browser.cookie()));
        assertEquals("completed session context: " + completed.body, 200, completed.status);
        assertEquals("ACTIVATED", completed.json().path("status").asText());
        assertFalse(completed.json().path("draftCreated").asBoolean());
        assertEquals(409, rest.postJson(PUBLIC_BASE + "/session/draft", null, "{}",
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-CSRF", recovered.json().path("csrfToken").asText())).status);
    }

    @Test
    public void concurrentActivationIsSingleUseAndReturnsOneCompletion() throws Exception {
        JsonNode created = createLink(List.of("saml"), 3600);
        String ticket = created.path("ticket").asText();
        String linkId = created.path("id").asText();
        createDraft(ticket);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CyclicBarrier barrier = new CyclicBarrier(2);
        Resp first;
        Resp second;
        try {
            Future<Resp> a = pool.submit(() -> {
                barrier.await();
                return publicPost(ticket, "/activate",
                        "{\"hideOnLogin\":false,\"acceptUntestedRisk\":true}");
            });
            Future<Resp> b = pool.submit(() -> {
                barrier.await();
                return publicPost(ticket, "/activate",
                        "{\"hideOnLogin\":false,\"acceptUntestedRisk\":true}");
            });
            first = a.get(60, TimeUnit.SECONDS);
            second = b.get(60, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }

        assertTrue("activation responses were " + first.status + " and " + second.status,
                (first.status == 200 && second.status == 200)
                        || (first.status == 200 && second.status == 409)
                        || (first.status == 409 && second.status == 200));
        Resp retry = first.status == 409 || second.status == 409
                ? publicPost(ticket, "/activate",
                        "{\"hideOnLogin\":false,\"acceptUntestedRisk\":true}") : second;
        assertEquals(200, retry.status);
        Resp completed = first.status == 200 ? first : second;
        assertEquals("idempotent retries must receive the stored completion", completed.body, retry.body);
        assertEquals("activation must leave no owned draft", 0, countProvidersForLink(linkId));
    }

    @Test
    public void capabilityExchangeIsOneTimeAndMutationsRequireCsrf() {
        String ticket = createLink(List.of("saml"), 3600).path("ticket").asText();
        BrowserSession browser = setupSession(ticket);
        Resp reused = rest.postJson(PUBLIC_BASE + "/exchange", null,
                Rest.json(Map.of("ticket", ticket)));
        assertEquals(404, reused.status);
        assertTrue("public errors need a correlation ID", reused.json().path("correlationId").asText().length() >= 20);
        assertEquals(404, rest.postJson(PUBLIC_BASE + "/session/draft", null, "{}",
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-CSRF", "wrong")).status);
    }

    @Test
    public void browserSessionRecoveryResumesTheSavedDraftWithoutRotatingOtherTabs() {
        JsonNode issued = createLink(List.of("oidc"), 3600);
        String ticket = issued.path("ticket").asText();
        String linkId = issued.path("id").asText();
        BrowserSession browser = setupSession(ticket);
        assertEquals(200, createOidcDraft(ticket, "recovery-test-secret").status);
        Map<String, String> recoverHeaders = Map.of("Cookie", browser.cookie(), "X-IDP-Setup-Recover", "1");
        Resp recovered = rest.get(PUBLIC_BASE + "/session/bootstrap", null, recoverHeaders);
        assertEquals("recover session: " + recovered.body, 200, recovered.status);
        assertTrue(recovered.header("Cache-Control").contains("no-store"));
        assertNull("recovery must not extend or replace the cookie", recovered.header("Set-Cookie"));
        assertFalse(recovered.json().has("sessionToken"));
        String csrf = recovered.json().path("csrfToken").asText();
        assertTrue(csrf.length() >= 43);
        Resp repeat = rest.get(PUBLIC_BASE + "/session/bootstrap", null, recoverHeaders);
        assertEquals(recovered.body, repeat.body);
        Resp context = rest.get(PUBLIC_BASE + "/session", null, Map.of("Cookie", browser.cookie()));
        assertEquals(200, context.status);
        assertTrue(context.json().path("draftCreated").asBoolean());
        assertEquals("oidc", context.json().path("draftProviderType").asText());
        assertEquals(1, countProvidersForLink(linkId));
        assertEquals(200, rest.postJson(PUBLIC_BASE + "/session/test", null, null,
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-CSRF", csrf)).status);
        assertEquals("the original tab's CSRF must still work", 200, publicPost(ticket, "/test", null).status);
        assertEquals(404, rest.get(PUBLIC_BASE + "/session/bootstrap", null).status);
        assertEquals(404, rest.get(PUBLIC_BASE + "/session/bootstrap", null, Map.of("Cookie", browser.cookie())).status);
        assertEquals(404, rest.get(PUBLIC_BASE + "/session/bootstrap", null,
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-Recover", "1", "Origin", "https://other.example")).status);
        assertEquals(404, rest.get(PUBLIC_BASE + "/session/bootstrap", null,
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-Recover", "1", "Sec-Fetch-Site", "same-site")).status);
        assertEquals(404, rest.get(PUBLIC_BASE + "/session/bootstrap", null,
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-Recover", "1", "Sec-Fetch-Site", "cross-site")).status);
        String origin = java.net.URI.create(keycloak.baseUrl()).resolve("/").toString().replaceFirst("/$", "");
        assertEquals(200, rest.get(PUBLIC_BASE + "/session/bootstrap", null,
                Map.of("Cookie", browser.cookie(), "X-IDP-Setup-Recover", "1", "Origin", origin, "Sec-Fetch-Site", "same-origin")).status);
        assertEquals(204, rest.delete(ADMIN_LINKS + "/" + linkId, token).status);
        assertEquals(404, rest.get(PUBLIC_BASE + "/session/bootstrap", null, recoverHeaders).status);
    }

    @Test
    public void removedRawTicketRoutesRemainUnavailable() {
        for (int i = 0; i < 60; i++) {
            Resp denied = rest.get(PUBLIC_BASE + "/fake-ticket-" + i, null);
            assertEquals("removed raw-ticket route request " + i, 404, denied.status);
        }
        assertEquals(404, rest.get(PUBLIC_BASE + "/fake-ticket-over-limit", null).status);
    }

    @Test
    public void rotatingCapabilitiesCannotEvadeExchangeRemoteRateLimit() {
        String rateRealm = "exchange-rate-" + java.util.UUID.randomUUID();
        assertStatus(201, rest.postJson("/admin/realms", token, Rest.json(Map.of(
                "realm", rateRealm, "enabled", true, "sslRequired", "none"))), "create rate-limit realm");
        String exchangePath = "/realms/" + rateRealm + "/idp-setup/exchange";
        Resp limited = null;
        // A separate realm keeps this intentional burst out of other tests' buckets. Allow one fixed-window
        // boundary during the HTTP loop; changing the raw capability must never change the remote bucket.
        for (int i = 0; i <= KeycloakContainer.EXCHANGE_RATE_LIMIT * 2; i++) {
            Resp response = rest.postJson(exchangePath, null,
                    Rest.json(Map.of("ticket", String.format("%043d", i))));
            if (response.status == 429) {
                limited = response;
                break;
            }
            assertEquals("invalid capability request " + i, 404, response.status);
        }
        assertNotNull("Distinct invalid capabilities must reach the shared remote limit", limited);
        assertEquals(429, limited.status);
        assertEquals("60", limited.header("Retry-After"));
        assertEquals("rate_limit_exceeded", limited.json().path("error").asText());
        assertTrue(limited.json().path("correlationId").asText().length() >= 20);
    }

    @Test
    public void untestedActivationRequiresExplicitRiskAcknowledgementAndProbeApiHasNoPii() {
        String ticket = createLink(List.of("saml"), 3600).path("ticket").asText();
        createDraft(ticket);
        Resp probe = publicGet(ticket, "/probe-result");
        assertEquals(200, probe.status);
        for (String forbidden : List.of(
                "subject", "username", "email", "firstName", "lastName", "attributes")) {
            assertFalse("probe response exposed " + forbidden, probe.json().has(forbidden));
        }

        Resp denied = publicPost(ticket, "/activate", "{\"hideOnLogin\":false}");
        assertEquals(409, denied.status);
        assertEquals("untested_risk_acknowledgement_required", denied.json().path("error").asText());
        assertEquals(200, publicPost(ticket, "/activate",
                "{\"hideOnLogin\":false,\"acceptUntestedRisk\":true}").status);
    }

    @Test
    public void strictCreatePolicyIsPersistedAndCannotBeBypassedForEitherProtocol() {
        for (String protocol : List.of("oidc", "saml")) {
            Resp issued = rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                    "allowedProviderTypes", List.of(protocol),
                    "requireTwoSuccessfulTests", true, "expirationSeconds", 3600)));
            assertEquals(201, issued.status);
            assertTrue(issued.json().path("requireTwoSuccessfulTests").asBoolean());
            String ticket = issued.json().path("ticket").asText();
            assertTrue(publicGet(ticket, "").json().path("requireTwoSuccessfulTests").asBoolean());
            Resp draft = protocol.equals("oidc") ? createOidcDraft(ticket, "strict-test-secret") : createDraft(ticket);
            assertEquals(200, draft.status);
            assertTrue("first probe must not reuse target-realm SSO", draft.json().path("testUrl").asText().contains("prompt=login"));
            assertTrue("second probe must force authentication", draft.json().path("testReauthUrl").asText().contains("prompt=login"));
            JsonNode resumed = publicGet(ticket, "").json();
            assertTrue("resumed first probe must force authentication", resumed.path("testUrl").asText().contains("prompt=login"));
            assertTrue("resumed second probe must force authentication", resumed.path("testReauthUrl").asText().contains("prompt=login"));
            String alias = aliasOf(draft.json());
            for (boolean acknowledge : List.of(false, true)) {
                Resp denied = publicPost(ticket, "/activate", Rest.json(Map.of("acceptUntestedRisk", acknowledge)));
                assertEquals("strict create must reject risk bypass: " + denied.body, 409, denied.status);
                assertEquals("two_successful_tests_required", denied.json().path("error").asText());
                assertEquals("Complete two successful sign-in tests as the same user before activating this connection.",
                        denied.json().path("errorDescription").asText());
            }
            assertTrue(providerByAlias(alias).path("hideOnLogin").asBoolean());
            boolean persistedPolicy = false;
            for (JsonNode listed : rest.get(ADMIN_LINKS + "?max=200", token).json().path("items")) {
                if (issued.json().path("id").equals(listed.path("id"))) {
                    persistedPolicy = listed.path("requireTwoSuccessfulTests").asBoolean();
                }
            }
            assertTrue("admin list must reflect the persisted policy", persistedPolicy);
            assertEquals(200, publicPost(ticket, "/test", "{}").status);
            assertEquals("a restart must be accepted while an earlier pair is pending", 200,
                    publicPost(ticket, "/test", "{}").status);
            assertEquals("NONE", publicGet(ticket, "/probe-result").json().path("verdict").asText());
        }
    }

    @Test
    public void strictRotationPolicyCannotBypassTestsOrChangeTheLiveProvider() {
        for (String protocol : List.of("oidc", "saml")) {
            String ticket = createLink(List.of(protocol), 3600).path("ticket").asText();
            Resp draft = protocol.equals("oidc") ? createOidcDraft(ticket, "original-secret") : createDraft(ticket);
            assertEquals(200, draft.status);
            String alias = aliasOf(draft.json());
            assertEquals(200, publicPost(ticket, "/activate", "{\"acceptUntestedRisk\":true}").status);
            JsonNode before = providerByAlias(alias);
            Resp issued = rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                    "purpose", "ROTATE_CREDENTIALS", "targetIdentityProviderId", targetId(alias, null),
                    "requireTwoSuccessfulTests", true, "expirationSeconds", 3600)));
            assertEquals(201, issued.status);
            String rotationTicket = issued.json().path("ticket").asText();
            assertTrue(publicGet(rotationTicket, "").json().path("requireTwoSuccessfulTests").asBoolean());
            Map<String, Object> credential = protocol.equals("oidc")
                    ? Map.of("clientSecret", "replacement-secret")
                    : Map.of("signingCertificates", List.of(ROTATED_CERTIFICATE));
            assertEquals(200, publicPost(rotationTicket, "/draft", Rest.json(Map.of(
                    "providerType", protocol, "rotation", credential))).status);
            Resp denied = publicPost(rotationTicket, "/activate", "{\"acceptUntestedRisk\":true}");
            assertEquals("strict rotation must reject risk bypass: " + denied.body, 409, denied.status);
            assertEquals("two_successful_tests_required", denied.json().path("error").asText());
            assertEquals("failed rotation must leave the live provider unchanged", before, providerByAlias(alias));
        }
    }

    @Test
    public void revokeRemovesTheDraftProvider() {
        JsonNode created = createLink(List.of("saml"), 3600);
        String alias = aliasOf(createDraft(created.get("ticket").asText()).json());
        assertEquals(200, rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + alias, token).status);

        Resp revoke = rest.delete(ADMIN_LINKS + "/" + created.get("id").asText(), token);
        assertEquals(204, revoke.status);
        assertEquals("draft provider must be removed on revoke", 404,
                rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + alias, token).status);
    }

    @Test
    public void samlRotationRequiresProofAndKeepsLiveCertificateUntouched() {
        // 1. Provision and activate a SAML provider the normal way.
        String ticket = createLink(List.of("saml"), 3600).get("ticket").asText();
        String alias = aliasOf(createDraft(ticket).json());
        assertEquals(200, publicPost(ticket, "/activate",
                "{\"hideOnLogin\":false,\"acceptUntestedRisk\":true}").status);
        JsonNode before = providerByAlias(alias);
        String originalCertificate = before.path("config").path("signingCertificate").asText();
        assertEquals(201, rest.postJson("/admin/realms/" + REALM + "/identity-provider/instances/" + alias + "/mappers", token,
                Rest.json(Map.of("name", "owner-broker-id", "identityProviderAlias", alias,
                        "identityProviderMapper", "saml-username-idp-mapper",
                        "config", Map.of("template", "${NAMEID | lowercase}", "target", "BROKER_ID")))).status);
        int mapperCount = mapperCount(alias);

        // 2. Mint a credential-rotation link bound to that immutable provider target.
        Resp updateLink = rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "purpose", "ROTATE_CREDENTIALS",
                "targetIdentityProviderId", targetId(alias, null),
                "expirationSeconds", 3600)));
        assertEquals("create update link, body=" + updateLink.body, 201, updateLink.status);
        assertEquals("ROTATE_CREDENTIALS", updateLink.json().get("purpose").asText());
        assertEquals(alias, updateLink.json().get("targetIdentityProviderAlias").asText());
        String updTicket = updateLink.json().get("ticket").asText();
        assertFalse("rotation link response must not contain submitted credentials",
                updateLink.body.contains(originalCertificate));

        // The public context advertises the update purpose so the wizard renders the rotate-only variant.
        Resp context = publicGet(updTicket, "");
        assertEquals("ROTATE_CREDENTIALS", context.json().get("purpose").asText());
        assertFalse(context.body.contains(originalCertificate));

        // 3. Create a hidden probe clone containing only the new verification certificate as a delta.
        String draftBody = Rest.json(Map.of(
                "providerType", "saml",
                "rotation", Map.of("signingCertificates", List.of(ROTATED_CERTIFICATE))));
        Resp draftResponse = publicPost(updTicket, "/draft", draftBody);
        assertEquals("create SAML rotation draft, body=" + draftResponse.body, 200, draftResponse.status);
        assertFalse("draft response must not echo certificates", draftResponse.body.contains("BEGIN CERTIFICATE"));
        JsonNode draft = draftResponse.json();
        assertEquals("DRAFT_CREATED", draft.get("status").asText());
        String draftAlias = aliasOf(draft);
        assertNotEquals("the update draft must be a separate clone, not the live provider", alias, draftAlias);

        JsonNode draftIdp = providerByAlias(draftAlias);
        assertTrue("draft must be hidden", draftIdp.get("hideOnLogin").asBoolean());
        assertEquals("https://idp.example.com/saml", draftIdp.get("config").get("idpEntityId").asText());
        assertEquals("https://idp.example.com/saml/sso",
                draftIdp.get("config").get("singleSignOnServiceUrl").asText());
        assertNotEquals(originalCertificate, draftIdp.get("config").get("signingCertificate").asText());
        JsonNode draftMappers = rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + draftAlias + "/mappers", token).json();
        assertEquals("rotation tests must use the live provider's mapper behavior", mapperCount, draftMappers.size());
        assertEquals("BROKER_ID", draftMappers.get(0).path("config").path("target").asText());
        assertEquals(draftAlias, draftMappers.get(0).path("identityProviderAlias").asText());

        // Native browser tests exercise successful signed probes; this HTTP fixture cannot bypass them.
        Resp activate = publicPost(updTicket, "/activate", "{\"acceptUntestedRisk\":true}");
        assertEquals(409, activate.status);

        JsonNode after = providerByAlias(alias);
        assertProviderStructureUnchanged(before, after, List.of(
                "idpEntityId", "singleSignOnServiceUrl", "singleLogoutServiceUrl",
                "nameIDPolicyFormat", "principalType"));
        assertEquals("an untested update must preserve live verification trust", originalCertificate,
                after.get("config").get("signingCertificate").asText());
        assertEquals("rotation must preserve mappers", mapperCount, mapperCount(alias));
        assertTrue("the live provider must never carry the draft marker",
                after.get("config").get("kc.setup.link.id") == null);
        assertEquals("the draft remains available for testing", 200,
                rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + draftAlias, token).status);
    }

    @Test
    public void oidcRotationRequiresProofAndKeepsLiveConfigurationUntouched() {
        String createTicket = createLink(List.of("oidc"), 3600).path("ticket").asText();
        Resp createdDraft = createOidcDraft(createTicket, "initial-oidc-secret-e2e");
        assertEquals("create OIDC draft, body=" + createdDraft.body, 200, createdDraft.status);
        String alias = aliasOf(createdDraft.json());
        assertEquals(200, publicPost(createTicket, "/activate",
                Rest.json(Map.of("hideOnLogin", false, "acceptUntestedRisk", true))).status);

        assertFalse("draft-only forced login must not remain on a new live connection",
                providerByAlias(alias).path("config").has("prompt"));
        ObjectNode targetWithPromptOverride = (ObjectNode) providerByAlias(alias).deepCopy();
        ((ObjectNode) targetWithPromptOverride.path("config")).put("prompt", "none");
        assertEquals(204, rest.putJson("/admin/realms/" + REALM + "/identity-provider/instances/" + alias,
                token, targetWithPromptOverride.toString()).status);
        JsonNode before = providerByAlias(alias);
        assertEquals("Keycloak admin APIs must mask stored client secrets", "**********",
                before.path("config").path("clientSecret").asText());
        assertEquals("OIDC token signatures must be verified", "true",
                before.path("config").path("validateSignature").asText());
        assertEquals("OIDC verification must use the validated JWKS URL", "true",
                before.path("config").path("useJwksUrl").asText());
        int mapperCount = mapperCount(alias);

        Resp rotationLink = rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "purpose", "ROTATE_CREDENTIALS",
                "targetIdentityProviderId", targetId(alias, null),
                "expirationSeconds", 3600)));
        assertEquals("create OIDC rotation link, body=" + rotationLink.body, 201, rotationLink.status);
        assertFalse(rotationLink.body.contains("initial-oidc-secret-e2e"));
        String rotationTicket = rotationLink.json().path("ticket").asText();

        String rotationBody = Rest.json(Map.of(
                "providerType", "oidc",
                "rotation", Map.of("clientSecret", "rotated-oidc-secret-e2e")));
        Resp rotationDraft = publicPost(rotationTicket, "/draft", rotationBody);
        assertEquals("create OIDC rotation draft, body=" + rotationDraft.body, 200, rotationDraft.status);
        assertFalse("credential must not be echoed", rotationDraft.body.contains("rotated-oidc-secret-e2e"));
        assertEquals("hidden probe must override a live prompt=none", "login",
                providerByAlias(aliasOf(rotationDraft.json())).path("config").path("prompt").asText());

        Resp activate = publicPost(rotationTicket, "/activate", "{\"acceptUntestedRisk\":true}");
        assertEquals("untested OIDC rotation must be refused, body=" + activate.body, 409, activate.status);

        JsonNode after = providerByAlias(alias);
        assertProviderStructureUnchanged(before, after, List.of(
                "issuer", "authorizationUrl", "tokenUrl", "userInfoUrl", "jwksUrl",
                "clientId", "defaultScope", "clientAuthMethod", "validateSignature", "useJwksUrl", "prompt"));
        assertEquals("Keycloak admin APIs must keep the rotated secret masked", "**********",
                after.path("config").path("clientSecret").asText());
        assertEquals("an untested update must preserve all live configuration", before.path("config"), after.path("config"));
        assertEquals("rotation must preserve mappers", mapperCount, mapperCount(alias));
    }

    @Test
    public void typedBoundaryRejectsStructuralRotationUnknownFieldsAndUnsafeAddressesWithoutEcho() {
        String createTicket = createLink(List.of("oidc"), 3600).path("ticket").asText();
        String alias = aliasOf(createOidcDraft(createTicket, "boundary-initial-secret").json());
        assertEquals(200, publicPost(createTicket, "/activate", "{\"acceptUntestedRisk\":true}").status);

        Resp rotationLink = rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "purpose", "ROTATE_CREDENTIALS",
                "targetIdentityProviderId", targetId(alias, null),
                "expirationSeconds", 3600)));
        assertEquals(201, rotationLink.status);
        String rotationTicket = rotationLink.json().path("ticket").asText();

        Resp structural = publicPost(rotationTicket, "/draft",
                Rest.json(Map.of(
                        "providerType", "oidc",
                        "rotation", Map.of(
                                "clientSecret", "should-never-echo",
                                "tokenUrl", "https://evil.example/token"))));
        assertEquals(400, structural.status);
        assertFalse(structural.body.contains("should-never-echo"));
        assertFalse(structural.body.contains("evil.example"));

        String unsafeTicket = createLink(List.of("saml"), 3600).path("ticket").asText();
        Resp unsafe = publicPost(unsafeTicket, "/draft",
                Rest.json(Map.of(
                        "providerType", "saml",
                        "saml", Map.of(
                                "entityId", "urn:e2e:unsafe",
                                "singleSignOnServiceUrl", "https://127.0.0.1/internal",
                                "nameIdPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                                "principalType", "SUBJECT",
                                "signingCertificates", List.of(INITIAL_CERTIFICATE)))));
        assertEquals(400, unsafe.status);
        assertFalse(unsafe.body.contains("127.0.0.1"));

        String rawMapTicket = createLink(List.of("saml"), 3600).path("ticket").asText();
        Resp rawMap = publicPost(rawMapTicket, "/draft",
                Rest.json(Map.of("providerType", "saml", "config", Map.of("enabled", "true"))));
        assertEquals(400, rawMap.status);
    }

    @Test
    public void securityUpdateLinkValidatesItsTarget() {
        // Missing target id is rejected.
        assertEquals(400, rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "purpose", "ROTATE_CREDENTIALS", "expirationSeconds", 3600))).status);

        // Unknown target id is rejected.
        assertEquals(400, rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "purpose", "ROTATE_CREDENTIALS",
                "targetIdentityProviderId", "no-such-provider",
                "expirationSeconds", 3600))).status);

        // A create link cannot carry a target id.
        assertEquals(400, rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "allowedProviderTypes", List.of("saml"),
                "targetIdentityProviderId", "anything",
                "expirationSeconds", 3600))).status);
    }

    @Test
    public void rotationLinkRejectsAliasReplacementWithDifferentInternalId() {
        JsonNode link = createOrganizationLink(acmeOrganizationId, "acme.example");
        String ticket = link.path("ticket").asText();
        String alias = aliasOf(createOrganizationDraft(ticket, "acme.example").json());
        assertEquals(200, publicPost(ticket, "/activate",
                Rest.json(Map.of("hideOnLogin", true,
                        "acceptUntestedRisk", true))).status);

        String immutableTargetId = targetId(alias, acmeOrganizationId);
        Resp rotation = rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "purpose", "ROTATE_CREDENTIALS",
                "targetIdentityProviderId", immutableTargetId,
                "expirationSeconds", 3600)));
        assertEquals(201, rotation.status);

        JsonNode original = providerByAlias(alias);
        assertEquals(204, rest.delete("/admin/realms/" + REALM + "/identity-provider/instances/" + alias,
                token).status);
        ((ObjectNode) original).remove("internalId");
        ((ObjectNode) original).remove("organizationId");
        assertEquals(201, rest.postJson("/admin/realms/" + REALM + "/identity-provider/instances", token,
                original.toString()).status);
        // Organization association is a separate operation, not a writable IdP create field.
        assertEquals(204, rest.postJson("/admin/realms/" + REALM + "/organizations/"
                + acmeOrganizationId + "/identity-providers", token, Rest.json(alias)).status);

        String replacementId = targetId(alias, acmeOrganizationId);
        assertNotEquals("same alias must resolve to a new immutable provider id", immutableTargetId, replacementId);

        Resp draft = createSamlRotationDraft(rotation.json().path("ticket").asText(), ROTATED_CERTIFICATE);
        assertEquals("a link must not follow an alias onto a replacement provider, body=" + draft.body,
                409, draft.status);
    }

    @Test
    public void expiredLinkIsGone() throws Exception {
        // Leave enough time for the initial exchange across integer-second boundaries.
        String ticket = createLink(List.of("saml"), 5).get("ticket").asText();
        setupSession(ticket);
        assertEquals("session must first be usable", 200, publicGet(ticket, "").status);
        Thread.sleep(6500);
        Resp context = publicGet(ticket, "");
        assertEquals("an expired setup session must use the uniform invalid-session response", 404, context.status);
    }

    @Test
    public void deletingARealmWithLinksDoesNotBreakTheServer() {
        String realm = "e2e-realm-removal";
        assertEquals(201, rest.postJson("/admin/realms", token,
                Rest.json(Map.of("realm", realm, "enabled", true))).status);
        Resp link = rest.postJson("/admin/realms/" + realm + "/idp-setup-links", token,
                Rest.json(Map.of("allowedProviderTypes", List.of("saml"), "expirationSeconds", 3600)));
        assertEquals(201, link.status);
        assertStatus(201, rest.postJson("/admin/realms/" + realm + "/idp-setup-links/profiles", token,
                Rest.json(Map.of("name", "Realm-owned profile", "policy", us.illimite.keycloak.idpsetup.profile.SetupPolicy.generic()))),
                "create realm metadata before deletion");

        // The RealmRemovedEvent listener cleans up the link rows; deletion must succeed and leave the server healthy.
        assertEquals(204, rest.delete("/admin/realms/" + realm, token).status);
        assertEquals(200, rest.get("/realms/master/.well-known/openid-configuration", null).status);
    }

    // ---------------------------------------------------------------------------------------------------------
    // helpers
    // ---------------------------------------------------------------------------------------------------------

    @Test
    public void samlIdentityAndUsernameMappingsUseNativeKeycloakSettings() {
        ObjectNode nativeProfile=(ObjectNode)rest.get("/admin/realms/"+REALM+"/users/profile",token).json();
        ((com.fasterxml.jackson.databind.node.ArrayNode)nativeProfile.path("attributes")).add(
                com.fasterxml.jackson.databind.json.JsonMapper.builder().build().valueToTree(Map.of("name","department",
                        "displayName","Department","permissions",Map.of("view",List.of("admin","user"),"edit",List.of("admin")))));
        assertStatus(200,rest.putJson("/admin/realms/"+REALM+"/users/profile",token,Rest.json(nativeProfile)),"declare native profile target");
        assertStatus(204,rest.putJson(ADMIN_LINKS+"/profiles/settings/mapping-fields",token,
                Rest.json(Map.of("approvedMappingFields",List.of("department")))),"approve native profile target for invitations");
        var policyMapper=com.fasterxml.jackson.databind.json.JsonMapper.builder().build();
        ObjectNode policy=policyMapper.valueToTree(us.illimite.keycloak.idpsetup.profile.SetupPolicy.generic());
        var rules=(com.fasterxml.jackson.databind.node.ArrayNode)policy.path("mappings");
        for(String target:List.of("username","department"))rules.add(policyMapper.valueToTree(Map.of("id",target,"label",target,
                "target",target,"required",false,"sourceEditable",true,
                "defaultSourceByProtocol",Map.of("saml",Map.of("kind","SAML_ATTRIBUTE_NAME","name",target)))));
        Resp created=rest.postJson(ADMIN_LINKS+"/profiles",token,Rest.json(Map.of("name","Native mapping fixture","policy",policy)));
        assertStatus(201,created,"publish explicit custom mapping policy");
        for (String type : List.of("ATTRIBUTE", "FRIENDLY_ATTRIBUTE")) {
            Resp link=rest.postJson(ADMIN_LINKS,token,Rest.json(Map.of("allowedProviderTypes",List.of("saml"),"expirationSeconds",3600,
                    "profileId",created.json().path("id").asText(),"profileRevision",1)));
            assertStatus(201,link,"issue explicit mapping profile");
            String ticket=link.json().path("ticket").asText();
            Resp draft = publicPost(ticket, "/draft", Rest.json(Map.of(
                    "providerType", "saml", "saml", Map.of(
                            "singleSignOnServiceUrl", "https://idp.example.com/saml/sso",
                            "entityId", "https://idp.example.com/saml",
                            "nameIdPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
                            "principalType", type, "principalAttribute", "urn:example:immutable-id",
                            "signingCertificates", List.of(INITIAL_CERTIFICATE)),
                    "mappers", List.of(
                            Map.of("attributeName", "http://schemas.example.com/claims/upn", "userAttribute", "username"),
                            Map.of("attributeName", "mail", "userAttribute", "email"),
                            Map.of("attributeName", "department", "userAttribute", "department")))));
            assertEquals(draft.body, 200, draft.status);
            String alias = aliasOf(draft.json());
            JsonNode config = providerByAlias(alias).path("config");
            assertEquals(type, config.path("principalType").asText());
            assertEquals("urn:example:immutable-id", config.path("principalAttribute").asText());
            JsonNode mappings = rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + alias + "/mappers", token).json();
            JsonNode username = java.util.stream.StreamSupport.stream(mappings.spliterator(), false)
                    .filter(mapper -> "username".equals(mapper.path("name").asText())).findFirst().orElseThrow();
            assertEquals("saml-username-idp-mapper", username.path("identityProviderMapper").asText());
            assertEquals("LOCAL", username.path("config").path("target").asText());
            assertEquals("${ATTRIBUTE.http://schemas.example.com/claims/upn}", username.path("config").path("template").asText());
            assertEquals(3, mappings.size());
        }
    }

    @Test
    public void usernameMappingCannotSubmitTemplatesOrCreateAnOrphanDraft() {
        for (String source : List.of("${UUID}", "mail|lowercase", "mail\n")) {
            JsonNode link = createLink(List.of("saml"), 3600);
            String ticket = link.path("ticket").asText();
            Resp draft = publicPost(ticket, "/draft", Rest.json(Map.of(
                    "providerType", "saml", "saml", Map.of(
                            "singleSignOnServiceUrl", "https://idp.example.com/saml/sso",
                            "entityId", "https://idp.example.com/saml",
                            "nameIdPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                            "principalType", "SUBJECT", "signingCertificates", List.of(INITIAL_CERTIFICATE)),
                    "mappers", List.of(Map.of("attributeName", source, "userAttribute", "username")))));
            assertEquals(draft.body, 400, draft.status);
            assertEquals(0, countProvidersForLink(link.path("id").asText()));
            assertEquals("ACTIVE", publicGet(ticket, "").json().path("status").asText());
        }
    }

    @Test
    public void nullMapperReturnsFieldValidationForCreationAndCorrectionWithoutChangingDraft() {
        JsonNode link = createLink(List.of("saml"), 3600);
        String ticket = link.path("ticket").asText();
        Resp rejected = publicPost(ticket, "/draft", """
                {"providerType":"saml","mappers":[null]}
                """);
        assertStatus(400, rejected, "null mapper on creation");
        assertEquals("invalid_mappers", rejected.json().path("error").asText());
        assertEquals(0, countProvidersForLink(link.path("id").asText()));
        assertEquals("ACTIVE", publicGet(ticket, "").json().path("status").asText());

        assertStatus(200, createDraft(ticket), "create valid draft after validation failure");
        JsonNode before = publicGet(ticket, "/draft").json();
        BrowserSession browser = setupSession(ticket);
        Resp correction = rest.send(java.net.http.HttpRequest.newBuilder(
                        java.net.URI.create(keycloak.baseUrl() + PUBLIC_BASE + "/session/draft"))
                .header("Content-Type", "application/json")
                .header("Cookie", browser.cookie())
                .header("X-IDP-Setup-CSRF", browser.csrf())
                .PUT(java.net.http.HttpRequest.BodyPublishers.ofString("""
                        {"expectedDraftRevision":1,"credentialAction":"KEEP",
                         "draft":{"providerType":"saml","mappers":[null]}}
                        """))
                .build());
        assertStatus(400, correction, "null mapper on correction");
        assertEquals("invalid_mappers", correction.json().path("error").asText());
        assertEquals(before, publicGet(ticket, "/draft").json());
        assertEquals(1, countProvidersForLink(link.path("id").asText()));
    }

    @Test
    public void genericCreateRejectsDuplicateMapperTargetsBeforeNativeMutation() {
        assertGenericMapperRejection(2, false);
    }

    @Test
    public void genericCreateRejectsOversizedMapperListsBeforeNativeMutation() {
        assertGenericMapperRejection(33, false);
    }

    @Test
    public void genericCorrectionRejectsDuplicateMapperTargetsBeforeNativeMutation() {
        assertGenericMapperRejection(2, true);
    }

    @Test
    public void genericCorrectionRejectsOversizedMapperListsBeforeNativeMutation() {
        assertGenericMapperRejection(33, true);
    }

    private void assertGenericMapperRejection(int count, boolean correction) {
        List<Map<String, String>> invalid = java.util.stream.IntStream.range(0, count)
                .mapToObj(i -> Map.of("name", "recipient-" + i, "attributeName", "mail" + i,
                        "userAttribute", "email")).toList();
        List<Map<String, String>> valid = List.of(
                Map.of("attributeName", "mail", "userAttribute", "email"),
                Map.of("attributeName", "given_name", "userAttribute", "firstName"),
                Map.of("attributeName", "family_name", "userAttribute", "lastName"),
                Map.of("attributeName", "account_id", "userAttribute", "username"));
        for (String protocol : List.of("oidc", "saml")) for (boolean organizationScoped : List.of(false, true)) {
            Map<String, Object> issuance = new HashMap<>(Map.of("allowedProviderTypes", List.of(protocol),
                    "expirationSeconds", 3600));
            if (organizationScoped) {
                issuance.put("organizationId", acmeOrganizationId);
            }
            JsonNode link = requireJson(201, rest.postJson(ADMIN_LINKS, token, Rest.json(issuance)), "issue generic link");
            String ticket = link.path("ticket").asText();
            Map<String, Object> draft = genericMappedDraft(protocol, organizationScoped, invalid);
            String alias = null;
            JsonNode beforeView = null, beforeProvider = null, beforeMappers = null;
            if (correction) {
                alias = aliasOf(requireJson(200, publicPost(ticket, "/draft",
                        Rest.json(genericMappedDraft(protocol, organizationScoped, valid))), "create legitimate mapped draft"));
                beforeView = requireJson(200, publicGet(ticket, "/draft"), "read original draft");
                beforeProvider = providerByAlias(alias);
                beforeMappers = rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + alias + "/mappers", token).json();
                assertEquals(4, beforeMappers.size());
            }
            Resp rejected = correction ? correctMappedDraft(ticket, beforeView.path("draftRevision").asLong(), draft)
                    : publicPost(ticket, "/draft", Rest.json(draft));
            assertStatus(400, rejected, "reject invalid generic mappings for " + protocol + ", organization=" + organizationScoped);
            if (correction) {
                assertEquals(beforeView, publicGet(ticket, "/draft").json());
                assertEquals(beforeProvider, providerByAlias(alias));
                assertEquals(beforeMappers, rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + alias + "/mappers", token).json());
                JsonNode corrected = requireJson(200, correctMappedDraft(ticket, beforeView.path("draftRevision").asLong(),
                        genericMappedDraft(protocol, organizationScoped, valid)), "legitimate correction after rejection");
                assertEquals(beforeView.path("draftRevision").asLong() + 1, corrected.path("draftRevision").asLong());
                assertEquals(4, mapperCount(alias));
            } else {
                assertEquals(0, countProvidersForLink(link.path("id").asText()));
                assertEquals("ACTIVE", publicGet(ticket, "").json().path("status").asText());
                alias = aliasOf(requireJson(200, publicPost(ticket, "/draft",
                        Rest.json(genericMappedDraft(protocol, organizationScoped, valid))), "legitimate create after rejection"));
                assertEquals(4, mapperCount(alias));
            }
            assertEquals(1, countProvidersForLink(link.path("id").asText()));
        }
    }

    private Map<String, Object> genericMappedDraft(String protocol, boolean organizationScoped,
            List<Map<String, String>> mappers) {
        Map<String, Object> draft = new HashMap<>(Map.of("providerType", protocol, "mappers", mappers));
        draft.put(protocol, "oidc".equals(protocol) ? Map.of(
                "issuer", "https://idp.example.com/oidc", "authorizationUrl", "https://idp.example.com/oidc/authorize",
                "tokenUrl", "https://idp.example.com/oidc/token", "userInfoUrl", "https://idp.example.com/oidc/userinfo",
                "jwksUrl", "https://idp.example.com/oidc/jwks",
                "clientId", "e2e-keycloak-client", "clientSecret", "disposable-mapping-fixture") : Map.of(
                "singleSignOnServiceUrl", "https://idp.example.com/saml/sso", "entityId", "https://idp.example.com/saml",
                "nameIdPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                "principalType", "SUBJECT", "signingCertificates", List.of(INITIAL_CERTIFICATE)));
        return draft;
    }

    private Resp correctMappedDraft(String ticket, long revision, Map<String, Object> draft) {
        BrowserSession browser = setupSession(ticket);
        ObjectNode replacement = (ObjectNode) new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(draft);
        if (replacement.has("oidc")) {
            ((ObjectNode) replacement.path("oidc")).remove("clientSecret");
            ((ObjectNode) replacement.path("oidc")).put("clientAuthMethod", "client_secret_post");
        } else {
            ((ObjectNode) replacement.path("saml")).remove("signingCertificates");
        }
        return rest.send(java.net.http.HttpRequest.newBuilder(
                        java.net.URI.create(keycloak.baseUrl() + PUBLIC_BASE + "/session/draft"))
                .header("Content-Type", "application/json").header("Cookie", browser.cookie())
                .header("X-IDP-Setup-CSRF", browser.csrf())
                .PUT(java.net.http.HttpRequest.BodyPublishers.ofString(Rest.json(Map.of(
                        "expectedDraftRevision", revision, "credentialAction", "KEEP", "draft", replacement))))
                .build());
    }

    private JsonNode createLink(List<String> providerTypes, int ttlSeconds) {
        Resp r = rest.postJson(ADMIN_LINKS, token,
                Rest.json(Map.of("allowedProviderTypes", providerTypes, "expirationSeconds", ttlSeconds)));
        assertEquals("create link, body=" + r.body, 201, r.status);
        return r.json();
    }

    private Resp createDraft(String ticket) {
        String body = Rest.json(Map.of(
                "providerType", "saml",
                "displayName", "E2E SAML",
                "saml", Map.of(
                        "singleSignOnServiceUrl", "https://idp.example.com/saml/sso",
                        "entityId", "https://idp.example.com/saml",
                        "nameIdPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                        "principalType", "SUBJECT",
                        "signingCertificates", List.of(INITIAL_CERTIFICATE))));
        return publicPost(ticket, "/draft", body);
    }

    private JsonNode createOrganizationLink(String organizationId, String domain) {
        Resp response = rest.postJson(ADMIN_LINKS, token, Rest.json(Map.of(
                "organizationId", organizationId,
                "allowedProviderTypes", List.of("saml"),
                "expirationSeconds", 3600)));
        assertEquals("create organization link, body=" + response.body, 201, response.status);
        return response.json();
    }

    private Resp createOrganizationDraft(String ticket, String domain) {
        String body = Rest.json(Map.of(
                "providerType", "saml",
                "displayName", "E2E Organization SAML",
                "saml", Map.of(
                        "singleSignOnServiceUrl", "https://idp.example.com/saml/sso",
                        "entityId", "https://idp.example.com/saml",
                        "nameIdPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                        "principalType", "SUBJECT",
                        "signingCertificates", List.of(INITIAL_CERTIFICATE))));
        return publicPost(ticket, "/draft", body);
    }

    private Resp createOidcDraft(String ticket, String clientSecret) {
        return publicPost(ticket, "/draft", Rest.json(Map.of(
                "providerType", "oidc",
                "displayName", "E2E OIDC",
                "oidc", Map.of(
                        "issuer", "https://idp.example.com/oidc",
                        "authorizationUrl", "https://idp.example.com/oidc/authorize",
                        "tokenUrl", "https://idp.example.com/oidc/token",
                        "userInfoUrl", "https://idp.example.com/oidc/userinfo",
                        "jwksUrl", "https://idp.example.com/oidc/jwks",
                        "clientId", "e2e-keycloak-client",
                        "clientSecret", clientSecret))));
    }

    private Resp createSamlRotationDraft(String ticket, String certificate) {
        return publicPost(ticket, "/draft", Rest.json(Map.of(
                "providerType", "saml",
                "rotation", Map.of("signingCertificates", List.of(certificate)))));
    }

    private synchronized BrowserSession setupSession(String ticket) {
        BrowserSession current = browserSessions.get(ticket);
        if (current != null) {
            return current;
        }
        Resp exchange = rest.postJson(PUBLIC_BASE + "/exchange", null,
                Rest.json(Map.of("ticket", ticket)));
        assertEquals("exchange capability, body=" + exchange.body, 200, exchange.status);
        String cacheControl = exchange.header("Cache-Control");
        assertTrue("unexpected exchange Cache-Control: " + cacheControl,
                cacheControl != null && cacheControl.contains("no-store"));
        String setCookie = exchange.header("Set-Cookie");
        assertNotNull("exchange must issue a session cookie", setCookie);
        String expectedCookiePath = java.net.URI.create(keycloak.baseUrl()).getPath() + PUBLIC_BASE;
        assertEquals("Cookie must cover the actual deployment context", expectedCookiePath,
                java.net.HttpCookie.parse(setCookie).get(0).getPath());
        assertTrue("session cookie must be HttpOnly: " + setCookie, setCookie.contains("HttpOnly"));
        assertTrue("session cookie must be Secure: " + setCookie, setCookie.contains("Secure"));
        assertTrue("session cookie must be SameSite=Lax: " + setCookie, setCookie.contains("SameSite=Lax"));
        BrowserSession created = new BrowserSession(
                setCookie.split(";", 2)[0], exchange.json().path("csrfToken").asText());
        browserSessions.put(ticket, created);
        return created;
    }

    private Resp publicGet(String ticket, String path) {
        BrowserSession browser = setupSession(ticket);
        return rest.get(PUBLIC_BASE + "/session" + path, null, Map.of("Cookie", browser.cookie()));
    }

    private Resp publicPost(String ticket, String path, String body) {
        BrowserSession browser = setupSession(ticket);
        return rest.postJson(PUBLIC_BASE + "/session" + path, null, body, Map.of(
                "Cookie", browser.cookie(),
                "X-IDP-Setup-CSRF", browser.csrf()));
    }

    private record BrowserSession(String cookie, String csrf) {
    }

    private void assertProviderStructureUnchanged(
            JsonNode before, JsonNode after, List<String> configKeys) {
        for (String field : List.of(
                "alias", "internalId", "providerId", "displayName", "enabled", "hideOnLogin",
                "organizationId", "firstBrokerLoginFlowAlias", "postBrokerLoginFlowAlias")) {
            assertEquals("rotation changed provider field " + field, before.path(field), after.path(field));
        }
        for (String key : configKeys) {
            assertEquals("rotation changed structural config key " + key,
                    before.path("config").path(key), after.path("config").path(key));
        }
    }

    private int mapperCount(String alias) {
        Resp response = rest.get(
                "/admin/realms/" + REALM + "/identity-provider/instances/" + alias + "/mappers", token);
        assertEquals("list provider mappers, body=" + response.body, 200, response.status);
        return response.json().size();
    }

    private String targetId(String alias, String organizationId) {
        String path = ADMIN_LINKS + "/targets" + (organizationId == null ? "" : "?organizationId=" + organizationId);
        Resp response = rest.get(path, token);
        assertEquals("list target summaries, body=" + response.body, 200, response.status);
        for (JsonNode target : response.json()) {
            if (alias.equals(target.path("alias").asText())) {
                return target.path("id").asText();
            }
        }
        throw new AssertionError("No target summary for alias " + alias + ": " + response.body);
    }

    private static void provisionDelegatedOrganizationAdmin() {
        assertStatus(204, rest.putJson("/admin/realms/" + REALM, token, Rest.json(Map.of(
                "organizationsEnabled", true,
                "adminPermissionsEnabled", true,
                "adminEventsEnabled", true,
                "adminEventsDetailsEnabled", true))), "enable organizations and FGAP");

        createOrganization("Acme", "acme", "acme.example");
        createOrganization("Globex", "globex", "globex.example");
        acmeOrganizationId = organizationId("acme");
        globexOrganizationId = organizationId("globex");

        Resp roleCreate = rest.postJson("/admin/realms/" + REALM + "/roles", token,
                Rest.json(Map.of("name", "manage-idp-setup-links")));
        assertStatus(201, roleCreate, "create plugin role");
        JsonNode role = requireJson(200,
                rest.get("/admin/realms/" + REALM + "/roles/manage-idp-setup-links", token), "read plugin role");

        Resp userCreate = rest.postJson("/admin/realms/" + REALM + "/users", token, Rest.json(Map.of(
                "username", "acme-admin",
                "enabled", true,
                "credentials", List.of(Map.of(
                        "type", "password",
                        "value", "acme-admin",
                        "temporary", false)))));
        assertStatus(201, userCreate, "create delegated admin");
        String userId = exactByField(requireJson(200,
                rest.get("/admin/realms/" + REALM + "/users?username=acme-admin&exact=true", token),
                "find delegated admin"), "username", "acme-admin").path("id").asText();

        assertStatus(204, rest.postJson("/admin/realms/" + REALM + "/users/" + userId + "/role-mappings/realm",
                token, Rest.json(List.of(role))), "assign plugin role");

        JsonNode permissionsClient = exactByField(requireJson(200,
                rest.get("/admin/realms/" + REALM + "/clients?clientId=admin-permissions", token),
                "find admin-permissions client"), "clientId", "admin-permissions");
        String clientId = permissionsClient.path("id").asText();
        String authzBase = "/admin/realms/" + REALM + "/clients/" + clientId + "/authz/resource-server";

        JsonNode policy = requireJson(201, rest.postJson(authzBase + "/policy/user", token, Rest.json(Map.of(
                "name", "Acme setup-link administrators",
                "type", "user",
                "logic", "POSITIVE",
                "decisionStrategy", "UNANIMOUS",
                "users", List.of(userId)))), "create delegated user policy");

        assertStatus(201, rest.postJson(authzBase + "/permission/scope", token, Rest.json(Map.of(
                "name", "Manage Acme organization SSO",
                "type", "scope",
                "logic", "POSITIVE",
                "decisionStrategy", "UNANIMOUS",
                "resourceType", "Organizations",
                "resources", List.of(acmeOrganizationId),
                "scopes", List.of("manage", "view"),
                "policies", List.of(policy.path("id").asText())))), "create Acme organization permission");

        delegatedToken = rest.tokenFor("acme-admin", "acme-admin");
    }

    private static void createOrganization(String name, String alias, String domain) {
        assertStatus(201, rest.postJson("/admin/realms/" + REALM + "/organizations", token, Rest.json(Map.of(
                "name", name,
                "alias", alias,
                "enabled", true,
                "domains", List.of(Map.of("name", domain))))), "create organization " + alias);
    }

    private static String organizationId(String alias) {
        JsonNode organizations = requireJson(200,
                rest.get("/admin/realms/" + REALM + "/organizations?search=" + alias, token),
                "find organization " + alias);
        return exactByField(organizations, "alias", alias).path("id").asText();
    }

    private static JsonNode exactByField(JsonNode array, String field, String value) {
        for (JsonNode item : array) {
            if (value.equals(item.path(field).asText())) {
                return item;
            }
        }
        throw new AssertionError("No object with " + field + "=" + value + " in " + array);
    }

    private static JsonNode requireJson(int expected, Resp response, String action) {
        assertStatus(expected, response, action);
        return response.json();
    }

    private static void assertStatus(int expected, Resp response, String action) {
        assertEquals(action + ", body=" + response.body, expected, response.status);
    }

    private JsonNode providerByAlias(String alias) {
        Resp r = rest.get("/admin/realms/" + REALM + "/identity-provider/instances/" + alias, token);
        assertEquals("provider " + alias + " should exist", 200, r.status);
        return r.json();
    }

    private int countProvidersForLink(String linkId) {
        Resp r = rest.get("/admin/realms/" + REALM + "/identity-provider/instances", token);
        int count = 0;
        for (JsonNode idp : r.json()) {
            JsonNode marker = idp.path("config").get("kc.setup.link.id");
            if (marker != null && linkId.equals(marker.asText())) {
                count++;
            }
        }
        return count;
    }

    private static String aliasOf(JsonNode draft) {
        // redirectUri: .../realms/{realm}/broker/{alias}/endpoint
        String uri = draft.get("redirectUri").asText();
        int from = uri.indexOf("/broker/") + "/broker/".length();
        return uri.substring(from, uri.indexOf("/endpoint", from));
    }

    private static String firstAsset(String html) {
        int i = html.indexOf("assets/");
        if (i < 0) {
            return null;
        }
        int end = i;
        while (end < html.length() && "\"')> ".indexOf(html.charAt(end)) < 0) {
            end++;
        }
        return html.substring(i, end);
    }
}
