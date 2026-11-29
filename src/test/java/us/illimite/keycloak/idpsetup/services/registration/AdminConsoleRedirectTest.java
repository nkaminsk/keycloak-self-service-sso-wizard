package us.illimite.keycloak.idpsetup.services.registration;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import jakarta.ws.rs.core.UriInfo;
import org.keycloak.headers.SecurityHeadersOptions;
import org.keycloak.headers.SecurityHeadersProvider;
import org.junit.Test;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.utils.RedirectUtils;
import org.keycloak.services.util.ResolveRelative;
import org.keycloak.urls.HostnameProvider;
import org.keycloak.urls.UrlType;

import us.illimite.keycloak.idpsetup.controllers.SetupAppResource;
import us.illimite.keycloak.idpsetup.controllers.SetupIntegrationsResourceTest;

public class AdminConsoleRedirectTest {
    private static final String PANEL = "/realms/customer/idp-setup/admin";

    @org.junit.BeforeClass public static void responseRuntime() { SetupIntegrationsResourceTest.responseRuntime(); }
    @org.junit.AfterClass public static void restoreRuntime() { SetupIntegrationsResourceTest.restoreRuntime(); }

    @Test public void nativeAdminRootResolvesAtRootAndAuthPrefix() {
        assertCallback("https://frontend.example/", "https://admin.example/", "${authAdminUrl}",
                "customer", PANEL, "https://admin.example" + PANEL);
        assertCallback("https://frontend.example/auth/", "https://admin.example/auth/", "${authAdminUrl}",
                "customer", PANEL, "https://admin.example/auth" + PANEL);
    }

    @Test public void absentRootsRetainFrontendPrefixWithNativeOriginFallback() {
        for (String root : new String[] { null, "" }) {
            assertCallback("https://frontend.example/auth/", "https://admin.example/auth/", root,
                    "customer", "/auth" + PANEL, "https://frontend.example/auth" + PANEL);
        }
    }

    @Test public void explicitOriginRootRetainsFrontendPrefix() {
        assertCallback("https://frontend.example/auth/", "https://admin.example/auth/", "https://admin.example",
                "customer", "/auth" + PANEL, "https://admin.example/auth" + PANEL);
    }

    @Test public void frontendAndExplicitMatchingRootsDoNotDuplicateThePrefix() {
        assertCallback("https://frontend.example/auth/", "https://admin.example/auth/", "${authBaseUrl}",
                "customer", PANEL, "https://frontend.example/auth" + PANEL);
        assertCallback("https://frontend.example/auth/", "https://admin.example/auth/", "https://admin.example/auth",
                "customer", PANEL, "https://admin.example/auth" + PANEL);
    }

    @Test public void matchingRootCanBeASegmentPrefixOfTheFrontendPath() {
        assertCallback("https://frontend.example/identity/auth/", "https://admin.example/identity/", "${authAdminUrl}",
                "customer", "/auth" + PANEL, "https://admin.example/identity/auth" + PANEL);
    }

    @Test public void callbackKeepsEncodedFrontendAndRealmPaths() {
        assertCallback("https://frontend.example/identity%20service/", "https://admin.example/identity%20service/", "${authAdminUrl}",
                "customer space", "/realms/customer%20space/idp-setup/admin",
                "https://admin.example/identity%20service/realms/customer%20space/idp-setup/admin");
        assertCallback("https://frontend.example/auth/", "https://admin.example/auth/", null,
                "customer space", "/auth/realms/customer%20space/idp-setup/admin",
                "https://frontend.example/auth/realms/customer%20space/idp-setup/admin");
    }

    @Test public void incompatibleRootsFailBeforeChangingNativeClient() {
        for (String root : new String[] { "https://admin.example/elsewhere", "https://admin.example/aut",
                "https://admin.example/auth/", "https://admin.example/", "/auth",
                "https://admin.example/auth?query=1", "https://admin.example/auth#fragment",
                "https://user@admin.example/auth", "file:/auth" }) {
            Fixture fixture = fixture("https://frontend.example/auth/", "https://admin.example/auth/", root, "customer");
            IllegalArgumentException error = assertThrows(root, IllegalArgumentException.class,
                    () -> AdminConsoleRedirect.ensure(fixture.session(), fixture.realm()));
            assertTrue(error.getMessage(), error.getMessage().contains("security-admin-console"));
            assertEquals(Set.of("/admin/customer/console/*"), fixture.redirects());
        }
    }

    @Test public void unsupportedRootGivesShellAHelpfulConfigurationResponse() throws Exception {
        Fixture fixture = fixture("https://frontend.example/auth/", "https://admin.example/auth/",
                "https://admin.example/elsewhere", "customer");
        try (var response = new SetupAppResource(fixture.session()).getContext("admin")) {
            assertEquals(409, response.getStatus());
            assertTrue(response.getEntity().toString().contains("security-admin-console"));
            assertEquals("no-store", response.getHeaderString("Cache-Control"));
            assertEquals("nosniff", response.getHeaderString("X-Content-Type-Options"));
            assertEquals(Set.of("/admin/customer/console/*"), fixture.redirects());
        }
    }

    @Test public void firstRegistrationRecordsThatTheExtensionOwnsThePanelRedirects() {
        Fixture fixture = fixture("https://frontend.example/", "https://admin.example/", "${authAdminUrl}", "customer");
        AdminConsoleRedirect.ensure(fixture.session(), fixture.realm());
        assertEquals(Set.of("/admin/customer/console/*", PANEL, PANEL + "/*"), fixture.redirects());
        assertEquals("v1", fixture.attributes().get(AdminConsoleRedirect.REGISTRATION_ATTRIBUTE));
    }

    @Test public void redirectsAnAdministratorRemovedAreNeverRestoredByAnonymousShellRequests() throws Exception {
        for (Set<String> remaining : java.util.List.of(Set.<String>of(), Set.of(PANEL))) {
            Fixture fixture = fixture("https://frontend.example/", "https://admin.example/", "${authAdminUrl}", "customer");
            fixture.redirects().addAll(remaining);
            fixture.attributes().put(AdminConsoleRedirect.REGISTRATION_ATTRIBUTE, "v1");
            Set<String> before = Set.copyOf(fixture.redirects());

            assertThrows(AdminConsoleRedirect.RemovedByAdministratorException.class,
                    () -> AdminConsoleRedirect.ensure(fixture.session(), fixture.realm()));
            try (var response = new SetupAppResource(fixture.session()).getContext("admin")) {
                assertEquals(409, response.getStatus());
                assertTrue(response.getEntity().toString().contains("removed"));
            }
            assertEquals(before, fixture.redirects());
        }
    }

    @Test public void registrationFromAnEarlierVersionIsAdoptedWithoutRewritingRedirects() {
        Fixture fixture = fixture("https://frontend.example/", "https://admin.example/", "${authAdminUrl}", "customer");
        fixture.redirects().addAll(Set.of(PANEL, PANEL + "/*"));
        AdminConsoleRedirect.ensure(fixture.session(), fixture.realm());
        assertEquals(0, fixture.redirectWrites()[0]);
        assertEquals("v1", fixture.attributes().get(AdminConsoleRedirect.REGISTRATION_ATTRIBUTE));
    }

    @Test public void missingNativeClientNeedsNoRegistration() {
        RealmModel realm = proxy(RealmModel.class, (p, method, args) -> {
            if (method.getName().equals("getClientByClientId")) return null;
            throw new AssertionError(method.getName());
        });
        AdminConsoleRedirect.ensure(null, realm);
    }

    private static void assertCallback(String frontend, String admin, String root, String realmName,
            String registered, String resolved) {
        Fixture fixture = fixture(frontend, admin, root, realmName);
        AdminConsoleRedirect.ensure(fixture.session(), fixture.realm());
        AdminConsoleRedirect.ensure(fixture.session(), fixture.realm());
        assertEquals(Set.of("/admin/customer/console/*", registered, registered + "/*"), fixture.redirects());
        for (String redirect : fixture.redirects()) {
            URI uri = URI.create(redirect);
            assertTrue(redirect, redirect.startsWith("/"));
            assertNull(redirect, uri.getScheme());
            assertNull(redirect, uri.getRawAuthority());
        }
        assertEquals(resolved, ResolveRelative.resolveRelativeUri(fixture.session(), root, registered));
        assertEquals(Set.of(resolved, resolved + "/*"),
                RedirectUtils.resolveValidRedirects(fixture.session(), root, Set.of(registered, registered + "/*")));
    }

    private static Fixture fixture(String frontend, String admin, String root, String realmName) {
        Set<String> redirects = new LinkedHashSet<>(Set.of("/admin/customer/console/*"));
        Map<String, String> attributes = new java.util.HashMap<>();
        int[] redirectWrites = new int[1];
        ClientModel client = proxy(ClientModel.class, (p, method, args) -> switch (method.getName()) {
            case "getRootUrl" -> root;
            case "getRedirectUris" -> redirects;
            case "addRedirectUri" -> { redirectWrites[0]++; redirects.add((String) args[0]); yield null; }
            case "getAttribute" -> attributes.get((String) args[0]);
            case "setAttribute" -> { attributes.put((String) args[0], (String) args[1]); yield null; }
            default -> throw new AssertionError("Unexpected native client change: " + method.getName());
        });
        RealmModel realm = proxy(RealmModel.class, (p, method, args) -> switch (method.getName()) {
            case "getName" -> realmName;
            case "getBrowserSecurityHeaders" -> Map.of();
            case "getClientByClientId" -> {
                assertEquals(AdminConsoleRedirect.ADMIN_CONSOLE_CLIENT_ID, args[0]);
                yield client;
            }
            default -> throw new AssertionError(method.getName());
        });
        UriInfo requestUri = proxy(UriInfo.class, (p, method, args) -> {
            if (method.getName().equals("getBaseUri")) return URI.create(frontend);
            throw new AssertionError(method.getName());
        });
        HostnameProvider hostname = proxy(HostnameProvider.class, (p, method, args) -> {
            if (method.getName().equals("getBaseUri")) return URI.create(args[1] == UrlType.ADMIN ? admin : frontend);
            throw new AssertionError(method.getName());
        });
        SecurityHeadersOptions headersOptions = proxy(SecurityHeadersOptions.class, (p, method, args) -> null);
        SecurityHeadersProvider headers = proxy(SecurityHeadersProvider.class, (p, method, args) -> {
            if (method.getName().equals("options")) return headersOptions;
            throw new AssertionError(method.getName());
        });
        KeycloakSession[] holder = new KeycloakSession[1];
        KeycloakContext context = proxy(KeycloakContext.class, (p, method, args) -> switch (method.getName()) {
            case "getRealm" -> realm;
            case "getUri" -> new KeycloakUriInfo(holder[0], args == null ? UrlType.FRONTEND : (UrlType) args[0], requestUri);
            default -> throw new AssertionError(method.getName());
        });
        holder[0] = proxy(KeycloakSession.class, (p, method, args) -> switch (method.getName()) {
            case "getContext" -> context;
            case "getProvider" -> {
                if (args[0] == SecurityHeadersProvider.class) yield headers;
                assertEquals(HostnameProvider.class, args[0]);
                yield hostname;
            }
            default -> throw new AssertionError(method.getName());
        });
        return new Fixture(holder[0], realm, redirects, attributes, redirectWrites);
    }

    private record Fixture(KeycloakSession session, RealmModel realm, Set<String> redirects,
            Map<String, String> attributes, int[] redirectWrites) {}

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
