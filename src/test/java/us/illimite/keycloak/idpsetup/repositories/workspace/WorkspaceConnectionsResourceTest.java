package us.illimite.keycloak.idpsetup.repositories.workspace;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import jakarta.ws.rs.core.Response;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.models.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.controllers.SetupIntegrationsResourceTest;
import us.illimite.keycloak.idpsetup.controllers.SetupWorkspaceResource;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.workspace.WorkspaceModels;
import us.illimite.keycloak.idpsetup.repositories.workspace.WorkspaceRepositoryTest.Database;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor.AccessDeniedException;

public class WorkspaceConnectionsResourceTest {
    @BeforeClass public static void runtime() { SetupIntegrationsResourceTest.responseRuntime(); }
    @AfterClass public static void restore() { SetupIntegrationsResourceTest.restoreRuntime(); }

    @Test public void ownerScopeAndDefaultPagingAreAppliedByTheEndpoint() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta");
            db.connection("allowed", "a", "same", "oidc", true, Map.of());
            db.connection("private", "b", "same", "oidc", true, Map.of()); db.flush();
            var lookups = new ArrayList<String>();
            var owner = resource(db, false, true, true, lookups);
            var page = page(call(owner, null, null, null, null, null, null));
            assertEquals(1, page.total()); assertEquals(20, page.max()); assertEquals(0, page.first());
            assertEquals("allowed", page.items().get(0).connection().id());
            assertEquals(List.of("a"), lookups);
            assertEquals(0, page(call(owner, "b", null, null, null, 0, 20)).total());
            assertEquals(List.of("a"), lookups);
        }
    }

    @Test public void masterCanBrowseGloballyAndCapabilitiesUseOnlyTheReturnedRealms() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.realm("b", "beta"); db.organization("org", "Customer", "a");
            db.connection("one", "a", "aaa", "oidc", true, Map.of()); db.associate("one", "org");
            db.connection("two", "b", "bbb", "saml", false, Map.of()); db.flush();
            var lookups = new ArrayList<String>();
            var admin = resource(db, true, true, true, lookups);
            var first = page(call(admin, null, null, false, null, 0, 1));
            assertEquals(2, first.total()); assertEquals(List.of("a"), lookups);
            var item = first.items().get(0);
            assertTrue(item.organizationsEnabled()); assertTrue(item.connection().updateAllowed());
            assertTrue(item.connection().linkOrganizationsAllowed());
            var second = page(call(admin, null, null, false, null, 1, 1));
            assertEquals("two", second.items().get(0).connection().id());
            assertEquals(List.of("a", "b"), lookups);
            assertFalse(second.items().get(0).organizationsEnabled());
            assertFalse(second.items().get(0).connection().linkOrganizationsAllowed());
        }
    }

    @Test public void unavailableOrganizationsAndRealmWidePolicyFailClosedForUpdates() {
        try (var db = new Database()) {
            db.realm("a", "alpha"); db.organization("org", "Customer", "a");
            db.connection("scoped", "a", "aaa", "oidc", true, Map.of()); db.associate("scoped", "org");
            db.connection("unscoped", "a", "bbb", "oidc", true, Map.of()); db.flush();
            var disabled = page(call(resource(db, true, true, false, new ArrayList<>()), null, null, false, null, 0, 20));
            assertFalse(disabled.items().get(0).organizationsEnabled());
            assertFalse(disabled.items().get(0).connection().updateAllowed());
            assertFalse(disabled.items().get(0).connection().linkOrganizationsAllowed());
            var denied = new WorkspaceRepository(db.em, id -> true, new DeploymentPolicy(false))
                    .connections(new WorkspaceModels.Scope(null), null, null, false, null, 0, 20);
            assertTrue(denied.items().get(0).connection().updateAllowed());
            assertFalse(denied.items().get(1).connection().updateAllowed());
        }
    }

    @Test public void delegatesAreDeniedBeforeFiltersOrDatabaseAccessAndOwnerFiltersAreValidated() {
        try (var db = new Database()) {
            var lookups = new ArrayList<String>();
            var delegate = resource(db, false, false, true, lookups);
            assertThrows(AccessDeniedException.class, () -> call(delegate, null, "org", true, null, -1, 20));
            assertTrue(lookups.isEmpty());
            var owner = resource(db, false, true, true, lookups);
            assertEquals(Response.Status.BAD_REQUEST, assertThrows(IdentityProviderSetupException.class,
                    () -> call(owner, null, "org", true, null, 0, 20)).getStatus());
            for (int max : new int[]{0, 101}) assertThrows(IdentityProviderSetupException.class,
                    () -> call(owner, null, null, false, null, 0, max));
            assertThrows(IdentityProviderSetupException.class, () -> call(owner, "bad realm", null, false, null, 0, 20));
            assertThrows(IdentityProviderSetupException.class, () -> call(owner, null, null, false, "bad\nsearch", 0, 20));
            assertTrue(lookups.isEmpty());
        }
    }

    private static SetupWorkspaceResource resource(Database db, boolean master, boolean owner,
            boolean organizationProviderPresent, List<String> lookups) {
        var current = realm("a", "alpha", true);
        var context = proxy(KeycloakContext.class, (p,m,a) -> {
            if (m.getName().equals("getRealm")) return current;
            throw new AssertionError("Catalogue must not change session realm: " + m.getName());
        });
        var realmProvider = proxy(RealmProvider.class, (p,m,a) -> {
            if (m.getName().equals("getRealm")) {
                String id = (String) a[0]; lookups.add(id);
                return switch (id) { case "a" -> current; case "b" -> realm("b", "beta", false); default -> null; };
            }
            throw new AssertionError("No realm catalogue fanout: " + m.getName());
        });
        var jpa = proxy(JpaConnectionProvider.class, (p,m,a) -> db.em);
        var organizations = proxy(OrganizationProvider.class, (p,m,a) -> { throw new AssertionError("No organization provider traversal"); });
        var session = proxy(KeycloakSession.class, (p,m,a) -> switch (m.getName()) {
            case "getContext" -> context; case "realms" -> realmProvider;
            case "getProvider" -> a[0] == JpaConnectionProvider.class ? jpa : organizationProviderPresent ? organizations : null;
            default -> throw new AssertionError("No identity-provider traversal: " + m.getName());
        });
        var user = proxy(UserModel.class, (p,m,a) -> m.getName().equals("getId") ? "owner" : null);
        var auth = new AdminAuth(master ? realm("master", "master", true) : current, new AccessToken(), user, null) {
            @Override public boolean hasRealmRole(String role) { return master && role.equals("admin"); }
        };
        var realmPermissions = proxy(RealmPermissionEvaluator.class, (p,m,a) -> owner);
        var permissions = proxy(AdminPermissionEvaluator.class, (p,m,a) -> switch (m.getName()) {
            case "adminAuth" -> auth; case "realm" -> realmPermissions; default -> null;
        });
        return new SetupWorkspaceResource(session, permissions, Supplier::get);
    }
    private static RealmModel realm(String id, String name, boolean enabled) {
        return proxy(RealmModel.class, (p,m,a) -> switch(m.getName()) {
            case "getId" -> id; case "getName" -> name; case "isOrganizationsEnabled" -> enabled;
            default -> null;
        });
    }
    private static Response call(SetupWorkspaceResource resource, String realm, String organization, Boolean realmOnly,
            String search, Integer first, Integer max) {
        return resource.connections(realm, organization, realmOnly, search, first, max);
    }
    @SuppressWarnings("unchecked") private static WorkspaceModels.Page<WorkspaceModels.Connection> page(Response response) {
        return (WorkspaceModels.Page<WorkspaceModels.Connection>) response.getEntity();
    }
    private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
