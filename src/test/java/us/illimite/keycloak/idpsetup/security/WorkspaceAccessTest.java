package us.illimite.keycloak.idpsetup.security;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.Set;

import org.junit.Test;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.resources.admin.AdminAuth;

import us.illimite.keycloak.idpsetup.security.SetupLinkActor.AccessDeniedException;

public class WorkspaceAccessTest {
    @Test public void customAdministrationRealmOwnsInstanceAuthorityAndOrdinaryMasterStaysScoped() {
        withCustomAdminRealm(() -> {
            var control = realm("control"); var tenant = realm("master");
            assertNull(new WorkspaceAccess(control, authentication(control, true, new AccessToken()),
                    name -> null, candidate -> false).scope().realmIds());
            assertEquals(Set.of("master"), new WorkspaceAccess(tenant,
                    authentication(tenant, true, new AccessToken()), name -> null, candidate -> true).scope().realmIds());
            assertThrows(AccessDeniedException.class, () -> new WorkspaceAccess(tenant,
                    authentication(tenant, true, new AccessToken()), name -> null, candidate -> false).scope());
        });
    }

    @Test public void limitedCustomAdministrationTokenUsesNativeRealmAuthorities() {
        withCustomAdminRealm(() -> {
            var control = realm("control"); var alpha = realm("alpha"); var beta = realm("beta");
            var token = new AccessToken();
            token.addAccess("alpha-realm").addRole("realm-admin");
            token.addAccess("beta-realm").addRole("view-realm");
            assertEquals(Set.of("alpha"), new WorkspaceAccess(control, authentication(control, false, token),
                    Map.of("alpha", alpha, "beta", beta)::get,
                    candidate -> "alpha".equals(candidate.getId())).scope().realmIds());
        });
    }

    private static void withCustomAdminRealm(Runnable test) {
        String previous = System.getProperty("keycloak.admin.realm");
        try {
            System.setProperty("keycloak.admin.realm", "control");
            assertEquals("control", org.keycloak.Config.getAdminRealm());
            test.run();
        } finally {
            if (previous == null) System.clearProperty("keycloak.admin.realm");
            else System.setProperty("keycloak.admin.realm", previous);
        }
    }

    @Test public void fullMasterAuthorityIsTheOnlyUnrestrictedScope() {
        var master = realm("master");
        var auth = authentication(master, true, new AccessToken());
        assertNull(new WorkspaceAccess(master, auth, name -> null, realm -> false).scope().realmIds());
        var tenant = realm("tenant");
        assertEquals(Set.of("tenant"), new WorkspaceAccess(tenant, authentication(tenant, true, new AccessToken()),
                name -> null, realm -> true).scope().realmIds());
    }

    @Test public void aLimitedMasterTokenOnlyIncludesRealmsWithNativePlatformAuthority() {
        var master = realm("master"); var alpha = realm("alpha"); var beta = realm("beta");
        var token = new AccessToken(); token.addAccess("alpha-realm").addRole("realm-admin");
        token.addAccess("beta-realm").addRole("view-realm"); token.addAccess("ordinary-client").addRole("admin");
        var realms = Map.of("alpha", alpha, "beta", beta);
        var access = new WorkspaceAccess(master, authentication(master, false, token), realms::get,
                realm -> "alpha".equals(realm.getId()));
        assertEquals(Set.of("alpha"), access.scope().realmIds());
    }

    @Test public void delegatedOrUnauthenticatedCallersCannotReadRealmWideActivity() {
        var tenant = realm("tenant");
        assertThrows(AccessDeniedException.class, () -> new WorkspaceAccess(tenant,
                authentication(tenant, false, new AccessToken()), name -> null, realm -> false).scope());
        assertThrows(AccessDeniedException.class, () -> new WorkspaceAccess(tenant, null, name -> null, realm -> true).scope());
    }

    private static AdminAuth authentication(RealmModel realm, boolean fullMasterRole, AccessToken token) {
        UserModel user = (UserModel) Proxy.newProxyInstance(UserModel.class.getClassLoader(), new Class<?>[]{UserModel.class},
                (proxy, method, args) -> "getId".equals(method.getName()) ? "issuer" : null);
        return new AdminAuth(realm, token, user, null) {
            @Override public boolean hasRealmRole(String role) { return fullMasterRole && "admin".equals(role); }
        };
    }
    private static RealmModel realm(String name) {
        ClientModel client = (ClientModel) Proxy.newProxyInstance(ClientModel.class.getClassLoader(), new Class<?>[]{ClientModel.class},
                (proxy, method, args) -> "getClientId".equals(method.getName()) ? name + "-realm" : null);
        return (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(), new Class<?>[]{RealmModel.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getName", "getId" -> name;
                    case "getMasterAdminClient" -> client;
                    default -> null;
                });
    }
}
