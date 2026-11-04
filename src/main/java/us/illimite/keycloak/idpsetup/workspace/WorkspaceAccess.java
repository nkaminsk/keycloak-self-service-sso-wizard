package us.illimite.keycloak.idpsetup.workspace;

import java.util.LinkedHashSet;
import java.util.function.Function;
import java.util.function.Predicate;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.AdminPermissions;

import us.illimite.keycloak.idpsetup.security.SetupLinkActor.AccessDeniedException;
import us.illimite.keycloak.idpsetup.security.SetupLinkAuthorization;
import us.illimite.keycloak.idpsetup.workspace.WorkspaceModels.Scope;

/** Resolve read authority from native admin permissions, independently of requested filters. */
public final class WorkspaceAccess {
    private final RealmModel current;
    private final AdminAuth authentication;
    private final Function<String, RealmModel> realms;
    private final Predicate<RealmModel> platformAuthority;

    public WorkspaceAccess(KeycloakSession session, AdminPermissionEvaluator permissions) {
        this(session.getContext().getRealm(), permissions.adminAuth(), session.realms()::getRealmByName, realm -> {
            try {
                var evaluator = realm.getId().equals(session.getContext().getRealm().getId()) ? permissions
                        : AdminPermissions.evaluator(session, realm, permissions.adminAuth());
                return new SetupLinkAuthorization(evaluator, realm).actorForManage().platformAdmin();
            } catch (AccessDeniedException denied) { return false; }
        });
    }

    WorkspaceAccess(RealmModel current, AdminAuth authentication, Function<String, RealmModel> realms,
            Predicate<RealmModel> platformAuthority) {
        this.current = current; this.authentication = authentication; this.realms = realms; this.platformAuthority = platformAuthority;
    }

    public Scope scope() {
        if (authentication == null || authentication.getUser() == null || authentication.getUser().getId() == null
                || authentication.getRealm() == null) throw new AccessDeniedException("Workspace access denied");
        boolean administrationRealm = Config.getAdminRealm().equals(authentication.getRealm().getName());
        if (administrationRealm && authentication.hasRealmRole("admin")) return new Scope(null);
        var allowed = new LinkedHashSet<String>();
        if (platformAuthority.test(current)) allowed.add(current.getId());
        // Administration tokens identify candidates through native realm-admin clients, not a realm scan.
        if (administrationRealm && authentication.getToken() != null) {
            for (String client : authentication.getToken().getResourceAccess().keySet()) {
                if (!client.endsWith("-realm")) continue;
                RealmModel realm = realms.apply(client.substring(0, client.length() - "-realm".length()));
                if (realm != null && realm.getMasterAdminClient() != null
                        && client.equals(realm.getMasterAdminClient().getClientId()) && platformAuthority.test(realm)) allowed.add(realm.getId());
            }
        }
        if (allowed.isEmpty()) throw new AccessDeniedException("Workspace access denied");
        return new Scope(allowed);
    }
}
