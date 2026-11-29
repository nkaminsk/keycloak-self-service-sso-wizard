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
package us.illimite.keycloak.idpsetup.security;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Proxy;
import java.util.function.BiFunction;

import org.junit.Test;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.OrganizationPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;

public class SetupLinkAuthorizationTest {

    @Test
    public void realmWideLinksRequireFlagAndPlatformAdministrator() {
        var disabled = new DeploymentPolicy(false);
        var enabled = new DeploymentPolicy(true);
        var delegated = new SetupLinkActor("alice", false, organization -> true);
        var platform = new SetupLinkActor("root", true, organization -> false);

        assertFalse(SetupLinkAuthorization.permitsRealmWide(disabled, delegated));
        assertFalse(SetupLinkAuthorization.permitsRealmWide(disabled, platform));
        assertFalse(SetupLinkAuthorization.permitsRealmWide(enabled, null));
        assertFalse(SetupLinkAuthorization.permitsRealmWide(enabled, delegated));
        assertTrue(SetupLinkAuthorization.permitsRealmWide(enabled, platform));
    }

    @Test
    public void delegatedActorCanManageOnlyAllowedOrganization() {
        SetupLinkActor actor = new SetupLinkActor(
                "alice", false, organization -> "org-a".equals(organization.getId()));

        assertTrue(actor.canManage(organization("org-a")));
        assertFalse(actor.canManage(organization("org-b")));
        assertFalse(actor.canManage(null));
        assertFalse(actor.platformAdmin());
        assertThrows(
                SetupLinkActor.AccessDeniedException.class,
                () -> actor.requireManage(organization("org-b")));
    }

    @Test
    public void realmWideTargetRequiresPlatformAdministrator() {
        SetupLinkActor delegated = new SetupLinkActor("alice", false, organization -> true);
        SetupLinkActor platformAdmin = new SetupLinkActor("root", true, organization -> false);

        assertThrows(SetupLinkActor.AccessDeniedException.class, delegated::requirePlatformAdmin);
        platformAdmin.requirePlatformAdmin();
        assertTrue(platformAdmin.canManage(organization("org-a")));
    }

    @Test
    public void delegatedActorRequiresPluginRoleAndUsesOrganizationFgap() {
        RoleModel pluginRole = role("plugin-role");
        RealmModel realm = realm(pluginRole);
        UserModel user = user("alice", pluginRole);
        AdminPermissionEvaluator permissions = permissions(
                realm, user, false, false, organization -> "org-a".equals(organization.getId()));

        SetupLinkActor actor = new SetupLinkAuthorization(permissions, realm).actorForManage();

        assertFalse(actor.platformAdmin());
        assertTrue(actor.canManage(organization("org-a")));
        assertFalse(actor.canManage(organization("org-b")));
    }

    @Test
    public void delegatedActorWithoutPluginRoleIsDenied() {
        RoleModel pluginRole = role("plugin-role");
        RealmModel realm = realm(pluginRole);
        UserModel user = user("alice", null);
        AdminPermissionEvaluator permissions = permissions(
                realm, user, false, false, organization -> true);

        assertThrows(
                SetupLinkActor.AccessDeniedException.class,
                () -> new SetupLinkAuthorization(permissions, realm).actorForManage());
    }

    @Test
    public void delegatedRoleMustAlsoBeInRequestingClientsScope() {
        RoleModel pluginRole = role("plugin-role");
        RealmModel realm = realm(pluginRole);
        UserModel user = user("alice", pluginRole);
        AdminPermissionEvaluator excluded = permissions(realm, user, false, false, organization -> true, false);
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> new SetupLinkAuthorization(excluded, realm).actorForManage());
        AdminPermissionEvaluator allowed = permissions(realm, user, false, false, organization -> true, true);
        assertTrue(new SetupLinkAuthorization(allowed, realm).actorForManage().canManage(organization("org-a")));
    }

    @Test
    public void platformAdministratorRequiresBothRealmAndIdpAuthority() {
        RealmModel noPluginRole = realm(null);
        UserModel user = user("root", null);
        AdminPermissionEvaluator realmOnly = permissions(
                noPluginRole, user, true, false, organization -> false);
        AdminPermissionEvaluator fullPlatform = permissions(
                noPluginRole, user, true, true, organization -> false);

        assertThrows(
                SetupLinkActor.AccessDeniedException.class,
                () -> new SetupLinkAuthorization(realmOnly, noPluginRole).actorForManage());
        assertTrue(new SetupLinkAuthorization(fullPlatform, noPluginRole)
                .actorForManage().platformAdmin());
    }

    @Test
    public void nativeIdentityProviderAuthorityIsCapturedSeparatelyFromOrganizationAuthority() {
        RoleModel pluginRole = role("plugin-role");
        RealmModel realm = realm(pluginRole);
        UserModel user = user("alice", pluginRole);
        // manage-organizations alone: every organization is manageable, but native IdP settings are not.
        SetupLinkActor organizationsOnly = new SetupLinkAuthorization(
                permissions(realm, user, false, false, organization -> true), realm).actorForManage();
        SetupLinkActor idpAdministrator = new SetupLinkAuthorization(
                permissions(realm, user, false, true, organization -> true), realm).actorForManage();

        assertFalse(organizationsOnly.identityProviderManager());
        assertThrows(SetupLinkActor.AccessDeniedException.class, organizationsOnly::requireIdentityProviderManagement);
        assertTrue(idpAdministrator.identityProviderManager());
        assertFalse(idpAdministrator.platformAdmin());
        idpAdministrator.requireIdentityProviderManagement();
    }

    @Test
    public void legacyConstructorGrantsIdentityProviderAuthorityOnlyToPlatformAdministrators() {
        assertTrue(new SetupLinkActor("root", true, organization -> false).identityProviderManager());
        assertFalse(new SetupLinkActor("alice", false, organization -> true).identityProviderManager());
    }

    private static OrganizationModel organization(String id) {
        return proxy(OrganizationModel.class, (name, args) -> "getId".equals(name) ? id : null);
    }

    private static RoleModel role(String id) {
        return proxy(RoleModel.class, (name, args) -> "getId".equals(name) ? id : null);
    }

    private static RealmModel realm(RoleModel pluginRole) {
        return proxy(RealmModel.class, (name, args) -> {
            if ("getRole".equals(name)
                    && SetupLinkAuthorization.MANAGE_SETUP_LINKS_ROLE.equals(args[0])) {
                return pluginRole;
            }
            return null;
        });
    }

    private static UserModel user(String id, RoleModel assignedRole) {
        return proxy(UserModel.class, (name, args) -> {
            if ("getId".equals(name)) {
                return id;
            }
            if ("hasRole".equals(name)) {
                return assignedRole != null && assignedRole == args[0];
            }
            return null;
        });
    }

    private static AdminPermissionEvaluator permissions(
            RealmModel realm,
            UserModel user,
            boolean canManageRealm,
            boolean canManageIdentityProviders,
            java.util.function.Predicate<OrganizationModel> organizationManager) {
        return permissions(realm, user, canManageRealm, canManageIdentityProviders, organizationManager, true);
    }

    private static AdminPermissionEvaluator permissions(
            RealmModel realm, UserModel user, boolean canManageRealm, boolean canManageIdentityProviders,
            java.util.function.Predicate<OrganizationModel> organizationManager, boolean clientHasScope) {
        RealmPermissionEvaluator realmPermissions = proxy(RealmPermissionEvaluator.class, (name, args) -> {
            if ("canManageRealm".equals(name)) {
                return canManageRealm;
            }
            if ("canManageIdentityProviders".equals(name)) {
                return canManageIdentityProviders;
            }
            return null;
        });
        OrganizationPermissionEvaluator organizationPermissions =
                proxy(OrganizationPermissionEvaluator.class, (name, args) -> {
                    if ("canManage".equals(name) && args != null && args.length == 1) {
                        return organizationManager.test((OrganizationModel) args[0]);
                    }
                    return null;
                });
        ClientModel client = proxy(ClientModel.class, (name, args) -> "hasScope".equals(name) ? clientHasScope : null);
        AdminAuth adminAuth = new AdminAuth(realm, null, user, client);
        return proxy(AdminPermissionEvaluator.class, (name, args) -> switch (name) {
            case "realm" -> realmPermissions;
            case "orgs" -> organizationPermissions;
            case "adminAuth" -> adminAuth;
            default -> null;
        });
    }

    private static <T> T proxy(
            Class<T> type, BiFunction<String, Object[], Object> implementation) {
        Object value = Proxy.newProxyInstance(
                type.getClassLoader(),
                new Class<?>[] {type},
                (proxy, method, args) -> {
                    Object result = implementation.apply(method.getName(), args);
                    return result != null ? result : defaultValue(method.getReturnType());
                });
        return type.cast(value);
    }

    private static Object defaultValue(Class<?> type) {
        if (!type.isPrimitive()) {
            return null;
        }
        if (type == boolean.class) {
            return false;
        }
        if (type == char.class) {
            return '\0';
        }
        if (type == byte.class) {
            return (byte) 0;
        }
        if (type == short.class) {
            return (short) 0;
        }
        if (type == int.class) {
            return 0;
        }
        if (type == long.class) {
            return 0L;
        }
        if (type == float.class) {
            return 0F;
        }
        return 0D;
    }
}
