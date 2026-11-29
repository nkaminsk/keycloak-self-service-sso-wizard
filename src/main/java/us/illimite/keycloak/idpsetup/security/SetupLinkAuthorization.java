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

import java.util.Objects;

import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.OrganizationPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;

/** Converts Keycloak admin authentication and FGAP decisions into setup-link-specific authority. */
public final class SetupLinkAuthorization {

    public static final String MANAGE_SETUP_LINKS_ROLE = "manage-idp-setup-links";

    private final AdminPermissionEvaluator permissions;
    private final RealmModel realm;

    public SetupLinkAuthorization(AdminPermissionEvaluator permissions, RealmModel realm) {
        this.permissions = Objects.requireNonNull(permissions, "permissions");
        this.realm = Objects.requireNonNull(realm, "realm");
    }

    public static boolean permitsRealmWide(DeploymentPolicy policy, SetupLinkActor actor) {
        return policy.allowRealmWideLinks() && actor != null && actor.platformAdmin();
    }

    public SetupLinkActor actorForManage() {
        AdminAuth adminAuth = permissions.adminAuth();
        UserModel user = adminAuth == null ? null : adminAuth.getUser();
        if (user == null || user.getId() == null) {
            throw denied();
        }

        RealmPermissionEvaluator realmPermissions = permissions.realm();
        boolean platformAdmin = realmPermissions != null
                && realmPermissions.canManageRealm()
                && realmPermissions.canManageIdentityProviders();

        if (!platformAdmin) {
            if (!adminAuth.hasRealmRole(MANAGE_SETUP_LINKS_ROLE)) {
                throw denied();
            }
        }

        OrganizationPermissionEvaluator organizationPermissions = permissions.orgs();
        return new SetupLinkActor(
                user.getId(),
                platformAdmin,
                realmPermissions != null && realmPermissions.canManageIdentityProviders(),
                organization -> organizationPermissions != null
                        && organizationPermissions.canManage(organization),
                () -> platformAdmin && permissions.users() != null && permissions.users().canManage());
    }

    private static SetupLinkActor.AccessDeniedException denied() {
        return new SetupLinkActor.AccessDeniedException("Setup-link administration access denied");
    }
}
