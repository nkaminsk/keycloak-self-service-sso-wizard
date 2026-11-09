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
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

import org.keycloak.models.OrganizationModel;

/**
 * The authenticated issuer and the exact authority available to setup-link operations. Organization authority lets
 * an issuer invite new connections for those organizations; changing an existing native connection's trust material
 * or associations additionally requires native identity-provider authority ({@code manage-identity-providers}).
 */
public record SetupLinkActor(
        String userId,
        boolean platformAdmin,
        boolean identityProviderManager,
        Predicate<OrganizationModel> organizationManager,
        BooleanSupplier userManagement) {

    /** Only provisioning operations evaluate native user-management authority. */
    public boolean userManager() {
        return userManagement.getAsBoolean();
    }

    public SetupLinkActor {
        userId = Objects.requireNonNull(userId, "userId");
        organizationManager = Objects.requireNonNull(organizationManager, "organizationManager");
        identityProviderManager = identityProviderManager || platformAdmin;
        userManagement = Objects.requireNonNull(userManagement, "userManagement");
    }

    /** Platform administrators hold native identity-provider authority; other issuers do not. */
    public SetupLinkActor(String userId, boolean platformAdmin, Predicate<OrganizationModel> organizationManager) {
        this(userId, platformAdmin, platformAdmin, organizationManager);
    }

    public SetupLinkActor(String userId, boolean platformAdmin, boolean identityProviderManager,
            Predicate<OrganizationModel> organizationManager) {
        this(userId, platformAdmin, identityProviderManager, organizationManager, () -> false);
    }

    public void requireIdentityProviderManagement() {
        if (!identityProviderManager) {
            throw new AccessDeniedException("Native identity-provider administration required");
        }
    }

    public boolean canManage(OrganizationModel organization) {
        return platformAdmin || (organization != null && organizationManager.test(organization));
    }

    public void requireManage(OrganizationModel organization) {
        if (!canManage(organization)) {
            throw new AccessDeniedException("Organization access denied");
        }
    }

    public void requirePlatformAdmin() {
        if (!platformAdmin) {
            throw new AccessDeniedException("Realm-wide access denied");
        }
    }

    /** Framework-neutral denial translated to HTTP 403 by the admin REST boundary. */
    public static final class AccessDeniedException extends RuntimeException {
        public AccessDeniedException(String message) {
            super(message);
        }
    }
}
