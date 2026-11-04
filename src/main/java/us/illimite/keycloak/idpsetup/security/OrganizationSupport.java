package us.illimite.keycloak.idpsetup.security;

import org.keycloak.models.KeycloakSession;
import org.keycloak.organization.OrganizationProvider;

/** Effective availability: a disabled server feature has no provider factory. */
public final class OrganizationSupport {
    private OrganizationSupport() {}

    public static boolean available(KeycloakSession session) {
        return session.getContext().getRealm().isOrganizationsEnabled()
                && session.getProvider(OrganizationProvider.class) != null;
    }
}
