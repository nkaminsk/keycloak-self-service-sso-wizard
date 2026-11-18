/* Copyright 2026 illimitÃ©. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.representations;

import java.util.List;

/** Read-only native connection metadata; organization IDs contain only associations visible to the caller. */
public record IdentityProviderConnectionSummary(
        String id,
        String alias,
        String displayName,
        String providerType,
        List<String> organizationIds,
        boolean shared,
        boolean updateAllowed,
        boolean enabled,
        boolean linkOrganizationsAllowed,
        String provisioningConnectionId,
        String provisioningState,
        Long provisioningTokenExpiresAt) {

    /** A connection summary without provisioning details (provisioning off or never set up). */
    public IdentityProviderConnectionSummary(String id, String alias, String displayName, String providerType,
            List<String> organizationIds, boolean shared, boolean updateAllowed, boolean enabled,
            boolean linkOrganizationsAllowed) {
        this(id, alias, displayName, providerType, organizationIds, shared, updateAllowed, enabled,
                linkOrganizationsAllowed, null, null, null);
    }
}
