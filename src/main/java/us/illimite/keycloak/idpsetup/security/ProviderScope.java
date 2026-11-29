/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.security;

import java.util.Collections;
import java.util.Set;
import org.keycloak.models.IdentityProviderModel;

import us.illimite.keycloak.idpsetup.models.catalog.ConnectionCatalogFilter;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;

/** Organization scope and catalog visibility for Keycloak identity providers. */
public final class ProviderScope {
    private ProviderScope() {}

    /** Shared providers are visible when the issuer manages at least one associated organization. */
    public static boolean visibleInCatalog(IdentityProviderModel provider, ConnectionCatalogFilter filter,
            Set<String> managedOrganizationIds) {
        Set<String> ids = organizations(provider);
        return ConnectionCatalogFilter.supportedProtocol(provider.getProviderId())
                && (provider.getConfig() == null
                        || !provider.getConfig().containsKey(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY))
                && (!filter.realmOnly() || ids.isEmpty())
                && (filter.organizationId() == null || ids.contains(filter.organizationId()))
                && (managedOrganizationIds == null || !Collections.disjoint(ids, managedOrganizationIds));
    }

    public static boolean isShared(IdentityProviderModel provider) {
        return organizations(provider).size() > 1;
    }

    public static String singleOrganizationId(IdentityProviderModel provider) {
        Set<String> ids = organizations(provider);
        if (ids.size() > 1) throw new IllegalArgumentException("Shared identity providers require native administration");
        return ids.stream().findFirst().orElse(null);
    }

    private static Set<String> organizations(IdentityProviderModel provider) {
        Set<String> ids = provider.getOrganizationIds();
        return ids == null ? Set.of() : ids;
    }
}
