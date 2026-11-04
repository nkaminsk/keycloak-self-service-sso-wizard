/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.security;

import java.util.Set;
import org.keycloak.models.IdentityProviderModel;

/** Setup capabilities bind one organization; Keycloak's shared providers need native administration. */
public final class ProviderScope {
    private ProviderScope() {}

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
