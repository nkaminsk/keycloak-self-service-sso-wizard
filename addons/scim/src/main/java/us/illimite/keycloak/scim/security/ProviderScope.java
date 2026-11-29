/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.scim.security;

import java.util.Set;
import org.keycloak.models.IdentityProviderModel;

import us.illimite.keycloak.scim.models.ManagementScope;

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

    public static final java.util.Set<String> ENTERPRISE_TYPES=java.util.Set.of("oidc","keycloak-oidc","saml");
    /** The SSO wizard marks providers it has not finished; they are never provisioning targets. */
    public static final String SETUP_DRAFT_KEY="kc.setup.link.id";
    /** An enabled, finished OIDC or SAML connection. Social providers have no directory to provision from. */
    private static boolean selectable(IdentityProviderModel provider) {
        return provider!=null&&provider.isEnabled()&&ENTERPRISE_TYPES.contains(provider.getProviderId())
            &&(provider.getConfig()==null||!provider.getConfig().containsKey(SETUP_DRAFT_KEY));
    }
    /** Selectable, and bound to exactly this organization, or to none for realm-wide connections. */
    public static boolean providerInScope(ManagementScope authority,IdentityProviderModel provider) {
        if(!selectable(provider))return false;
        java.util.Set<String> ids=provider.getOrganizationIds()==null?java.util.Set.of():provider.getOrganizationIds();
        return authority.realmWide()?ids.isEmpty():ids.equals(java.util.Set.of(authority.organizationId()));
    }
}
