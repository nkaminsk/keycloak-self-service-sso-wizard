/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.security;

import java.util.Set;
import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;
import static org.junit.Assert.*;

public class ProviderScopeTest {
    @Test public void realmWideScopeRemainsUnscoped() {
        IdentityProviderModel provider = new IdentityProviderModel();
        assertNull(ProviderScope.singleOrganizationId(provider));
        assertFalse(ProviderScope.isShared(provider));
    }
    @Test public void oneOrganizationRemainsExactlyBound() {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setOrganizationIds(Set.of("acme"));
        assertEquals("acme", ProviderScope.singleOrganizationId(provider));
        assertFalse(ProviderScope.isShared(provider));
    }
    @Test public void sharedScopeNeverSelectsAnArbitraryOrganization() {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setOrganizationIds(Set.of("acme", "globex"));
        assertTrue(ProviderScope.isShared(provider));
        assertThrows(IllegalArgumentException.class, () -> ProviderScope.singleOrganizationId(provider));
    }
}
