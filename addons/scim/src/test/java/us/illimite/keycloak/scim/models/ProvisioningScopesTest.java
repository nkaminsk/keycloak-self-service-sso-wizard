package us.illimite.keycloak.scim.models;

import static org.junit.Assert.*;

import java.util.List;
import java.util.Set;
import org.junit.Test;

import us.illimite.keycloak.scim.errors.ProvisioningException;

/** The ten Auth0 provisioning scopes: get, post, put, patch and delete, for users and for groups. */
public class ProvisioningScopesTest {
    @Test public void defaultsToEveryUserOperationAndNoGroups() {
        assertEquals(Set.of("get:users","post:users","put:users","patch:users","delete:users"), ProvisioningScopes.DEFAULT);
    }
    @Test public void storesACanonicalSpaceSeparatedForm() {
        String stored=ProvisioningScopes.format(Set.of("post:users","get:groups","get:users"));
        assertEquals("get:groups get:users post:users", stored);
        assertEquals(Set.of("post:users","get:groups","get:users"), ProvisioningScopes.parse(stored));
    }
    @Test public void validatesLikeAuth0() {
        assertEquals(Set.of("get:users"), ProvisioningScopes.validate(List.of("get:users")));
        assertEquals("unknown scopes are rejected", "invalid_scopes",
                assertThrows(ProvisioningException.class,()->ProvisioningScopes.validate(List.of("get:users","admin:realm"))).getMessage());
        assertEquals("no user scope means no SCIM", "users_scope_required",
                assertThrows(ProvisioningException.class,()->ProvisioningScopes.validate(List.of("get:groups"))).getMessage());
        assertEquals("invalid_scopes",assertThrows(ProvisioningException.class,()->ProvisioningScopes.validate(List.of())).getMessage());
        assertEquals("invalid_scopes",assertThrows(ProvisioningException.class,()->ProvisioningScopes.validate(null)).getMessage());
    }
    @Test public void answersPerOperationAndPerKind() {
        Set<String> readOnly=Set.of("get:users");
        assertTrue(ProvisioningScopes.allows(readOnly,"GET","USER"));
        assertFalse(ProvisioningScopes.allows(readOnly,"POST","USER"));
        assertFalse(ProvisioningScopes.allows(readOnly,"GET","GROUP"));
        assertTrue(ProvisioningScopes.allowsKind(readOnly,"USER"));
        assertFalse(ProvisioningScopes.allowsKind(readOnly,"GROUP"));
        assertTrue(ProvisioningScopes.allows(ProvisioningScopes.ALL,"DELETE","GROUP"));
    }

    @Test public void rejectsNullScopeAlongsideAllowedScope() {
        assertEquals("invalid_scopes", assertThrows(ProvisioningException.class,
                () -> ProvisioningScopes.validate(java.util.Arrays.asList("get:users", null))).getMessage());
    }
}
