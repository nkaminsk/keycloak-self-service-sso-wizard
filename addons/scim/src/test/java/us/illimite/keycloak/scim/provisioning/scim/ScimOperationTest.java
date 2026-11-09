package us.illimite.keycloak.scim.provisioning.scim;

import static org.junit.Assert.*;
import org.junit.Test;

/** Each SCIM request needs the scope of its own operation; a search POST is a read. */
public class ScimOperationTest {
    @Test public void httpMethodsMapToTheirScopeVerb() {
        assertEquals("GET",KeycloakScopedScimBackend.operation("GET","/realms/r/scim-provisioning/connections/c/scim/v2/Users"));
        assertEquals("POST",KeycloakScopedScimBackend.operation("POST","/realms/r/scim-provisioning/connections/c/scim/v2/Users"));
        assertEquals("PUT",KeycloakScopedScimBackend.operation("put","/x/Users/u"));
        assertEquals("PATCH",KeycloakScopedScimBackend.operation("PATCH","/x/Groups/g"));
        assertEquals("DELETE",KeycloakScopedScimBackend.operation("DELETE","/x/Users/u"));
        assertEquals("a search POST is a read","GET",KeycloakScopedScimBackend.operation("POST","/x/Users/.search"));
        assertNull("no request, no operation",KeycloakScopedScimBackend.operation(null,null));
    }
}
