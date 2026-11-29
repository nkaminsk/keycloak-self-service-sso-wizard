package us.illimite.keycloak.scim.models;

import static org.junit.Assert.*;

import org.junit.Test;

/** Each SCIM request needs the scope of its own operation; a search POST is a read. */
public class ScimOperationTest {
    @Test public void httpMethodsMapToTheirScopeVerb() {
        assertEquals("GET",ProvisioningScopes.operation("GET","/realms/r/scim-provisioning/connections/c/scim/v2/Users"));
        assertEquals("POST",ProvisioningScopes.operation("POST","/realms/r/scim-provisioning/connections/c/scim/v2/Users"));
        assertEquals("PUT",ProvisioningScopes.operation("put","/x/Users/u"));
        assertEquals("PATCH",ProvisioningScopes.operation("PATCH","/x/Groups/g"));
        assertEquals("DELETE",ProvisioningScopes.operation("DELETE","/x/Users/u"));
        assertEquals("a search POST is a read","GET",ProvisioningScopes.operation("POST","/x/Users/.search"));
        assertNull("no request, no operation",ProvisioningScopes.operation(null,null));
    }
}
