package us.illimite.keycloak.scim.rest;

import org.junit.Test;
import static org.junit.Assert.*;

public class ProvisioningScopedEventsTest {
    @Test public void connectionAuditHasNoBrowserPrincipalOrSecretEvenWithoutConnection() {
        var event=ProvisioningScopedEvents.seed("realm","connector",null);
        assertEquals("realm",event.getRealmId());
        assertNull(event.getAuthDetails().getUserId());
        assertNull(event.getAuthDetails().getIpAddress());
        assertEquals("connector",event.getDetails().get("provisioningConnectionId"));
        assertEquals("connection-management",event.getDetails().get("authenticationMethod"));
        assertFalse(event.getDetails().containsKey("credential"));
    }
}
