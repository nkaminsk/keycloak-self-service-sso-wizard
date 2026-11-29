package us.illimite.keycloak.idpsetup.services.connections;

import static org.junit.Assert.*;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.Test;
import us.illimite.keycloak.scim.services.ConnectionProvisioning;

public class ConnectionProvisioningStatusTest {
    @Test public void statusIsNeverLookedUpWhenTheFeatureIsOff() {
        AtomicBoolean looked = new AtomicBoolean();
        assertTrue(ConnectionAccessService.provisioningStatus(false, () -> {
            looked.set(true);
            return Optional.of(new ConnectionProvisioning.Status("c", "ACTIVE", 5L));
        }).isEmpty());
        assertFalse(looked.get());
        assertEquals("ACTIVE", ConnectionAccessService.provisioningStatus(true,
                () -> Optional.of(new ConnectionProvisioning.Status("c", "ACTIVE", 5L))).orElseThrow().state());
    }
}
