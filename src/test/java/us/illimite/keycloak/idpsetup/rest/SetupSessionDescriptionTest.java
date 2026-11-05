package us.illimite.keycloak.idpsetup.rest;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import us.illimite.keycloak.idpsetup.security.SetupSessionService;

public class SetupSessionDescriptionTest {
    @Test
    public void unavailableSessionExplainsSingleUseWithoutDisclosingItsActualState() {
        String description = SetupAppResource.publicDescription(new SetupSessionService.InvalidCapabilityException());
        assertTrue(description.contains("Completed links cannot be reused"));
        assertTrue(description.contains("If setup is unfinished"));
        assertFalse(description.contains("try again"));
    }
}
