package us.illimite.keycloak.idpsetup.controllers;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import jakarta.ws.rs.core.Response;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.services.sessions.SetupSessionService;

public class SetupSessionDescriptionTest {
    @Test
    public void unavailableSessionExplainsSingleUseWithoutDisclosingItsActualState() {
        String description = SetupAppResource.publicDescription(new SetupSessionService.InvalidCapabilityException());
        assertTrue(description.contains("Completed links cannot be reused"));
        assertTrue(description.contains("If setup is unfinished"));
        assertFalse(description.contains("try again"));
    }

    @Test
    public void retiredPoliciesExplainHowToReplaceTheInvitation() {
        for (String code : new String[] { "retired_domain_policy", "retired_activation_policy",
                "retired_oidc_authentication" }) {
            var error = new IdentityProviderSetupException(code, "Internal policy details", Response.Status.CONFLICT);
            String description = SetupAppResource.publicDescription(error);
            assertTrue(code, description.contains("Ask the person who sent it for a new setup link."));
            assertFalse(code, description.contains("Internal policy details"));
        }
    }
}
