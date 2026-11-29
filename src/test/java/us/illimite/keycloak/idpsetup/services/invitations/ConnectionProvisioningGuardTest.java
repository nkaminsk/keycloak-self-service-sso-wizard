package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import java.util.List;
import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderConnectionSummary;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class ConnectionProvisioningGuardTest {
    @Test public void addingOrganizationToProvisionedConnectionIsRejected() {
        IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class,
                () -> IdentityProviderSetupService.requireShareable(true));
        assertEquals("provisioning_blocks_sharing", error.getError());
        assertEquals(Status.CONFLICT, error.getStatus());
        IdentityProviderSetupService.requireShareable(false);
    }

    @Test public void disableRequiresUserManagementOwner() {
        for (SetupLinkActor actor : new SetupLinkActor[] {
                new SetupLinkActor("u", true, true, organization -> true, () -> false),
                new SetupLinkActor("u", false, false, organization -> true, () -> true)}) {
            IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class,
                    () -> IdentityProviderSetupService.requireProvisioningOwner(actor));
            assertEquals("provisioning_access_denied", error.getError());
            assertEquals(Status.FORBIDDEN, error.getStatus());
        }
        IdentityProviderSetupService.requireProvisioningOwner(new SetupLinkActor("u", true, true, organization -> true, () -> true));
    }

    @Test public void legacySummaryConstructorCarriesNoProvisioning() {
        var summary = new IdentityProviderConnectionSummary("id", "alias", "name", "oidc", List.of(), false, true, true, true);
        assertNull(summary.provisioningState());
        assertNull(summary.provisioningTokenExpiresAt());
    }
}
