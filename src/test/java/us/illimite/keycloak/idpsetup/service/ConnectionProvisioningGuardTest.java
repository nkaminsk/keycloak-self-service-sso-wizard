package us.illimite.keycloak.idpsetup.service;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderConnectionSummary;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.scim.integration.ConnectionProvisioning;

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

    @Test public void statusIsNeverLookedUpWhenTheFeatureIsOff() {
        AtomicBoolean looked = new AtomicBoolean();
        assertTrue(IdentityProviderSetupService.provisioningStatus(false, () -> {
            looked.set(true);
            return Optional.of(new ConnectionProvisioning.Status("c", "ACTIVE", 5L));
        }).isEmpty());
        assertFalse(looked.get());
        assertEquals("ACTIVE", IdentityProviderSetupService.provisioningStatus(true,
                () -> Optional.of(new ConnectionProvisioning.Status("c", "ACTIVE", 5L))).orElseThrow().state());
    }

    @Test public void legacySummaryConstructorCarriesNoProvisioning() {
        var summary = new IdentityProviderConnectionSummary("id", "alias", "name", "oidc", List.of(), false, true, true, true);
        assertNull(summary.provisioningState());
        assertNull(summary.provisioningTokenExpiresAt());
    }
}
