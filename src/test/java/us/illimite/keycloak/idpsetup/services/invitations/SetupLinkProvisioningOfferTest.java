package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest.ProvisioningOffer;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class SetupLinkProvisioningOfferTest {
    private static final SetupLinkActor OWNER = new SetupLinkActor("u", true, true, organization -> true, () -> true);

    private static ProvisioningOffer offer(Integer days) {
        ProvisioningOffer offer = new ProvisioningOffer();
        offer.setTokenLifetimeDays(days);
        return offer;
    }

    private static void rejects(String code, Status status, Runnable call) {
        IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class, call::run);
        assertEquals(code, error.getError());
        assertEquals(status, error.getStatus());
    }

    @Test public void featureOffIsUnavailable() {
        rejects("provisioning_unavailable", Status.NOT_FOUND, () -> SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.CREATE, 1, OWNER, false));
    }

    @Test public void onlyNewRealmWideOrSingleOrganizationConnections() {
        rejects("provisioning_scope_unsupported", Status.BAD_REQUEST, () -> SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.MAINTAIN, 1, OWNER, true));
        rejects("provisioning_scope_unsupported", Status.BAD_REQUEST, () -> SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.CREATE, 2, OWNER, true));
        assertEquals("realm-wide create links may offer provisioning", 365, SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.CREATE, 0, OWNER, true));
    }

    @Test public void requiresUserManagementOwner() {
        SetupLinkActor withoutUsers = new SetupLinkActor("u", true, true, organization -> true, () -> false);
        SetupLinkActor delegated = new SetupLinkActor("u", false, false, organization -> true, () -> false);
        for (SetupLinkActor actor : new SetupLinkActor[] {withoutUsers, delegated})
            rejects("provisioning_access_denied", Status.FORBIDDEN, () -> SetupLinkProvisioningService
                    .validateProvisioningOffer(offer(null), SetupLinkPurpose.CREATE, 1, actor, true));
    }

    @Test public void lifetimeIsOneThroughThreeHundredSixtySixDays() {
        for (int days : new int[] {0, 367})
            rejects("invalid_provisioning_lifetime", Status.BAD_REQUEST, () -> SetupLinkProvisioningService
                    .validateProvisioningOffer(offer(days), SetupLinkPurpose.CREATE, 1, OWNER, true));
        assertEquals(365, SetupLinkProvisioningService.validateProvisioningOffer(offer(null), SetupLinkPurpose.CREATE, 1, OWNER, true));
        assertEquals(30, SetupLinkProvisioningService.validateProvisioningOffer(offer(30), SetupLinkPurpose.CREATE, 1, OWNER, true));
    }

    @Test public void threeArgumentActorHasNoUserManagement() {
        assertEquals(false, new SetupLinkActor("u", true, organization -> true).userManager());
    }
    /** "Add provisioning" links bring SCIM to a connection that already exists (Auth0's edit-connection ticket). */
    @Test public void existingConnectionsCanBeOfferedProvisioning() {
        assertEquals(365, SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.PROVISION, 1, OWNER, true));
        assertEquals(365, SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.PROVISION, 0, OWNER, true));
        rejects("provisioning_scope_unsupported", Status.BAD_REQUEST, () -> SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.PROVISION, 2, OWNER, true));
        rejects("provisioning_scope_unsupported", Status.BAD_REQUEST, () -> SetupLinkProvisioningService
                .validateProvisioningOffer(offer(null), SetupLinkPurpose.ROTATE_CREDENTIALS, 1, OWNER, true));
    }
    @Test public void addProvisioningLinksRequireTheOffer() {
        rejects("provisioning_required", Status.BAD_REQUEST,
                () -> SetupLinkProvisioningService.requireProvisioningPurpose(SetupLinkPurpose.PROVISION, null));
        SetupLinkProvisioningService.requireProvisioningPurpose(SetupLinkPurpose.PROVISION, offer(null));
        SetupLinkProvisioningService.requireProvisioningPurpose(SetupLinkPurpose.CREATE, null);
    }
    @Test public void scopesDefaultToEveryUserOperationAndAreValidated() {
        assertEquals(us.illimite.keycloak.scim.models.ProvisioningScopes.DEFAULT,
                SetupLinkProvisioningService.provisioningScopes(offer(null)));
        ProvisioningOffer chosen = offer(null);
        chosen.setScopes(java.util.List.of("get:users", "patch:users", "get:groups"));
        assertEquals(java.util.Set.of("get:users", "patch:users", "get:groups"), SetupLinkProvisioningService.provisioningScopes(chosen));
        for (java.util.List<String> invalid : java.util.List.of(java.util.List.of("get:groups"), java.util.List.of("get:users", "read:all"),
                java.util.Arrays.asList("get:users", null), java.util.List.<String>of())) {
            ProvisioningOffer bad = offer(null);
            bad.setScopes(invalid);
            rejects("invalid_provisioning_scopes", Status.BAD_REQUEST, () -> SetupLinkProvisioningService.provisioningScopes(bad));
        }
    }
}
