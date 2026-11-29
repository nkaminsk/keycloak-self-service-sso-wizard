package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;

public class ProvisionForLinkTest {
    private static final int NOW = 1_000;

    private static IdentityProviderSetupLink activatedOffer() {
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setPurpose(SetupLinkPurpose.CREATE);
        link.setStatus(IdentityProviderSetupStatus.ACTIVATED);
        link.setExpiresAt(NOW + 60);
        link.setProvisioningOffered(true);
        link.setProvisioningTokenDays(365);
        return link;
    }

    private static void rejects(String code, Status status, IdentityProviderSetupLink link, boolean feature) {
        IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class,
                () -> SetupLinkProvisioningService.requireProvisioningReady(link, feature, NOW));
        assertEquals(code, error.getError());
        assertEquals(status, error.getStatus());
    }

    @Test public void connectionQuotaIsAConflictTheRecipientCanUnderstand() {
        var limit = SetupLinkProvisioningService.provisioningFailure(
                new us.illimite.keycloak.scim.errors.ManagementException("provisioning_connection_limit"));
        assertEquals("provisioning_limit_reached", limit.getError());
        assertEquals(Status.CONFLICT, limit.getStatus());
        for (RuntimeException other : new RuntimeException[] {
                new us.illimite.keycloak.scim.errors.ManagementException("provisioning_recovery_required"),
                new us.illimite.keycloak.scim.errors.ProvisioningException("invalid_provider")}) {
            var failure = SetupLinkProvisioningService.provisioningFailure(other);
            assertEquals("provisioning_failed", failure.getError());
            assertEquals(Status.CONFLICT, failure.getStatus());
        }
    }
    @Test public void activatedOfferIsReady() {
        SetupLinkProvisioningService.requireProvisioningReady(activatedOffer(), true, NOW);
        assertTrue(SetupLinkProvisioningService.provisioningOffered(activatedOffer(), true));
    }

    @Test public void withdrawnOfferPreservesCompletedSingleSignOn() {
        IdentityProviderSetupLink link = activatedOffer();
        link.setProvisioningWithdrawnAt(NOW - 1);
        assertEquals(IdentityProviderSetupStatus.ACTIVATED, link.getStatus());
        assertFalse(SetupLinkProvisioningService.provisioningOffered(link, true));
        rejects("provisioning_withdrawn", Status.CONFLICT, link, true);
    }

    @Test public void secondProvisionCallIsRejectedWithoutSecret() {
        IdentityProviderSetupLink link = activatedOffer();
        link.setProvisioningConnectionId("connection-1");
        rejects("provisioning_already_enabled", Status.CONFLICT, link, true);
    }

    @Test public void provisionRequiresActivatedLiveLink() {
        IdentityProviderSetupLink draft = activatedOffer();
        draft.setStatus(IdentityProviderSetupStatus.DRAFT_CREATED);
        rejects("provisioning_not_ready", Status.CONFLICT, draft, true);
        IdentityProviderSetupLink revoked = activatedOffer();
        revoked.setStatus(IdentityProviderSetupStatus.REVOKED);
        rejects("provisioning_not_ready", Status.CONFLICT, revoked, true);
        IdentityProviderSetupLink expired = activatedOffer();
        expired.setExpiresAt(NOW);
        rejects("provisioning_not_ready", Status.CONFLICT, expired, true);
        IdentityProviderSetupLink rotation = activatedOffer();
        rotation.setPurpose(SetupLinkPurpose.ROTATE_CREDENTIALS);
        rejects("provisioning_not_ready", Status.CONFLICT, rotation, true);
    }

    @Test public void disabledFeatureHidesOffer() {
        assertFalse(SetupLinkProvisioningService.provisioningOffered(activatedOffer(), false));
        rejects("provisioning_unavailable", Status.NOT_FOUND, activatedOffer(), false);
    }

    @Test public void linkWithoutOfferIsUnavailable() {
        IdentityProviderSetupLink link = activatedOffer();
        link.setProvisioningOffered(false);
        assertFalse(SetupLinkProvisioningService.provisioningOffered(link, true));
        rejects("provisioning_unavailable", Status.NOT_FOUND, link, true);
    }
    private static IdentityProviderSetupLink addProvisioningLink() {
        IdentityProviderSetupLink link = activatedOffer();
        link.setPurpose(SetupLinkPurpose.PROVISION);
        link.setStatus(IdentityProviderSetupStatus.ACTIVE);
        link.setTargetProviderInternalId("existing");
        return link;
    }
    @Test public void addProvisioningLinkIsReadyWhileLiveWithoutActivation() {
        SetupLinkProvisioningService.requireProvisioningReady(addProvisioningLink(), true, NOW);
        assertTrue(SetupLinkProvisioningService.provisioningOffered(addProvisioningLink(), true));
        IdentityProviderSetupLink completed = addProvisioningLink();
        completed.setStatus(IdentityProviderSetupStatus.ACTIVATED);
        completed.setProvisioningConnectionId("connection-1");
        rejects("provisioning_already_enabled", Status.CONFLICT, completed, true);
        IdentityProviderSetupLink expired = addProvisioningLink();
        expired.setExpiresAt(NOW - 1);
        rejects("provisioning_not_ready", Status.CONFLICT, expired, true);
        IdentityProviderSetupLink used = addProvisioningLink();
        used.setStatus(IdentityProviderSetupStatus.REVOKED);
        rejects("provisioning_not_ready", Status.CONFLICT, used, true);
    }
    @Test public void addProvisioningLinksNeverConfigureSingleSignOn() {
        IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class,
                () -> IdentityProviderSetupService.requireSingleSignOnLink(addProvisioningLink()));
        assertEquals("sso_not_offered", error.getError());
        assertEquals(Status.CONFLICT, error.getStatus());
        IdentityProviderSetupService.requireSingleSignOnLink(activatedOffer());
    }
}
