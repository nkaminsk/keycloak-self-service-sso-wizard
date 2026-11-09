package us.illimite.keycloak.idpsetup.service;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.model.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.representations.SetupLinkPurpose;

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
                () -> IdentityProviderSetupService.requireProvisioningReady(link, feature, NOW));
        assertEquals(code, error.getError());
        assertEquals(status, error.getStatus());
    }

    @Test public void connectionQuotaIsAConflictTheRecipientCanUnderstand() {
        var limit = IdentityProviderSetupService.provisioningFailure(
                new us.illimite.keycloak.scim.management.ManagementException("provisioning_connection_limit"));
        assertEquals("provisioning_limit_reached", limit.getError());
        assertEquals(Status.CONFLICT, limit.getStatus());
        for (RuntimeException other : new RuntimeException[] {
                new us.illimite.keycloak.scim.management.ManagementException("provisioning_recovery_required"),
                new us.illimite.keycloak.scim.provisioning.ProvisioningException("invalid_provider")}) {
            var failure = IdentityProviderSetupService.provisioningFailure(other);
            assertEquals("provisioning_failed", failure.getError());
            assertEquals(Status.CONFLICT, failure.getStatus());
        }
    }
    @Test public void activatedOfferIsReady() {
        IdentityProviderSetupService.requireProvisioningReady(activatedOffer(), true, NOW);
        assertTrue(IdentityProviderSetupService.provisioningOffered(activatedOffer(), true));
    }

    @Test public void withdrawnOfferPreservesCompletedSingleSignOn() {
        IdentityProviderSetupLink link = activatedOffer();
        link.setProvisioningWithdrawnAt(NOW - 1);
        assertEquals(IdentityProviderSetupStatus.ACTIVATED, link.getStatus());
        assertFalse(IdentityProviderSetupService.provisioningOffered(link, true));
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
        assertFalse(IdentityProviderSetupService.provisioningOffered(activatedOffer(), false));
        rejects("provisioning_unavailable", Status.NOT_FOUND, activatedOffer(), false);
    }

    @Test public void linkWithoutOfferIsUnavailable() {
        IdentityProviderSetupLink link = activatedOffer();
        link.setProvisioningOffered(false);
        assertFalse(IdentityProviderSetupService.provisioningOffered(link, true));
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
        IdentityProviderSetupService.requireProvisioningReady(addProvisioningLink(), true, NOW);
        assertTrue(IdentityProviderSetupService.provisioningOffered(addProvisioningLink(), true));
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
