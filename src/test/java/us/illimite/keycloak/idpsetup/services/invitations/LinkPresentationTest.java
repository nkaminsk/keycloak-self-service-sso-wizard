package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;

/** Like Auth0's ticket, the issuer decides the connection's display name and whether it is a login-page button. */
public class LinkPresentationTest {
    private static void rejects(String code, Runnable call) {
        IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class, call::run);
        assertEquals(code, error.getError());
        assertEquals(Status.BAD_REQUEST, error.getStatus());
    }

    @Test public void newConnectionsAreHiddenByDefaultAndNamedAfterTheirOrganization() {
        var presentation = InvitationPolicyService.presentation(SetupLinkPurpose.CREATE, null, null, "Acme");
        assertEquals("Acme", presentation.displayName());
        assertFalse("Auth0 shows the button only when the issuer asks", presentation.showOnLoginPage());
        var realm = InvitationPolicyService.presentation(SetupLinkPurpose.CREATE, null, null, null);
        assertNull("no organization, no default name", realm.displayName());
    }

    @Test public void issuerChoicesAreKeptTrimmedAndValidated() {
        var chosen = InvitationPolicyService.presentation(SetupLinkPurpose.CREATE, "  Acme Workforce  ", true, "Acme");
        assertEquals("Acme Workforce", chosen.displayName());
        assertTrue(chosen.showOnLoginPage());
        for (String bad : new String[] {"x".repeat(81), "<b>Acme</b>", "Acme\nInc", "Acme\u202EInc", "   "})
            rejects("invalid_display_name", () -> InvitationPolicyService.presentation(SetupLinkPurpose.CREATE, bad, null, null));
    }

    @Test public void onlyNewConnectionLinksCarryPresentation() {
        for (SetupLinkPurpose purpose : new SetupLinkPurpose[] {SetupLinkPurpose.ROTATE_CREDENTIALS, SetupLinkPurpose.MAINTAIN,
                SetupLinkPurpose.PROVISION}) {
            rejects("presentation_unsupported", () -> InvitationPolicyService.presentation(purpose, "Acme", null, null));
            rejects("presentation_unsupported", () -> InvitationPolicyService.presentation(purpose, null, true, null));
            assertNull(InvitationPolicyService.presentation(purpose, null, null, "Acme").displayName());
        }
    }

    @Test public void customersNoLongerNameNewConnections() {
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setPurpose(SetupLinkPurpose.CREATE);
        IdentityProviderSetupService.requireIssuerDisplayName(link, null);
        IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class,
                () -> IdentityProviderSetupService.requireIssuerDisplayName(link, "Customer name"));
        assertEquals("display_name_fixed", error.getError());
    }
}
