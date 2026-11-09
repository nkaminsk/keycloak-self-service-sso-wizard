package us.illimite.keycloak.idpsetup.service;

import static org.junit.Assert.*;

import jakarta.ws.rs.core.Response.Status;
import java.util.List;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.model.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.representations.SetupLinkPurpose;

/** Like Auth0's ticket, the issuer decides the connection's display name and whether it is a login-page button. */
public class LinkPresentationTest {
    private static void rejects(String code, Runnable call) {
        IdentityProviderSetupException error = assertThrows(IdentityProviderSetupException.class, call::run);
        assertEquals(code, error.getError());
        assertEquals(Status.BAD_REQUEST, error.getStatus());
    }

    @Test public void newConnectionsAreHiddenByDefaultAndNamedAfterTheirOrganization() {
        var presentation = IdentityProviderSetupService.presentation(SetupLinkPurpose.CREATE, null, null, List.of("Acme"));
        assertEquals("Acme", presentation.displayName());
        assertFalse("Auth0 shows the button only when the issuer asks", presentation.showOnLoginPage());
        var realm = IdentityProviderSetupService.presentation(SetupLinkPurpose.CREATE, null, null, List.of());
        assertNull("no organization, no default name", realm.displayName());
        var shared = IdentityProviderSetupService.presentation(SetupLinkPurpose.CREATE, null, null, List.of("Acme", "Beta"));
        assertNull(shared.displayName());
    }

    @Test public void issuerChoicesAreKeptTrimmedAndValidated() {
        var chosen = IdentityProviderSetupService.presentation(SetupLinkPurpose.CREATE, "  Acme Workforce  ", true, List.of("Acme"));
        assertEquals("Acme Workforce", chosen.displayName());
        assertTrue(chosen.showOnLoginPage());
        for (String bad : new String[] {"x".repeat(81), "<b>Acme</b>", "Acme\nInc", "Acme\u202EInc", "   "})
            rejects("invalid_display_name", () -> IdentityProviderSetupService.presentation(SetupLinkPurpose.CREATE, bad, null, List.of()));
    }

    @Test public void onlyNewConnectionLinksCarryPresentation() {
        for (SetupLinkPurpose purpose : new SetupLinkPurpose[] {SetupLinkPurpose.ROTATE_CREDENTIALS, SetupLinkPurpose.MAINTAIN,
                SetupLinkPurpose.PROVISION}) {
            rejects("presentation_unsupported", () -> IdentityProviderSetupService.presentation(purpose, "Acme", null, List.of()));
            rejects("presentation_unsupported", () -> IdentityProviderSetupService.presentation(purpose, null, true, List.of()));
            assertNull(IdentityProviderSetupService.presentation(purpose, null, null, List.of("Acme")).displayName());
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
