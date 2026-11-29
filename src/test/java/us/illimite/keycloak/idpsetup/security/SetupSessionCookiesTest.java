package us.illimite.keycloak.idpsetup.security;

import static org.junit.Assert.*;
import java.util.Map;
import jakarta.ws.rs.core.Cookie;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.services.sessions.SetupSessionService;

public class SetupSessionCookiesTest {
    private final Cookie a = new Cookie(SetupSessionCookies.name("link-a"), "A".repeat(43));
    private final Cookie b = new Cookie(SetupSessionCookies.name("link-b"), "B".repeat(43));
    private Map<String, Cookie> both() { return Map.of(a.getName(), a, b.getName(), b); }

    @Test public void explicitContextSelectsOnlyItsBearerEvenWithAnotherLinkOpen() {
        assertNotEquals(a.getName(), b.getName());
        assertEquals(a.getValue(), SetupSessionCookies.select("link-a", both()).token());
        assertEquals(b.getValue(), SetupSessionCookies.select("link-b", both()).token());
        assertEquals("link-a", SetupSessionCookies.select("link-a", both()).contextId());
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> SetupSessionCookies.select("unowned", both()));
    }

    @Test public void unselectedRecoveryDoesNotChooseArbitrarilyAmongMultipleLinks() {
        var denied = assertThrows(IdentityProviderSetupException.class,
                () -> SetupSessionCookies.select(null, both()));
        assertEquals("ambiguous_setup_session", denied.getError());
        assertEquals(409, denied.getStatus().getStatusCode());
        assertEquals(a.getValue(), SetupSessionCookies.select(null, Map.of(a.getName(), a)).token());
    }

    @Test public void oldUnscopedCookieCannotAuthenticateOrOverrideTheCurrentContext() {
        Cookie legacy = new Cookie("kc_idp_setup_session", "L".repeat(43));
        var withCurrent = Map.of(a.getName(), a, legacy.getName(), legacy);
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> SetupSessionCookies.select(null, Map.of(legacy.getName(), legacy)));
        assertEquals(a.getValue(), SetupSessionCookies.select("link-a", withCurrent).token());
        assertEquals(a.getValue(), SetupSessionCookies.select(null, withCurrent).token());
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> SetupSessionCookies.select("unowned", Map.of(legacy.getName(), legacy)));
    }

    @Test public void invalidSelectorsAndMissingCookiesCannotBecomeCookieNames() {
        for (String value : new String[] { "", "../admin", "x;y", "a".repeat(65) }) {
            assertThrows(SetupSessionService.InvalidCapabilityException.class,
                    () -> SetupSessionCookies.select(value, both()));
        }
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> SetupSessionCookies.select(null, Map.of()));
    }
}
