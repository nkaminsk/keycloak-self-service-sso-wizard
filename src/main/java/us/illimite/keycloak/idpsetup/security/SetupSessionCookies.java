package us.illimite.keycloak.idpsetup.security;

import java.util.Map;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.Response.Status;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

/** Selects a bearer cookie; a context ID is only a selector and never authenticates a request. */
public final class SetupSessionCookies {
    public static final String CONTEXT_HEADER = "X-IDP-Setup-Context";
    private static final String PREFIX = "kc_idp_setup_session_";

    private SetupSessionCookies() { }

    public record Selection(String token, String contextId) { }

    public static String name(String contextId) {
        if (contextId == null || !contextId.matches("[A-Za-z0-9_-]{1,64}")) {
            throw new SetupSessionService.InvalidCapabilityException();
        }
        return PREFIX + contextId;
    }

    public static Selection select(String requestedContext, Map<String, Cookie> cookies) {
        if (requestedContext != null) {
            Cookie selected = cookies.get(name(requestedContext));
            if (selected == null) throw new SetupSessionService.InvalidCapabilityException();
            return new Selection(selected.getValue(), requestedContext);
        }
        Selection only = null;
        for (Cookie cookie : cookies.values()) {
            if (!cookie.getName().startsWith(PREFIX)) continue;
            String context = cookie.getName().substring(PREFIX.length());
            if (!context.matches("[A-Za-z0-9_-]{1,64}")) continue;
            if (only != null) throw new IdentityProviderSetupException("ambiguous_setup_session",
                    "Open the saved setup URL to select the connection you want to resume", Status.CONFLICT);
            only = new Selection(cookie.getValue(), context);
        }
        if (only == null) throw new SetupSessionService.InvalidCapabilityException();
        return only;
    }
}
