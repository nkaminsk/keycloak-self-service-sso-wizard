package us.illimite.keycloak.idpsetup.security;

import java.net.URI;
import java.util.Map;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response.Status;

import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.urls.UrlType;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.services.sessions.SetupSessionService;

/** Issues and selects scoped browser-session cookies and validates same-origin recovery. */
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

    public static NewCookie issue(KeycloakSession session, String contextId, String token, int expiresAt) {
        return new NewCookie.Builder(name(contextId)).value(token)
                .path(sessionCookiePath(session)).httpOnly(true).secure(requireSecureCookie(session))
                .sameSite(NewCookie.SameSite.LAX).maxAge(Math.max(0, expiresAt - Time.currentTime())).build();
    }

    private static boolean sameFrontendOrigin(KeycloakSession session, String origin) {
        try {
            URI candidate = URI.create(origin);
            URI expected = session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
            return candidate.getHost() != null && candidate.getUserInfo() == null
                    && candidate.getRawQuery() == null && candidate.getRawFragment() == null
                    && (candidate.getRawPath() == null || candidate.getRawPath().isEmpty())
                    && expected.getScheme().equalsIgnoreCase(candidate.getScheme())
                    && expected.getHost().equalsIgnoreCase(candidate.getHost())
                    && originPort(expected) == originPort(candidate);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static int originPort(URI origin) {
        return origin.getPort() >= 0 ? origin.getPort() : "https".equalsIgnoreCase(origin.getScheme()) ? 443 : 80;
    }

    private static String sessionCookiePath(KeycloakSession session) {
        return KeycloakUriBuilder.fromUri(session.getContext().getUri().getBaseUri())
                .path("realms").path(session.getContext().getRealm().getName())
                .path("idp-setup").build().getRawPath();
    }

    private static boolean requireSecureCookie(KeycloakSession session) {
        DeploymentPolicy policy = DeploymentPolicy.fromEnvironment();
        String host = session.getContext().getUri().getRequestUri().getHost();
        boolean loopback = "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host) || "::1".equals(host);
        boolean https = "https".equalsIgnoreCase(
                session.getContext().getUri(UrlType.FRONTEND).getBaseUri().getScheme());
        return https || !(policy.developmentMode() && loopback);
    }

    public static void requireRecoveryHeaders(KeycloakSession session, String recoverHeader, String origin, String fetchSite) {
        if (!"1".equals(recoverHeader)
                || (fetchSite != null && !"same-origin".equals(fetchSite))
                || (origin != null && !sameFrontendOrigin(session, origin))) {
            throw new SetupSessionService.InvalidCapabilityException();
        }
    }

    public static void requireContext(String selected, String resolved) {
        if (!resolved.equals(selected)) throw new SetupSessionService.InvalidCapabilityException();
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
