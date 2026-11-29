package us.illimite.keycloak.idpsetup.providers.broker;

import org.keycloak.broker.oidc.*;
import org.keycloak.broker.provider.*;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.*;
import jakarta.ws.rs.core.Response;

/** Native OIDC protocol implementation with admission and transport boundaries only. */
class SetupOidcIdentityProvider extends OIDCIdentityProvider {
    private final DraftBrokerGuard draft;
    SetupOidcIdentityProvider(KeycloakSession session, OIDCIdentityProviderConfig config) {
        this(session, config, ManagedOidcSession.wrap(session, config));
    }
    SetupOidcIdentityProvider(KeycloakSession session, OIDCIdentityProviderConfig config, KeycloakSession transportSession) {
        super(transportSession, config);
        draft = DraftBrokerGuard.draft(config) ? new DraftBrokerGuard(session, config) : null;
    }
    @Override public Response performLogin(AuthenticationRequest request) {
        if (draft != null) draft.require(request.getAuthenticationSession());
        return super.performLogin(request);
    }
    @Override public Object callback(RealmModel realm, AuthenticationCallback callback, EventBuilder event) {
        return super.callback(realm, draft == null ? callback : draft.wrap(callback), event);
    }
    /**
     * Native token refresh (stored-token retrieval and refresh before logout) receives the caller's session. Build
     * the request on this connection's pinned transport so the customer token endpoint is always revalidated.
     */
    @Override protected org.keycloak.http.simple.SimpleHttpRequest getRefreshTokenRequest(KeycloakSession caller,
            String refreshToken, String clientId, String clientSecret) {
        return super.getRefreshTokenRequest(session, refreshToken, clientId, clientSecret);
    }
}
