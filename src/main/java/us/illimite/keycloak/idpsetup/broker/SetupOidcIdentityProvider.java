package us.illimite.keycloak.idpsetup.broker;

import org.keycloak.broker.oidc.*;
import org.keycloak.broker.provider.*;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.*;
import jakarta.ws.rs.core.Response;

/** Native OIDC protocol implementation with admission and transport boundaries only. */
class SetupOidcIdentityProvider extends OIDCIdentityProvider {
    private final DraftBrokerGuard draft;
    SetupOidcIdentityProvider(KeycloakSession session, OIDCIdentityProviderConfig config) {
        this(session, config, ManagedOidcSession.wrap(session));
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
}
