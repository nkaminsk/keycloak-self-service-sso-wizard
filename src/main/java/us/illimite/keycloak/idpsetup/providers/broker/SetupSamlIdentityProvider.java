package us.illimite.keycloak.idpsetup.providers.broker;

import org.keycloak.broker.saml.*;
import org.keycloak.broker.provider.*;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.*;
import org.keycloak.saml.validators.DestinationValidator;
import jakarta.ws.rs.core.Response;

/** Preserve native SAML parsing and trust checks while admitting only scoped draft probes. */
final class SetupSamlIdentityProvider extends SAMLIdentityProvider {
    private final DraftBrokerGuard draft;
    SetupSamlIdentityProvider(KeycloakSession session, SAMLIdentityProviderConfig config, DestinationValidator validator) {
        super(session, config, validator);
        draft = new DraftBrokerGuard(session, config);
    }
    @Override public Response performLogin(AuthenticationRequest request) {
        draft.require(request.getAuthenticationSession());
        return super.performLogin(request);
    }
    @Override public Object callback(RealmModel realm, AuthenticationCallback callback, EventBuilder event) {
        return super.callback(realm, draft.wrap(callback), event);
    }
}
