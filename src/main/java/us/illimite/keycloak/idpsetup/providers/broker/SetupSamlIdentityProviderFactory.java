package us.illimite.keycloak.idpsetup.providers.broker;

import org.keycloak.Config;
import org.keycloak.broker.saml.*;
import org.keycloak.models.*;
import org.keycloak.saml.validators.DestinationValidator;

public final class SetupSamlIdentityProviderFactory extends SAMLIdentityProviderFactory {
    private DestinationValidator validator;
    @Override public int order() { return 100; }
    @Override public void init(Config.Scope config) {
        super.init(config);
        validator = DestinationValidator.forProtocolMap(config.getArray("knownProtocols"));
    }
    @Override public SAMLIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        return DraftBrokerGuard.draft(model)
                ? new SetupSamlIdentityProvider(session, new SAMLIdentityProviderConfig(model), validator)
                : super.create(session, model);
    }
}
