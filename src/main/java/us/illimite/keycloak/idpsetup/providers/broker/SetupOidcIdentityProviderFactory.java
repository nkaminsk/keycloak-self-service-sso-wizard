package us.illimite.keycloak.idpsetup.providers.broker;

import org.keycloak.broker.oidc.*;
import org.keycloak.models.*;

import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;

/** Same native ID and higher precedence; unmarked providers retain the exact native implementation. */
public final class SetupOidcIdentityProviderFactory extends OIDCIdentityProviderFactory {
    @Override public int order() { return 100; }
    @Override public OIDCIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        return DraftBrokerGuard.draft(model)
                || "true".equals(model.getConfig().get(IdentityProviderSetupLink.NETWORK_GUARD_CONFIG_KEY))
                ? new SetupOidcIdentityProvider(session, new OIDCIdentityProviderConfig(model))
                : super.create(session, model);
    }
}
