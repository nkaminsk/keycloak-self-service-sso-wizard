package us.illimite.keycloak.idpsetup.providers.broker;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.Map;

import org.junit.Test;
import org.keycloak.broker.oidc.OIDCIdentityProviderFactory;
import org.keycloak.broker.provider.IdentityProvider;
import org.keycloak.broker.saml.SAMLIdentityProviderFactory;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderFactory;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;

/**
 * Draft admission and transport pinning live in this extension's oidc/saml broker factories. If another provider
 * outranks them, drafts would run unguarded, so setup must refuse to create or activate connections.
 */
public class BrokerFactoryGuardTest {

    @Test
    public void acceptsWhenThisExtensionsBrokerFactoriesAreActive() {
        BrokerFactoryGuard.requireActive(factories(new SetupOidcIdentityProviderFactory(), new SetupSamlIdentityProviderFactory()));
    }

    @Test
    public void refusesWhenAnotherProviderOutranksEitherBrokerFactory() {
        for (var factories : new KeycloakSessionFactory[] {
                factories(new OIDCIdentityProviderFactory(), new SetupSamlIdentityProviderFactory()),
                factories(new SetupOidcIdentityProviderFactory(), new SAMLIdentityProviderFactory()),
                factories(null, null)}) {
            assertEquals("broker_guard_inactive", assertThrows(IdentityProviderSetupException.class,
                    () -> BrokerFactoryGuard.requireActive(factories)).getError());
        }
    }

    private static KeycloakSessionFactory factories(ProviderFactory<?> oidc, ProviderFactory<?> saml) {
        Map<String, ProviderFactory<?>> active = new java.util.HashMap<>();
        if (oidc != null) active.put("oidc", oidc);
        if (saml != null) active.put("saml", saml);
        return (KeycloakSessionFactory) Proxy.newProxyInstance(KeycloakSessionFactory.class.getClassLoader(),
                new Class<?>[] {KeycloakSessionFactory.class}, (p, m, a) -> {
                    if ("getProviderFactory".equals(m.getName()) && a.length == 2 && a[0] == IdentityProvider.class)
                        return active.get((String) a[1]);
                    throw new AssertionError(m.getName());
                });
    }
}
