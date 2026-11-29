package us.illimite.keycloak.idpsetup.providers.broker;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;
import org.keycloak.broker.oidc.OIDCIdentityProviderConfig;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;

/**
 * Keycloak passes a caller session into token refresh (stored-token retrieval and refresh-before-logout). Those
 * requests reach the customer-controlled token endpoint, so they must use the connection's pinned transport rather
 * than the caller session's unvalidated native HTTP client.
 */
public class SetupOidcCallerSessionTransportTest {

    @Test
    public void refreshRequestsUseThePinnedTransportInsteadOfTheCallerSession() {
        var pinnedUses = new AtomicInteger();
        KeycloakSession transport = session(pinnedUses, false);
        KeycloakSession caller = session(new AtomicInteger(), true);

        var model = new IdentityProviderModel();
        model.setAlias("tenant-a"); model.setProviderId("oidc");
        model.setConfig(new HashMap<>());
        var config = new OIDCIdentityProviderConfig(model);
        config.setTokenUrl("https://idp.tenant-a.example/token");
        config.setClientId("client");
        var provider = new SetupOidcIdentityProvider(transport, config, transport);

        assertNotNull(provider.getRefreshTokenRequest(caller, "refresh-token", "client", "secret"));
        assertEquals(1, pinnedUses.get());
    }

    private static KeycloakSession session(AtomicInteger httpUses, boolean forbidden) {
        HttpClientProvider http = (HttpClientProvider) Proxy.newProxyInstance(HttpClientProvider.class.getClassLoader(),
                new Class<?>[] {HttpClientProvider.class}, (p, m, a) -> {
                    if (forbidden) throw new AssertionError("Caller session HTTP client must not be used: " + m.getName());
                    if ("getHttpClient".equals(m.getName())) { httpUses.incrementAndGet(); return null; }
                    if ("getMaxConsumedResponseSize".equals(m.getName())) return 1024L;
                    return null;
                });
        var secret = (org.keycloak.vault.VaultStringSecret) Proxy.newProxyInstance(
                org.keycloak.vault.VaultStringSecret.class.getClassLoader(), new Class<?>[] {org.keycloak.vault.VaultStringSecret.class},
                (p, m, a) -> "get".equals(m.getName()) ? java.util.Optional.empty() : null);
        var vault = (org.keycloak.vault.VaultTranscriber) Proxy.newProxyInstance(
                org.keycloak.vault.VaultTranscriber.class.getClassLoader(), new Class<?>[] {org.keycloak.vault.VaultTranscriber.class},
                (p, m, a) -> "getStringSecret".equals(m.getName()) ? secret : null);
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[] {KeycloakSession.class}, (p, m, a) -> switch (m.getName()) {
                    case "getProvider" -> a.length == 1 && a[0] == HttpClientProvider.class ? http : null;
                    case "vault" -> vault;
                    default -> null;
                });
    }
}
