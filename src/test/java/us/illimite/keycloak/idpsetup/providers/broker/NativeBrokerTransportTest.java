package us.illimite.keycloak.idpsetup.providers.broker;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.net.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.SSLSocketFactory;
import com.sun.net.httpserver.HttpServer;
import org.junit.Test;
import org.keycloak.broker.oidc.*;
import org.keycloak.broker.saml.*;
import org.keycloak.models.*;
import org.keycloak.keys.loader.OIDCIdentityProviderPublicKeyLoader;
import org.keycloak.representations.*;

import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class NativeBrokerTransportTest {
    @Test public void ordinaryProvidersRetainNativeFactoriesAndManagedModelsRetainProviderIds() {
        var oidc = new IdentityProviderModel(); oidc.setProviderId("oidc"); oidc.setAlias("ordinary");
        var saml = new IdentityProviderModel(); saml.setProviderId("saml"); saml.setAlias("ordinary");
        assertEquals(OIDCIdentityProvider.class, new SetupOidcIdentityProviderFactory().create(null, oidc).getClass());
        assertEquals(SAMLIdentityProvider.class, new SetupSamlIdentityProviderFactory().create(null, saml).getClass());
        assertEquals("oidc", new SetupOidcIdentityProviderFactory().getId());
        assertEquals("saml", new SetupSamlIdentityProviderFactory().getId());
        assertTrue(new SetupOidcIdentityProviderFactory().order() > new OIDCIdentityProviderFactory().order());
        assertTrue(new SetupSamlIdentityProviderFactory().order() > new SAMLIdentityProviderFactory().order());
    }

    @Test public void nativeUserInfoAndJwksLoaderUsePinnedTransportAndNeverDefaultHttpClient() throws Exception {
        var hits = new ArrayList<String>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/userinfo", x -> {
            hits.add(x.getRequestURI().getPath());
            assertEquals("Bearer access-canary", x.getRequestHeaders().getFirst("Authorization"));
            byte[] data = "{\"sub\":\"subject\",\"email\":\"fixture@example.test\"}".getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Content-Type","application/json"); x.sendResponseHeaders(200,data.length);
            x.getResponseBody().write(data); x.close();
        });
        server.createContext("/keys", x -> {
            hits.add(x.getRequestURI().getPath()); byte[] data = "{\"keys\":[]}".getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(200,data.length); x.getResponseBody().write(data); x.close();
        });
        server.createContext("/redirect", x -> {
            x.getResponseHeaders().set("Location", "/keys"); x.sendResponseHeaders(302,-1); x.close();
        });
        server.start();
        try {
            var policy = new OutboundNetworkPolicy(Set.of(),List.of(),true,host -> new InetAddress[]{InetAddress.getByName("127.0.0.1")});
            try (var http = new PinnedOidcHttpClient(policy,(SSLSocketFactory)SSLSocketFactory.getDefault())) {
                KeycloakSession nativeSession = (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                        new Class[]{KeycloakSession.class}, (p,m,a) -> { throw new AssertionError("Unexpected native session access: "+m.getName()); });
                KeycloakSession managed = ManagedOidcSession.wrap(nativeSession, http);
                String base = "http://provider.invalid:"+server.getAddress().getPort();
                var config = new OIDCIdentityProviderConfig(); config.setAlias("managed"); config.setProviderId("oidc"); config.setEnabled(true);
                config.setUserInfoUrl(base+"/userinfo"); config.setUseJwksUrl(true); config.setJwksUrl(base+"/keys");
                config.getConfig().put(IdentityProviderSetupLink.NETWORK_GUARD_CONFIG_KEY,"true");
                class NativeProvider extends SetupOidcIdentityProvider {
                    NativeProvider() { super(nativeSession, config, managed); }
                    org.keycloak.broker.provider.BrokeredIdentityContext userInfo() throws Exception {
                        var token = new JsonWebToken(); token.subject("subject");
                        return extractIdentity(new AccessTokenResponse(),"access-canary",token);
                    }
                }
                assertEquals("fixture@example.test",new NativeProvider().userInfo().getEmail());
                new OIDCIdentityProviderPublicKeyLoader(managed,config).loadKeys();
                assertThrows(java.io.IOException.class, () -> managed.getProvider(
                        org.keycloak.connections.httpclient.HttpClientProvider.class).getString(base+"/redirect"));
                assertEquals(List.of("/userinfo","/keys"),hits);
            }
        } finally { server.stop(0); }
    }
}
