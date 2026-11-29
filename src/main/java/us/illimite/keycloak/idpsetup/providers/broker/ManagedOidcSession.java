package us.illimite.keycloak.idpsetup.providers.broker;

import java.io.*;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.entity.ContentType;
import org.apache.http.entity.StringEntity;
import org.apache.http.util.EntityUtils;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.models.KeycloakSession;
import org.keycloak.truststore.TruststoreProvider;

import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** Only managed provider instances see this HTTP provider; all other native session behavior is delegated. */
final class ManagedOidcSession {
    private ManagedOidcSession() {}
    /** Wraps a session for one connection; its backchannel calls share that connection's outbound partition. */
    static KeycloakSession wrap(KeycloakSession session, org.keycloak.models.IdentityProviderModel connection) {
        var tls = java.util.Objects.requireNonNull(session.getProvider(TruststoreProvider.class),
                "Keycloak truststore required").getSSLSocketFactory();
        return wrap(session, new PinnedOidcHttpClient(new OutboundNetworkPolicy(), tls, partition(session, connection)));
    }
    static String partition(KeycloakSession session, org.keycloak.models.IdentityProviderModel connection) {
        var realm = session.getContext() == null ? null : session.getContext().getRealm();
        String realmId = realm == null || realm.getId() == null ? "-" : realm.getId();
        return connection.getInternalId() != null ? "oidc:" + realmId + ":" + connection.getInternalId()
                : "oidc:" + realmId + ":alias:" + connection.getAlias();
    }
    static KeycloakSession wrap(KeycloakSession session, PinnedOidcHttpClient client) {
        HttpClientProvider http = new HttpClientProvider() {
            @Override public org.apache.http.impl.client.CloseableHttpClient getHttpClient() { return client; }
            @Override public long getMaxConsumedResponseSize() { return PinnedOidcHttpClient.MAX_BYTES; }
            @Override public String getString(String uri) throws IOException {
                try (var body = getInputStream(uri)) {
                    return new String(body.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                }
            }
            @Override public InputStream getInputStream(String uri) throws IOException {
                try (var response = client.execute(new HttpGet(uri))) {
                    if (response.getStatusLine().getStatusCode() != 200) throw new IOException("OIDC request failed");
                    return new ByteArrayInputStream(response.getEntity() == null ? new byte[0] : EntityUtils.toByteArray(response.getEntity()));
                }
            }
            @Override public int postText(String uri, String text) throws IOException {
                return SimpleHttp.create(client).doPost(uri).entity(new StringEntity(text, ContentType.TEXT_PLAIN)).asStatus();
            }
            @Override public void close() {}
        };
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[]{KeycloakSession.class}, (proxy, method, args) -> {
                    if (method.getName().equals("getProvider") && args != null && args.length > 0
                            && args[0] == HttpClientProvider.class) return http;
                    try { return method.invoke(session, args); }
                    catch (InvocationTargetException error) { throw error.getCause(); }
                });
    }
}
