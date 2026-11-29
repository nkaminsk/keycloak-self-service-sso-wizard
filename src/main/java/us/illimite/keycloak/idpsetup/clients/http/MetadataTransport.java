package us.illimite.keycloak.idpsetup.clients.http;

import java.io.IOException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLSocketFactory;
import jakarta.ws.rs.core.Response.Status;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.config.ConnectionConfig;
import org.apache.http.config.MessageConstraints;
import org.apache.http.config.RegistryBuilder;
import org.apache.http.conn.socket.ConnectionSocketFactory;
import org.apache.http.conn.socket.PlainConnectionSocketFactory;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.impl.conn.BasicHttpClientConnectionManager;
import org.keycloak.models.KeycloakSession;
import org.keycloak.truststore.TruststoreProvider;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.errors.NetworkPolicyException;
import us.illimite.keycloak.idpsetup.models.network.ResolvedEndpoint;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/**
 * Bounded, credential-free metadata GETs, with address pinning and fresh validation on every hop. Imports are admitted
 * through the shared {@link OutboundBulkhead} under their invitation's partition.
 */
public final class MetadataTransport {
    /** Thread count is bounded by bulkhead permits; the pool itself never rejects admitted work. */
    private static final ExecutorService REQUESTS = new ThreadPoolExecutor(0, Integer.MAX_VALUE, 30, TimeUnit.SECONDS,
            new SynchronousQueue<>(), work -> {
                var thread = new Thread(work, "idp-setup-metadata"); thread.setDaemon(true); return thread;
            });
    private final OutboundNetworkPolicy policy;
    private final SSLSocketFactory tls;
    private final ExecutorService requests;
    private final long deadlineMillis;
    private final OutboundBulkhead bulkhead;

    public MetadataTransport(KeycloakSession session, OutboundNetworkPolicy policy) {
        this(policy, java.util.Objects.requireNonNull(session.getProvider(TruststoreProvider.class),
                "Keycloak truststore required").getSSLSocketFactory());
    }
    public MetadataTransport(OutboundNetworkPolicy policy, SSLSocketFactory tls) {
        this(policy, tls, REQUESTS, OutboundNetworkPolicy.TOTAL_TIMEOUT_SECONDS * 1000L);
    }
    MetadataTransport(OutboundNetworkPolicy policy, SSLSocketFactory tls, ExecutorService requests, long deadlineMillis) {
        this(policy, tls, requests, deadlineMillis, OutboundBulkhead.shared());
    }
    MetadataTransport(OutboundNetworkPolicy policy, SSLSocketFactory tls, ExecutorService requests, long deadlineMillis,
            OutboundBulkhead bulkhead) {
        this.policy = java.util.Objects.requireNonNull(policy);
        this.tls = java.util.Objects.requireNonNull(tls);
        this.requests = java.util.Objects.requireNonNull(requests);
        this.bulkhead = java.util.Objects.requireNonNull(bulkhead);
        if (deadlineMillis < 1 || deadlineMillis > 10_000) throw new IllegalArgumentException("Invalid metadata deadline");
        this.deadlineMillis = deadlineMillis;
    }

    public String fetch(String url, int maxBytes) {
        return fetch(url, maxBytes, "metadata");
    }

    /** @param partition the invitation (or other caller) whose share of the outbound budget this import uses */
    public String fetch(String url, int maxBytes, String partition) {
        if (maxBytes < 1 || maxBytes > OutboundNetworkPolicy.MAX_RESPONSE_BYTES)
            throw new IllegalArgumentException("Invalid metadata limit");
        long expiresAt = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(deadlineMillis);
        AtomicReference<HttpGet> active = new AtomicReference<>();
        OutboundBulkhead.Permit permit;
        try { permit = bulkhead.acquire(partition, expiresAt); }
        catch (OutboundBulkhead.BusyException busy) { throw failure("metadata_fetch_busy", Status.SERVICE_UNAVAILABLE); }
        FutureTask<String> pending = permit.task(() -> fetchPinned(url, maxBytes, active));
        try { requests.execute(pending); }
        catch (RejectedExecutionException busy) { pending.cancel(false); throw failure("metadata_fetch_busy", Status.SERVICE_UNAVAILABLE); }
        try { return pending.get(Math.max(0, expiresAt - System.nanoTime()), TimeUnit.NANOSECONDS); }
        catch (TimeoutException expired) { throw failure("metadata_fetch_timeout", Status.BAD_GATEWAY); }
        catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt(); throw failure("metadata_fetch_failed", Status.BAD_GATEWAY);
        } catch (ExecutionException failed) {
            if (failed.getCause() instanceof IdentityProviderSetupException validation) throw validation;
            if (failed.getCause() instanceof java.net.SocketTimeoutException)
                throw failure("metadata_fetch_timeout", Status.BAD_GATEWAY);
            throw failure("metadata_fetch_failed", Status.BAD_GATEWAY);
        } finally {
            if (pending.cancel(true)) HttpRequestCancellation.abort(active.get());
        }
    }

    private String fetchPinned(String url, int maxBytes, AtomicReference<HttpGet> active) throws IOException {
        String next = url;
        for (int redirects = 0; ; redirects++) {
            ResolvedEndpoint endpoint = policy.validateHttpsEndpoint(next);
            if (Thread.currentThread().isInterrupted()) throw new IOException("Cancelled metadata request");
            URI uri = endpoint.uri();
            var registry = RegistryBuilder.<ConnectionSocketFactory>create()
                    .register("http", PlainConnectionSocketFactory.getSocketFactory())
                    .register("https", new SSLConnectionSocketFactory(tls, SSLConnectionSocketFactory.getDefaultHostnameVerifier())).build();
            try (var connections = new BasicHttpClientConnectionManager(registry, null, null, host -> {
                if (!host.equalsIgnoreCase(uri.getHost())) throw new UnknownHostException("Unvalidated metadata host");
                return endpoint.addresses().toArray(java.net.InetAddress[]::new);
            })) {
                connections.setConnectionConfig(ConnectionConfig.custom().setMessageConstraints(MessageConstraints.custom()
                        .setMaxHeaderCount(64).setMaxLineLength(8192).build()).build());
                var config = RequestConfig.custom().setAuthenticationEnabled(false).setConnectTimeout(3000).setSocketTimeout(5000)
                        .setConnectionRequestTimeout(3000).build();
                try (var client = HttpClients.custom().setConnectionManager(connections).setDefaultRequestConfig(config)
                        .disableRedirectHandling().disableCookieManagement().disableAuthCaching()
                        .disableAutomaticRetries().disableContentCompression().build()) {
                    HttpGet request = new HttpGet(uri); active.set(request);
                    if (Thread.currentThread().isInterrupted()) throw new IOException("Cancelled metadata request");
                    request.setHeader("Accept", "application/json, application/samlmetadata+xml, application/xml, text/xml");
                    try (var response = client.execute(request)) {
                        int status = response.getStatusLine().getStatusCode();
                        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                            var locations = response.getHeaders("Location");
                            if (redirects >= OutboundNetworkPolicy.MAX_REDIRECTS || locations.length != 1)
                                throw failure("metadata_fetch_failed", Status.BAD_GATEWAY);
                            try {
                                URI redirect = uri.resolve(locations[0].getValue());
                                if ("https".equals(uri.getScheme()) && !"https".equalsIgnoreCase(redirect.getScheme()))
                                    throw new NetworkPolicyException("invalid_scheme");
                                next = redirect.toASCIIString();
                            }
                            catch (IllegalArgumentException invalid) { throw failure("metadata_fetch_failed", Status.BAD_GATEWAY); }
                            continue;
                        }
                        if (status != 200 || response.getEntity() == null
                                || response.getHeaders("Content-Encoding").length > 0)
                            throw failure("metadata_fetch_failed", Status.BAD_GATEWAY);
                        var entity = response.getEntity();
                        if (entity.getContentLength() > maxBytes) throw failure("metadata_response_too_large", Status.BAD_REQUEST);
                        try (var body = entity.getContent()) {
                            byte[] bytes = body.readNBytes(maxBytes + 1);
                            if (bytes.length > maxBytes) throw failure("metadata_response_too_large", Status.BAD_REQUEST);
                            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
                        }
                    } finally { HttpRequestCancellation.abort(request); }
                }
            }
        }
    }

    private static IdentityProviderSetupException failure(String code, Status status) {
        return new IdentityProviderSetupException(code, "The identity provider document could not be fetched", status);
    }
}
