package us.illimite.keycloak.idpsetup.providers.broker;

import java.io.IOException;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLSocketFactory;
import org.apache.http.*;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpUriRequest;
import org.apache.http.client.methods.RequestBuilder;
import org.apache.http.config.*;
import org.apache.http.conn.socket.*;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.entity.ByteArrayEntity;
import org.apache.http.impl.client.*;
import org.apache.http.impl.conn.BasicHttpClientConnectionManager;
import org.apache.http.message.BasicHttpResponse;
import org.apache.http.params.HttpParams;
import org.apache.http.conn.ClientConnectionManager;
import org.apache.http.protocol.HttpContext;

import us.illimite.keycloak.idpsetup.clients.http.HttpRequestCancellation;
import us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/**
 * Native OIDC transport: each request resolves, validates, pins, and fully buffers within one deadline. Requests are
 * admitted through the shared {@link OutboundBulkhead} under their connection's partition, which caps that
 * connection's use of the finite shared capacity.
 */
final class PinnedOidcHttpClient extends CloseableHttpClient {
    static final int MAX_BYTES = 1024 * 1024;
    /** Thread count is bounded by bulkhead permits; the pool itself never rejects admitted work. */
    private static final ExecutorService REQUESTS = new ThreadPoolExecutor(0, Integer.MAX_VALUE, 30, TimeUnit.SECONDS,
            new SynchronousQueue<>(), work -> {
                var thread = new Thread(work, "idp-setup-oidc"); thread.setDaemon(true); return thread;
            });
    private final OutboundNetworkPolicy policy;
    private final SSLSocketFactory tls;
    private final ExecutorService workers;
    private final long deadline;
    private final int maxBytes;
    private final OutboundBulkhead bulkhead;
    private final String partition;
    PinnedOidcHttpClient(OutboundNetworkPolicy policy, SSLSocketFactory tls) {
        this(policy, tls, "oidc");
    }
    PinnedOidcHttpClient(OutboundNetworkPolicy policy, SSLSocketFactory tls, String partition) {
        this(policy, tls, REQUESTS, 10_000, MAX_BYTES, OutboundBulkhead.shared(), partition);
    }
    PinnedOidcHttpClient(OutboundNetworkPolicy policy, SSLSocketFactory tls, ExecutorService workers,
            long deadline, int maxBytes) {
        this(policy, tls, workers, deadline, maxBytes, OutboundBulkhead.shared(), "oidc");
    }
    PinnedOidcHttpClient(OutboundNetworkPolicy policy, SSLSocketFactory tls, ExecutorService workers,
            long deadline, int maxBytes, OutboundBulkhead bulkhead, String partition) {
        this.policy = java.util.Objects.requireNonNull(policy); this.tls = java.util.Objects.requireNonNull(tls);
        this.workers = java.util.Objects.requireNonNull(workers);
        this.bulkhead = java.util.Objects.requireNonNull(bulkhead);
        this.partition = java.util.Objects.requireNonNull(partition);
        if (deadline < 1 || deadline > 10_000 || maxBytes < 1 || maxBytes > MAX_BYTES) throw new IllegalArgumentException();
        this.deadline = deadline; this.maxBytes = maxBytes;
    }
    @Override protected CloseableHttpResponse doExecute(HttpHost host, HttpRequest original, HttpContext ignored) throws IOException {
        long expiresAt = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(deadline);
        var active = new AtomicReference<HttpUriRequest>();
        OutboundBulkhead.Permit permit;
        try { permit = bulkhead.acquire(partition, expiresAt); }
        catch (OutboundBulkhead.BusyException busy) { throw new IOException("OIDC transport is busy", busy); }
        FutureTask<CloseableHttpResponse> work = permit.task(() -> executePinned(host, original, active));
        try { workers.execute(work); }
        catch (RejectedExecutionException busy) { work.cancel(false); throw new IOException("OIDC transport is busy"); }
        try { return work.get(Math.max(0, expiresAt - System.nanoTime()), TimeUnit.NANOSECONDS); }
        catch (TimeoutException expired) { throw new IOException("OIDC request deadline exceeded"); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new IOException("OIDC request interrupted"); }
        catch (ExecutionException failed) {
            if (failed.getCause() instanceof IOException io) throw io;
            throw new IOException("OIDC endpoint is unavailable");
        } finally {
            work.cancel(true);
            HttpRequestCancellation.abort(active.get());
        }
    }
    private CloseableHttpResponse executePinned(HttpHost host, HttpRequest original,
            AtomicReference<HttpUriRequest> active) throws IOException {
        URI requested = URI.create(original.getRequestLine().getUri());
        if (!requested.isAbsolute()) requested = URI.create(host.toURI()).resolve(requested);
        var endpoint = policy.validateHttpsEndpoint(requested.toASCIIString());
        URI uri = endpoint.uri();
        var registry = RegistryBuilder.<ConnectionSocketFactory>create()
                .register("http", PlainConnectionSocketFactory.getSocketFactory())
                .register("https", new SSLConnectionSocketFactory(tls, SSLConnectionSocketFactory.getDefaultHostnameVerifier())).build();
        try (var manager = new BasicHttpClientConnectionManager(registry, null, null, hostname -> {
            if (!hostname.equalsIgnoreCase(uri.getHost())) throw new UnknownHostException("Unvalidated OIDC host");
            return endpoint.addresses().toArray(java.net.InetAddress[]::new);
        })) {
            manager.setConnectionConfig(ConnectionConfig.custom().setMessageConstraints(MessageConstraints.custom()
                    .setMaxHeaderCount(64).setMaxLineLength(8192).build()).build());
            var config = RequestConfig.custom().setConnectTimeout(3000).setSocketTimeout(5000)
                    .setConnectionRequestTimeout(3000).setAuthenticationEnabled(false).build();
            try (var client = HttpClients.custom().setConnectionManager(manager).setDefaultRequestConfig(config)
                    .disableRedirectHandling().disableCookieManagement().disableAuthCaching()
                    .disableAutomaticRetries().disableContentCompression().build()) {
                var request = RequestBuilder.copy(original).setUri(uri).setConfig(config).build(); request.removeHeaders("Cookie");
                active.set(request);
                if (Thread.currentThread().isInterrupted()) throw new IOException("Cancelled OIDC request");
                try (var response = client.execute(new HttpHost(uri.getHost(), uri.getPort(), uri.getScheme()), request)) {
                    if (response.getHeaders("Content-Encoding").length > 0) throw new IOException("Encoded OIDC response is unsupported");
                    var result = new BufferedResponse(response.getStatusLine());
                    result.setHeaders(response.getAllHeaders());
                    var entity = response.getEntity();
                    if (entity != null) {
                        if (entity.getContentLength() > maxBytes) throw new IOException("OIDC response too large");
                        try (var body = entity.getContent()) {
                            byte[] bytes = body.readNBytes(maxBytes + 1);
                            if (bytes.length > maxBytes) throw new IOException("OIDC response too large");
                            result.setEntity(new ByteArrayEntity(bytes));
                        }
                    }
                    return result;
                } finally { HttpRequestCancellation.abort(request); }
            }
        }
    }
    private static final class BufferedResponse extends BasicHttpResponse implements CloseableHttpResponse {
        BufferedResponse(StatusLine status) { super(status); }
        @Override public void close() {}
    }
    @Override public void close() {}
    @Override public HttpParams getParams() { throw new UnsupportedOperationException(); }
    @Override public ClientConnectionManager getConnectionManager() { throw new UnsupportedOperationException(); }
}
