package us.illimite.keycloak.idpsetup.integration;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.concurrent.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.truststore.TruststoreProvider;
import us.illimite.keycloak.idpsetup.network.OutboundNetworkPolicy;
import us.illimite.keycloak.idpsetup.network.ResolvedEndpoint;

/** One bounded request to a policy-validated address, with DNS pinned at connect time. */
public final class PinnedWebhookTransport {
    private static final ThreadPoolExecutor REQUESTS=new ThreadPoolExecutor(4,4,30,TimeUnit.SECONDS,
            new SynchronousQueue<>(),work->{var thread=new Thread(work,"idp-setup-webhook");thread.setDaemon(true);return thread;});
    private final ExecutorService requests;
    private final OutboundNetworkPolicy policy;
    private final SSLSocketFactory tlsFactory;
    private final long deadlineMillis;
    public PinnedWebhookTransport(OutboundNetworkPolicy policy) {
        this(policy, (SSLSocketFactory) SSLSocketFactory.getDefault());
    }
    public PinnedWebhookTransport(OutboundNetworkPolicy policy, SSLSocketFactory tlsFactory) {
        this(policy,tlsFactory,10_000);
    }
    PinnedWebhookTransport(OutboundNetworkPolicy policy,SSLSocketFactory tlsFactory,long deadlineMillis) {
        this(policy,tlsFactory,deadlineMillis,REQUESTS);
    }
    public PinnedWebhookTransport(OutboundNetworkPolicy policy,SSLSocketFactory tlsFactory,ExecutorService requests) {
        this(policy,tlsFactory,10_000,requests);
    }
    private PinnedWebhookTransport(OutboundNetworkPolicy policy,SSLSocketFactory tlsFactory,long deadlineMillis,ExecutorService requests) {
        this.requests=java.util.Objects.requireNonNull(requests);
        this.policy = java.util.Objects.requireNonNull(policy);
        this.tlsFactory = java.util.Objects.requireNonNull(tlsFactory);
        if(deadlineMillis<1||deadlineMillis>10_000)throw new IllegalArgumentException("Invalid webhook deadline");
        this.deadlineMillis=deadlineMillis;
    }
    public PinnedWebhookTransport(KeycloakSession session, OutboundNetworkPolicy policy) {
        this(policy, java.util.Objects.requireNonNull(session.getProvider(TruststoreProvider.class),
                "Keycloak truststore provider required").getSSLSocketFactory());
    }

    public int post(URI target, String eventId, String json, byte[] key) throws IOException {
        if (target == null || eventId == null || !eventId.matches("[A-Za-z0-9._:-]{1,36}")
                || json == null || json.length() > 16384 || key == null || key.length < 6) {
            throw new IllegalArgumentException("Invalid webhook request");
        }
        // V2 binds the send time, so receivers can reject replays outside their tolerance window. The original
        // signature header is kept unchanged for receivers that have not adopted V2 yet.
        long timestamp = java.time.Instant.now().getEpochSecond();
        String signature = "sha256=" + sign(eventId, json, key)
                + "\r\nX-Idp-Setup-Timestamp: " + timestamp
                + "\r\nX-Idp-Setup-Signature-V2: sha256=" + signTimed(timestamp, eventId, json, key);
        // Includes DNS, connect, TLS, writes and reads; per-read timeouts alone permit response trickling.
        try(Socket raw=new Socket()) {
            Future<Integer> request;
            try {request=requests.submit(()->postPinned(raw,target,eventId,json,signature));}
            catch(RejectedExecutionException busy){throw new IOException("Webhook transport is busy");}
            try {return request.get(deadlineMillis,TimeUnit.MILLISECONDS);}
            catch(TimeoutException expired){throw new IOException("Webhook request deadline exceeded");}
            catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new IOException("Webhook request interrupted");}
            catch(ExecutionException failed){
                if(failed.getCause() instanceof IOException io)throw io;
                if(failed.getCause() instanceof RuntimeException invalid)throw invalid;
                throw new IOException("Webhook request failed");
            } finally {request.cancel(true);}
        }
    }
    private int postPinned(Socket raw,URI target,String eventId,String json,String signature) throws IOException {
        ResolvedEndpoint endpoint = policy.validateHttpsEndpoint(target.toASCIIString());
        if(Thread.currentThread().isInterrupted()||raw.isClosed())throw new IOException("Webhook request cancelled");
        if (!target.equals(endpoint.uri())) throw new IllegalArgumentException("Unnormalized webhook target");
        int port = target.getPort() < 0 ? ("https".equals(target.getScheme()) ? 443 : 80) : target.getPort();
        InetAddress address = endpoint.addresses().iterator().next();
        try {
            raw.connect(new InetSocketAddress(address, port), 3000);
            raw.setSoTimeout(5000);
            if ("https".equals(target.getScheme())) {
                try (SSLSocket tls = (SSLSocket) tlsFactory.createSocket(raw, target.getHost(), port, false)) {
                    SSLParameters params = tls.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    tls.setSSLParameters(params);
                    tls.startHandshake();
                    return exchange(tls, target, port, eventId, json, signature);
                }
            }
            if (!address.isLoopbackAddress()) throw new IllegalArgumentException("HTTP webhook requires loopback");
            return exchange(raw, target, port, eventId, json, signature);
        } finally {raw.close();}
    }

    private static int exchange(Socket socket, URI target, int port, String eventId, String json, String signature) throws IOException {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        String path = target.getRawPath() + (target.getRawQuery() == null ? "" : "?" + target.getRawQuery());
        String host = target.getHost() + (target.getPort() < 0 ? "" : ":" + port);
        String request = "POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\n"
                + "X-Idp-Setup-Event-Id: " + eventId + "\r\nX-Idp-Setup-Signature: " + signature
                + "\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n";
        socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().write(body);
        socket.getOutputStream().flush();
        BufferedInputStream response = new BufferedInputStream(socket.getInputStream());
        byte[] line = new byte[128]; int count = 0, current;
        while ((current = response.read()) >= 0 && current != '\n') {
            if (count == line.length) throw new IOException("Webhook response line too long");
            line[count++] = (byte) current;
        }
        if (current < 0) throw new IOException("Missing webhook response");
        String status = new String(line, 0, count, StandardCharsets.US_ASCII);
        if (!status.matches("HTTP/1\\.[01] [1-5][0-9][0-9]( .*)?\\r?")) throw new IOException("Invalid webhook response");
        return Integer.parseInt(status.substring(9, 12));
    }

    /** HMAC-SHA256 over {@code timestamp.eventId.body}, sent as {@code X-Idp-Setup-Signature-V2}. */
    public static String signTimed(long timestamp, String eventId, String json, byte[] key) {
        return sign(timestamp + "." + eventId, json, key);
    }

    public static String sign(String eventId, String json, byte[] key) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal((eventId + "." + json).getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException impossible) { throw new IllegalStateException(impossible); }
    }
}
