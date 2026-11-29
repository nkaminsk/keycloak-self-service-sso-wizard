package us.illimite.keycloak.idpsetup.providers.broker;

import static org.junit.Assert.*;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocketFactory;
import org.junit.Test;
import org.keycloak.http.simple.SimpleHttp;

import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class PinnedOidcHttpClientTest {
    @Test public void cancellationBeforeWorkerStartsReturnsBothPermitsAndNeverResolvesTheEndpoint() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var workers = Executors.newSingleThreadExecutor();
        var resolutions = new AtomicInteger();
        var bulkhead = new us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead(2, 1, 0);
        workers.submit(() -> { entered.countDown(); awaitUninterruptibly(release); });
        try {
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), false, host -> {
                resolutions.incrementAndGet(); throw new UnknownHostException("Cancelled fixture request");
            });
            var client = new PinnedOidcHttpClient(policy, (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    100, 64, bulkhead, "connection-a");
            var failure = assertThrows(java.io.IOException.class,
                    () -> SimpleHttp.create(client).doGet("https://idp.example/token").asStatus());
            assertTrue(failure.getMessage(), failure.getMessage().contains("deadline"));
            try (var original = bulkhead.acquire("connection-a"); var other = bulkhead.acquire("connection-b")) {
                release.countDown();
                workers.submit(() -> {}).get(1, TimeUnit.SECONDS);
                assertEquals(0, resolutions.get());
                assertThrows(us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead.BusyException.class,
                        () -> bulkhead.acquire("connection-c"));
            }
        } finally { release.countDown(); workers.shutdownNow(); }
    }

    @Test public void cancelledRunningWorkerKeepsItsPermitsUntilResolutionActuallyEnds() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var workers = Executors.newSingleThreadExecutor();
        var callers = Executors.newSingleThreadExecutor();
        var bulkhead = new us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead(1, 1, 0);
        var policy = new OutboundNetworkPolicy(Set.of(), List.of(), false, host -> {
            entered.countDown(); awaitUninterruptibly(release);
            return new InetAddress[] { InetAddress.getByName("93.184.216.34") };
        });
        try {
            var client = new PinnedOidcHttpClient(policy, (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    100, 64, bulkhead, "connection-a");
            var call = callers.submit(() -> assertThrows(java.io.IOException.class,
                    () -> SimpleHttp.create(client).doGet("https://idp.example/token").asStatus()));
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            var failure = call.get(2, TimeUnit.SECONDS);
            assertTrue(failure.getMessage(), failure.getMessage().contains("deadline"));
            assertThrows(us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead.BusyException.class,
                    () -> bulkhead.acquire("connection-a"));
            assertThrows(us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead.BusyException.class,
                    () -> bulkhead.acquire("connection-b"));
            release.countDown();
            workers.submit(() -> {}).get(1, TimeUnit.SECONDS);
            bulkhead.acquire("connection-a").close();
            bulkhead.acquire("connection-b").close();
        } finally { release.countDown(); callers.shutdownNow(); workers.shutdownNow(); }
    }

    @Test public void totalDeadlineBoundsCapacityAcquisition() throws Exception {
        var workers = Executors.newSingleThreadExecutor();
        var bulkhead = new us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead(1, 1, 1_500);
        try (var held = bulkhead.acquire("occupied")) {
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), false, host -> {
                throw new UnknownHostException("Capacity fixture must not resolve");
            });
            var client = new PinnedOidcHttpClient(policy, (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    100, 64, bulkhead, "connection-a");
            long start = System.nanoTime();
            assertThrows(java.io.IOException.class,
                    () -> SimpleHttp.create(client).doGet("https://idp.example/token").asStatus());
            long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            assertTrue("capacity wait consumed " + elapsed + " ms", elapsed < 700);
        } finally { workers.shutdownNow(); }
    }

    @Test public void capacityAcquisitionAndWorkerWaitShareOneDeadline() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var workers = Executors.newSingleThreadExecutor();
        var scheduler = Executors.newSingleThreadScheduledExecutor();
        var bulkhead = new us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead(1, 1, 2_000);
        var held = bulkhead.acquire("occupied");
        workers.submit(() -> { entered.countDown(); awaitUninterruptibly(release); });
        try {
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), false, host -> {
                throw new UnknownHostException("Cancelled fixture request");
            });
            var client = new PinnedOidcHttpClient(policy, (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    1_000, 64, bulkhead, "connection-a");
            scheduler.schedule(held::close, 750, TimeUnit.MILLISECONDS);
            long start = System.nanoTime();
            var failure = assertThrows(java.io.IOException.class,
                    () -> SimpleHttp.create(client).doGet("https://idp.example/token").asStatus());
            assertTrue(failure.getMessage(), failure.getMessage().contains("deadline"));
            long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            assertTrue("combined wait consumed " + elapsed + " ms", elapsed < 1_400);
        } finally { held.close(); release.countDown(); scheduler.shutdownNow(); workers.shutdownNow(); }
    }

    private static void awaitUninterruptibly(CountDownLatch latch) {
        boolean interrupted = false;
        for (;;) {
            try { latch.await(); break; }
            catch (InterruptedException ignored) { interrupted = true; }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    @Test public void slowConnectionSaturatesOnlyItsOwnPartitionAndAnotherConnectionStillSignsIn() throws Exception {
        var release = new CountDownLatch(1);
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/slow", x -> {
            try { release.await(10, TimeUnit.SECONDS); } catch (InterruptedException ignored) { }
            x.sendResponseHeaders(200, -1); x.close();
        });
        server.createContext("/fast", x -> { x.sendResponseHeaders(200, -1); x.close(); });
        server.start();
        var workers = Executors.newCachedThreadPool();
        var callers = Executors.newCachedThreadPool();
        var bulkhead = new us.illimite.keycloak.idpsetup.clients.http.OutboundBulkhead(16, 2, 200);
        try {
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), true, host -> new InetAddress[]{InetAddress.getByName("127.0.0.1")});
            var tls = (SSLSocketFactory) SSLSocketFactory.getDefault();
            String base = "http://provider.invalid:" + server.getAddress().getPort();
            var slowTenant = new PinnedOidcHttpClient(policy, tls, workers, 10_000, 64, bulkhead, "oidc:realm:tenant-a");
            var healthyTenant = new PinnedOidcHttpClient(policy, tls, workers, 10_000, 64, bulkhead, "oidc:realm:tenant-b");
            List<Future<Integer>> held = new ArrayList<>();
            for (int i = 0; i < 2; i++) held.add(callers.submit(() -> SimpleHttp.create(slowTenant).doGet(base + "/slow").asStatus()));
            Thread.sleep(300);

            var saturated = assertThrows(java.io.IOException.class, () -> SimpleHttp.create(slowTenant).doGet(base + "/slow").asStatus());
            assertTrue(saturated.getMessage(), saturated.getMessage().contains("busy"));
            assertEquals(200, SimpleHttp.create(healthyTenant).doGet(base + "/fast").asStatus());

            release.countDown();
            for (var call : held) assertEquals(200, (int) call.get(5, TimeUnit.SECONDS));
        } finally { release.countDown(); callers.shutdownNow(); workers.shutdownNow(); server.stop(0); }
    }

    @Test public void nativeSimpleHttpPinsFreshAddressesForEveryRequestAndPreservesProtocolCredentials() throws Exception {
        var resolutions = new AtomicInteger();
        var received = new AtomicInteger();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            assertEquals("provider.invalid:" + server.getAddress().getPort(), exchange.getRequestHeaders().getFirst("Host"));
            assertEquals("Bearer provider-token", exchange.getRequestHeaders().getFirst("Authorization"));
            assertNull(exchange.getRequestHeaders().getFirst("Cookie"));
            received.incrementAndGet();
            byte[] bytes = "native-response".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Set-Cookie", "serverCookie=discard");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes); exchange.close();
        });
        server.start();
        try {
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), true, host -> {
                resolutions.incrementAndGet(); return new InetAddress[]{InetAddress.getByName("127.0.0.1")};
            });
            try (var client = new PinnedOidcHttpClient(policy, (SSLSocketFactory)SSLSocketFactory.getDefault())) {
                String url = "http://provider.invalid:" + server.getAddress().getPort() + "/";
                for (int i = 0; i < 2; i++) assertEquals("native-response",
                        SimpleHttp.create(client).doGet(url).header("Authorization", "Bearer provider-token").asString());
            }
            assertEquals(2, resolutions.get());
            assertEquals(2, received.get());
        } finally { server.stop(0); }
    }

    @Test public void changedDnsAnswerIsRejectedBeforeConnectingAndRedirectsAreNeverFollowed() throws Exception {
        var resolutions = new AtomicInteger();
        var hits = new AtomicInteger();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            hits.incrementAndGet(); exchange.getResponseHeaders().add("Location", "/private");
            exchange.sendResponseHeaders(302, -1); exchange.close();
        });
        server.start();
        try {
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), true, host -> new InetAddress[]{
                    InetAddress.getByName(resolutions.incrementAndGet() == 1 ? "127.0.0.1" : "10.0.0.1")});
            try (var client = new PinnedOidcHttpClient(policy, (SSLSocketFactory)SSLSocketFactory.getDefault())) {
                String url = "http://provider.invalid:" + server.getAddress().getPort() + "/";
                assertEquals(302, SimpleHttp.create(client).doGet(url).asStatus());
                assertThrows(Exception.class, () -> SimpleHttp.create(client).doGet(url).asStatus());
                assertEquals(1, hits.get());
            }
        } finally { server.stop(0); }
    }

    @Test public void boundsBodiesAndTotalTimeIncludingTricklingReads() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/large", x -> { x.sendResponseHeaders(200, 65); x.getResponseBody().write(new byte[65]); x.close(); });
        server.createContext("/slow", x -> {
            try { x.sendResponseHeaders(200, 0); for (int i = 0; i < 100; i++) {
                x.getResponseBody().write(32); x.getResponseBody().flush(); Thread.sleep(30);
            }} catch (Exception ignored) {} finally { x.close(); }
        });
        server.start();
        var workers = Executors.newSingleThreadExecutor();
        try {
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), true, host -> new InetAddress[]{InetAddress.getByName("127.0.0.1")});
            try (var client = new PinnedOidcHttpClient(policy, (SSLSocketFactory)SSLSocketFactory.getDefault(), workers, 150, 64)) {
                String base = "http://provider.invalid:" + server.getAddress().getPort();
                assertThrows(Exception.class, () -> SimpleHttp.create(client).doGet(base + "/large").asString());
                long started = System.nanoTime();
                assertThrows(Exception.class, () -> SimpleHttp.create(client).doGet(base + "/slow").asString());
                assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 1500);
            }
        } finally { workers.shutdownNow(); server.stop(0); }
    }
    @Test public void pinnedHttpsRequiresBothConfiguredTrustAndOriginalHostname() throws Exception {
        var generator = java.security.KeyPairGenerator.getInstance("RSA"); generator.initialize(2048);
        var key = generator.generateKeyPair(); var certificate = certificate(key);
        var keys = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType()); keys.load(null,null);
        keys.setKeyEntry("server",key.getPrivate(),"fixture".toCharArray(),new java.security.cert.Certificate[]{certificate});
        var keyManager = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
        keyManager.init(keys,"fixture".toCharArray());
        var serverTls = javax.net.ssl.SSLContext.getInstance("TLS"); serverTls.init(keyManager.getKeyManagers(),null,null);
        var trust = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType()); trust.load(null,null);
        trust.setCertificateEntry("server",certificate);
        var trustManager = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        trustManager.init(trust);
        var clientTls = javax.net.ssl.SSLContext.getInstance("TLS"); clientTls.init(null,trustManager.getTrustManagers(),null);
        var server = com.sun.net.httpserver.HttpsServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.setHttpsConfigurator(new com.sun.net.httpserver.HttpsConfigurator(serverTls));
        server.createContext("/", x -> {
            x.sendResponseHeaders(200,2); x.getResponseBody().write("ok".getBytes(StandardCharsets.UTF_8)); x.close();
        });
        server.start();
        try {
            var policy = new OutboundNetworkPolicy(Set.of("provider.invalid","wrong.invalid"),List.of(),false,
                    host -> new InetAddress[]{InetAddress.getByName("127.0.0.1")});
            String uri = "https://provider.invalid:" + server.getAddress().getPort() + "/";
            try (var trusted = new PinnedOidcHttpClient(policy,clientTls.getSocketFactory());
                 var untrusted = new PinnedOidcHttpClient(policy,(SSLSocketFactory)SSLSocketFactory.getDefault())) {
                assertEquals("ok",SimpleHttp.create(trusted).doGet(uri).asString());
                assertThrows(Exception.class, () -> SimpleHttp.create(untrusted).doGet(uri).asString());
                assertThrows(Exception.class, () -> SimpleHttp.create(trusted).doGet(uri.replace("provider.invalid","wrong.invalid")).asString());
            }
        } finally { server.stop(0); }
    }
    private static java.security.cert.X509Certificate certificate(java.security.KeyPair key) throws Exception {
        byte[] algorithm = HexFormat.of().parseHex("300d06092a864886f70d01010b0500");
        byte[] name = new javax.security.auth.x500.X500Principal("CN=provider.invalid").getEncoded();
        byte[] validity = der(0x30,der(0x17,"250101000000Z".getBytes(StandardCharsets.US_ASCII)),
                der(0x17,"350101000000Z".getBytes(StandardCharsets.US_ASCII)));
        byte[] tbs = der(0x30,der(2,new byte[]{1}),algorithm,name,validity,name,key.getPublic().getEncoded());
        var signer = java.security.Signature.getInstance("SHA256withRSA"); signer.initSign(key.getPrivate()); signer.update(tbs);
        return (java.security.cert.X509Certificate)java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(der(0x30,tbs,algorithm,der(3,new byte[]{0},signer.sign()))));
    }
    private static byte[] der(int tag, byte[]... values) throws Exception {
        var body = new java.io.ByteArrayOutputStream(); for (byte[] value : values) body.write(value);
        var result = new java.io.ByteArrayOutputStream(); result.write(tag); int size = body.size();
        if (size < 128) result.write(size); else if (size < 256) { result.write(0x81); result.write(size); }
        else { result.write(0x82); result.write(size >> 8); result.write(size); }
        body.writeTo(result); return result.toByteArray();
    }
}
