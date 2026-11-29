package us.illimite.keycloak.idpsetup.clients.http;

import static org.junit.Assert.*;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocketFactory;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

public class MetadataTransportTest {
    @Test public void cancellationBeforeWorkerStartsReturnsBothPermitsAndNeverResolvesTheEndpoint() throws Exception {
        var release = new CountDownLatch(1);
        var entered = new CountDownLatch(1);
        var workers = Executors.newSingleThreadExecutor();
        var resolutions = new AtomicInteger();
        var bulkhead = new OutboundBulkhead(2, 1, 0);
        workers.submit(() -> { entered.countDown(); awaitUninterruptibly(release); });
        try {
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            var policy = new OutboundNetworkPolicy(Set.of(), List.of(), false, host -> {
                resolutions.incrementAndGet(); throw new UnknownHostException("Cancelled fixture request");
            });
            var transport = new MetadataTransport(policy, (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    100, bulkhead);
            assertEquals("metadata_fetch_timeout", assertThrows(IdentityProviderSetupException.class,
                    () -> transport.fetch("https://idp.example/metadata", 64, "invitation-a")).getError());
            try (var original = bulkhead.acquire("invitation-a"); var other = bulkhead.acquire("invitation-b")) {
                release.countDown();
                workers.submit(() -> {}).get(1, TimeUnit.SECONDS);
                assertEquals(0, resolutions.get());
                assertThrows(OutboundBulkhead.BusyException.class, () -> bulkhead.acquire("invitation-c"));
            }
            assertEquals(0, bulkhead.activePartitions());
        } finally { release.countDown(); workers.shutdownNow(); }
    }

    @Test public void cancelledRunningWorkerKeepsItsPermitsUntilResolutionActuallyEnds() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var workers = Executors.newSingleThreadExecutor();
        var callers = Executors.newSingleThreadExecutor();
        var bulkhead = new OutboundBulkhead(1, 1, 0);
        var policy = new OutboundNetworkPolicy(Set.of(), List.of(), false, host -> {
            entered.countDown(); awaitUninterruptibly(release);
            return new InetAddress[] { InetAddress.getByName("93.184.216.34") };
        });
        try {
            var transport = new MetadataTransport(policy, (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    100, bulkhead);
            var call = callers.submit(() -> assertThrows(IdentityProviderSetupException.class,
                    () -> transport.fetch("https://idp.example/metadata", 64, "invitation-a")));
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            assertEquals("metadata_fetch_timeout", call.get(2, TimeUnit.SECONDS).getError());
            assertThrows(OutboundBulkhead.BusyException.class, () -> bulkhead.acquire("invitation-a"));
            assertThrows(OutboundBulkhead.BusyException.class, () -> bulkhead.acquire("invitation-b"));
            release.countDown();
            workers.submit(() -> {}).get(1, TimeUnit.SECONDS);
            bulkhead.acquire("invitation-a").close();
            bulkhead.acquire("invitation-b").close();
            assertEquals(0, bulkhead.activePartitions());
        } finally { release.countDown(); callers.shutdownNow(); workers.shutdownNow(); }
    }

    @Test public void totalDeadlineBoundsCapacityAcquisition() throws Exception {
        var workers = Executors.newSingleThreadExecutor();
        var bulkhead = new OutboundBulkhead(1, 1, 1_500);
        try (var held = bulkhead.acquire("occupied")) {
            var transport = new MetadataTransport(loopback(), (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    100, bulkhead);
            long start = System.nanoTime();
            assertThrows(IdentityProviderSetupException.class,
                    () -> transport.fetch("http://idp.invalid/metadata", 64, "invitation-a"));
            long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            assertTrue("capacity wait consumed " + elapsed + " ms", elapsed < 700);
        } finally { workers.shutdownNow(); }
    }

    @Test public void capacityAcquisitionAndWorkerWaitShareOneDeadline() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var workers = Executors.newSingleThreadExecutor();
        var scheduler = Executors.newSingleThreadScheduledExecutor();
        var bulkhead = new OutboundBulkhead(1, 1, 2_000);
        var held = bulkhead.acquire("occupied");
        workers.submit(() -> { entered.countDown(); awaitUninterruptibly(release); });
        try {
            assertTrue(entered.await(1, TimeUnit.SECONDS));
            var transport = new MetadataTransport(loopback(), (SSLSocketFactory) SSLSocketFactory.getDefault(), workers,
                    1_000, bulkhead);
            scheduler.schedule(held::close, 750, TimeUnit.MILLISECONDS);
            long start = System.nanoTime();
            assertEquals("metadata_fetch_timeout", assertThrows(IdentityProviderSetupException.class,
                    () -> transport.fetch("http://idp.invalid/metadata", 64, "invitation-a")).getError());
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

    @Test public void oneInvitationsSlowImportCannotBlockAnotherInvitationsImport() throws Exception {
        var release = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/slow", x -> {
            try { release.await(10, TimeUnit.SECONDS); } catch (InterruptedException ignored) { }
            byte[] bytes = "late".getBytes(StandardCharsets.UTF_8); x.sendResponseHeaders(200, bytes.length); x.getResponseBody().write(bytes); x.close();
        });
        server.createContext("/doc", x -> { byte[] bytes = "metadata".getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(200, bytes.length); x.getResponseBody().write(bytes); x.close(); });
        server.start();
        var workers = Executors.newCachedThreadPool();
        var callers = Executors.newCachedThreadPool();
        try {
            var transport = new MetadataTransport(loopback(), (SSLSocketFactory) SSLSocketFactory.getDefault(), workers, 10_000,
                    new OutboundBulkhead(16, 1, 200));
            var held = callers.submit(() -> transport.fetch(url(server, "/slow"), 64, "metadata:realm:invitation-a"));
            Thread.sleep(300);

            assertEquals("metadata_fetch_busy", assertThrows(IdentityProviderSetupException.class,
                    () -> transport.fetch(url(server, "/slow"), 64, "metadata:realm:invitation-a")).getError());
            assertEquals("metadata", transport.fetch(url(server, "/doc"), 64, "metadata:realm:invitation-b"));

            release.countDown();
            assertEquals("late", held.get(5, TimeUnit.SECONDS));
        } finally { release.countDown(); callers.shutdownNow(); workers.shutdownNow(); server.stop(0); }
    }

    @Test public void pinsValidatedAddressAndDoesNotForwardCookiesOrAuthorizationAcrossRedirects() throws Exception {
        var requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/start", x -> { requests.incrementAndGet(); x.getResponseHeaders().add("Location", "/doc");
            x.getResponseHeaders().add("Set-Cookie", "secret=canary"); x.sendResponseHeaders(302,-1); x.close(); });
        server.createContext("/doc", x -> { assertNull(x.getRequestHeaders().getFirst("Cookie"));
            assertNull(x.getRequestHeaders().getFirst("Authorization")); assertEquals("idp.invalid:" + server.getAddress().getPort(), x.getRequestHeaders().getFirst("Host"));
            requests.incrementAndGet(); byte[] bytes="metadata".getBytes(StandardCharsets.UTF_8); x.sendResponseHeaders(200,bytes.length); x.getResponseBody().write(bytes); x.close(); });
        server.start();
        try { assertEquals("metadata", transport(loopback()).fetch(url(server,"/start"),64)); assertEquals(2,requests.get()); }
        finally { server.stop(0); }
    }
    @Test public void rejectsPrivateRedirectBeforeConnectingToIt() throws Exception {
        HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/",x->{x.getResponseHeaders().add("Location","https://10.0.0.1/private");x.sendResponseHeaders(302,-1);x.close();});server.start();
        try { assertEquals("prohibited_address", assertThrows(IdentityProviderSetupException.class,
            ()->transport(loopback()).fetch(url(server,"/"),64)).getError()); } finally {server.stop(0);}
    }
    @Test public void boundsChunkedBodiesRedirectsAndEncodedResponses() throws Exception {
        HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/large",x->{x.sendResponseHeaders(200,0);x.getResponseBody().write(new byte[65]);x.close();});
        server.createContext("/loop",x->{x.getResponseHeaders().add("Location","/loop");x.sendResponseHeaders(302,-1);x.close();});
        server.createContext("/gzip",x->{x.getResponseHeaders().add("Content-Encoding","gzip");x.sendResponseHeaders(200,1);x.getResponseBody().write(1);x.close();});server.start();
        try { for(String path:List.of("/large","/loop","/gzip")) assertThrows(IdentityProviderSetupException.class,()->transport(loopback()).fetch(url(server,path),64)); }
        finally {server.stop(0);}
    }
    @Test public void totalDeadlineStopsTricklingResponseAndBoundedExecutorRejectsOverload() throws Exception {
        HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/slow",x->{try { x.sendResponseHeaders(200,0); for(int i=0;i<100;i++){x.getResponseBody().write(32);x.getResponseBody().flush();Thread.sleep(40);} }catch(Exception ignored){}finally{x.close();}});server.start();
        ExecutorService workers=Executors.newSingleThreadExecutor();
        try { var transport=new MetadataTransport(loopback(),(SSLSocketFactory)SSLSocketFactory.getDefault(),workers,150);
            long start=System.nanoTime(); assertEquals("metadata_fetch_timeout",assertThrows(IdentityProviderSetupException.class,()->transport.fetch(url(server,"/slow"),64)).getError());
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-start)<1500);
            var occupied=new ThreadPoolExecutor(1,1,0,TimeUnit.SECONDS,new SynchronousQueue<>());
            var entered=new CountDownLatch(1);var release=new CountDownLatch(1);
            try {occupied.submit(()->{entered.countDown();try{release.await();}catch(InterruptedException interrupted){Thread.currentThread().interrupt();}});assertTrue(entered.await(1,TimeUnit.SECONDS));
                var limited=new MetadataTransport(loopback(),(SSLSocketFactory)SSLSocketFactory.getDefault(),occupied,150);
                assertEquals("metadata_fetch_busy",assertThrows(IdentityProviderSetupException.class,()->limited.fetch(url(server,"/slow"),64)).getError());
            }finally{release.countDown();occupied.shutdownNow();}
        }finally{workers.shutdownNow();server.stop(0);}
    }
    @Test public void httpsUsesTrustedPinnedHostnameAndRejectsUnknownTrustWrongHostnameAndDowngrade() throws Exception {
        var generator=java.security.KeyPairGenerator.getInstance("RSA");generator.initialize(2048);var pair=generator.generateKeyPair();
        var certificate=certificate(pair);
        var keys=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());keys.load(null,null);
        keys.setKeyEntry("server",pair.getPrivate(),"password".toCharArray(),new java.security.cert.Certificate[]{certificate});
        var keyManager=javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());keyManager.init(keys,"password".toCharArray());
        var serverTls=javax.net.ssl.SSLContext.getInstance("TLS");serverTls.init(keyManager.getKeyManagers(),null,null);
        var trust=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());trust.load(null,null);trust.setCertificateEntry("trusted",certificate);
        var managers=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());managers.init(trust);
        var clientTls=javax.net.ssl.SSLContext.getInstance("TLS");clientTls.init(null,managers.getTrustManagers(),null);
        var server=com.sun.net.httpserver.HttpsServer.create(new InetSocketAddress("127.0.0.1",0),0);server.setHttpsConfigurator(new com.sun.net.httpserver.HttpsConfigurator(serverTls));
        server.createContext("/good",x->{x.sendResponseHeaders(200,2);x.getResponseBody().write("ok".getBytes(StandardCharsets.UTF_8));x.close();});
        server.createContext("/downgrade",x->{x.getResponseHeaders().add("Location","http://idp.invalid:"+server.getAddress().getPort()+"/good");x.sendResponseHeaders(302,-1);x.close();});server.start();
        try {var policy=new OutboundNetworkPolicy(Set.of("idp.invalid","wrong.invalid"),List.of(),true,host->new InetAddress[]{InetAddress.getByName("127.0.0.1")});
            var client=new MetadataTransport(policy,clientTls.getSocketFactory());String base="https://idp.invalid:"+server.getAddress().getPort();
            assertEquals("ok",client.fetch(base+"/good",64));
            var webhook = new us.illimite.keycloak.idpsetup.clients.webhooks.PinnedWebhookTransport(policy, clientTls.getSocketFactory());
            var destination = java.net.URI.create("HTTPS://IDP.INVALID:" + server.getAddress().getPort() + "/old/../good");
            assertEquals(200, webhook.post(destination, "event", "{}", "fixture-key".getBytes(StandardCharsets.UTF_8)));
            assertThrows(IdentityProviderSetupException.class,()->transport(policy).fetch(base+"/good",64));
            assertThrows(IdentityProviderSetupException.class,()->client.fetch(base.replace("idp.invalid","wrong.invalid")+"/good",64));
            assertEquals("invalid_scheme",assertThrows(IdentityProviderSetupException.class,()->client.fetch(base+"/downgrade",64)).getError());
        }finally{server.stop(0);}
    }
    private static java.security.cert.X509Certificate certificate(java.security.KeyPair key) throws Exception {
        byte[] algorithm=HexFormat.of().parseHex("300d06092a864886f70d01010b0500");
        byte[] name=new javax.security.auth.x500.X500Principal("CN=idp.invalid").getEncoded();
        byte[] validity=der(0x30,der(0x17,"250101000000Z".getBytes(StandardCharsets.US_ASCII)),der(0x17,"350101000000Z".getBytes(StandardCharsets.US_ASCII)));
        byte[] tbs=der(0x30,der(2,new byte[]{1}),algorithm,name,validity,name,key.getPublic().getEncoded());
        var signer=java.security.Signature.getInstance("SHA256withRSA");signer.initSign(key.getPrivate());signer.update(tbs);
        return (java.security.cert.X509Certificate)java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(new java.io.ByteArrayInputStream(der(0x30,tbs,algorithm,der(3,new byte[]{0},signer.sign()))));
    }
    private static byte[] der(int tag,byte[]...values) throws Exception {
        var body=new java.io.ByteArrayOutputStream();for(byte[] value:values)body.write(value);
        var result=new java.io.ByteArrayOutputStream();result.write(tag);int size=body.size();
        if(size<128)result.write(size);else if(size<256){result.write(0x81);result.write(size);}else{result.write(0x82);result.write(size>>8);result.write(size);}
        body.writeTo(result);return result.toByteArray();
    }
    private static MetadataTransport transport(OutboundNetworkPolicy policy){return new MetadataTransport(policy,(SSLSocketFactory)SSLSocketFactory.getDefault());}
    private static OutboundNetworkPolicy loopback(){return new OutboundNetworkPolicy(Set.of(),List.of(),true,host->new InetAddress[]{InetAddress.getByName(host.equals("idp.invalid")?"127.0.0.1":host)});}
    private static String url(HttpServer server,String path){return "http://idp.invalid:"+server.getAddress().getPort()+path;}
}
