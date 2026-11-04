package us.illimite.keycloak.idpsetup.integration;

import static org.junit.Assert.*;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import com.sun.net.httpserver.HttpServer;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.network.OutboundNetworkPolicy;

public class WebhookTransportTest {
    @Test public void trickledStatusCannotExtendTheWholeRequestDeadline() throws Exception {
        try (var server=new java.net.ServerSocket(0,1,InetAddress.getLoopbackAddress())) {
            var fixture=new Thread(()->{
                try(var socket=server.accept()) {
                    var input=socket.getInputStream();int delimiter=0;
                    while(delimiter<4){int next=input.read();if(next<0)return;
                        delimiter=next=="\r\n\r\n".charAt(delimiter)?delimiter+1:(next=='\r'?1:0);}
                    for(byte next:"HTTP/1.1 200 OK\r\n".getBytes(StandardCharsets.US_ASCII)) {
                        socket.getOutputStream().write(next);socket.getOutputStream().flush();Thread.sleep(150);
                    }
                } catch(Exception expected) { /* Deadline closes the peer socket. */ }
            });
            fixture.setDaemon(true);fixture.start();
            var policy=new OutboundNetworkPolicy(Set.of(),List.of(),true,
                    host->new InetAddress[]{InetAddress.getLoopbackAddress()});
            var transport=new PinnedWebhookTransport(policy,(javax.net.ssl.SSLSocketFactory)javax.net.ssl.SSLSocketFactory.getDefault(),500);
            long start=System.nanoTime();
            assertThrows(java.io.IOException.class,()->transport.post(
                    URI.create("http://hook.invalid:"+server.getLocalPort()+"/hook"),"evt-1","{}","secret".getBytes(StandardCharsets.US_ASCII)));
            assertTrue("Whole request exceeded deadline",java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-start)<2000);
            fixture.join(2000);
            assertFalse("Timed out socket was left open",fixture.isAlive());
        }
    }
    @Test public void loopbackFixtureGetsSignedEventAndRedirectIsNotFollowed() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicReference<String> received = new AtomicReference<>();
        AtomicReference<String> signature = new AtomicReference<>();
        server.createContext("/webhook", exchange -> {
            received.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            signature.set(exchange.getRequestHeaders().getFirst("X-Idp-Setup-Signature"));
            exchange.getResponseHeaders().set("Location", "http://127.0.0.1:" + server.getAddress().getPort() + "/forbidden");
            exchange.sendResponseHeaders(302, -1); exchange.close();
        });
        server.createContext("/forbidden", exchange -> { received.set("redirected"); exchange.sendResponseHeaders(200, -1); exchange.close(); });
        server.start();
        try {
            OutboundNetworkPolicy policy = new OutboundNetworkPolicy(Set.of(), List.of(), true,
                    host -> new InetAddress[] { InetAddress.getByName("127.0.0.1") });
            // This hostname has no public DNS. Delivery succeeds only when the validated address is pinned.
            URI target = URI.create("http://hook.invalid:" + server.getAddress().getPort() + "/webhook");
            int result = new PinnedWebhookTransport(policy).post(target, "evt-1", "{\"id\":\"evt-1\"}", "secret".getBytes(StandardCharsets.UTF_8));
            assertEquals(302, result);
            assertEquals("{\"id\":\"evt-1\"}", received.get());
            assertNotNull(signature.get());
            assertTrue(signature.get().startsWith("sha256="));
        } finally { server.stop(0); }
    }

    @Test(expected = IllegalArgumentException.class) public void rejectsUnapprovedTargetOrigin() {
        WebhookTargets.requireApproved(URI.create("https://attacker.example/hook"), Set.of("https://owner.example"), false);
    }

    @Test public void configurationAcceptsOnlyExactOrigins() {
        assertEquals(Set.of("https://owner.example"), WebhookTargets.parseApprovedOrigins("https://owner.example", false));
        try { WebhookTargets.parseApprovedOrigins("https://owner.example/path", false); fail("path accepted as origin"); }
        catch (IllegalArgumentException expected) { }
        try { WebhookTargets.parseApprovedOrigins("http://owner.example", false); fail("plain HTTP accepted"); }
        catch (IllegalArgumentException expected) { }
    }
}
