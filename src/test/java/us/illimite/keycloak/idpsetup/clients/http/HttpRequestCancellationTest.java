package us.illimite.keycloak.idpsetup.clients.http;

import static org.junit.Assert.*;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.http.client.methods.HttpGet;
import org.junit.Test;

public class HttpRequestCancellationTest {
    @Test public void closedConnectionManagerCannotReplaceTheOriginalFailure() {
        var request = new HttpGet("https://idp.invalid/metadata");
        request.setCancellable(() -> { throw new IllegalStateException("Connection not obtained from this manager"); });
        var timeout = new IOException("Request deadline exceeded");
        assertSame(timeout, assertThrows(IOException.class, () -> {
            try { throw timeout; }
            finally { HttpRequestCancellation.abort(request); }
        }));
        assertTrue(request.isAborted());
    }

    @Test public void cancellationIsNullSafeAndAbortsOnlyOnce() {
        var calls = new AtomicInteger();
        var request = new HttpGet("https://idp.invalid/metadata");
        request.setCancellable(() -> { calls.incrementAndGet(); return true; });
        HttpRequestCancellation.abort(null);
        HttpRequestCancellation.abort(request);
        HttpRequestCancellation.abort(request);
        assertTrue(request.isAborted());
        assertEquals(1, calls.get());
    }
}
