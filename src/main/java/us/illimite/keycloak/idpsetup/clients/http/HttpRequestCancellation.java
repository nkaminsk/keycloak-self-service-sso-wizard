package us.illimite.keycloak.idpsetup.clients.http;

import org.apache.http.client.methods.HttpUriRequest;

public final class HttpRequestCancellation {
    private HttpRequestCancellation() {}

    public static void abort(HttpUriRequest request) {
        if (request == null) return;
        try { request.abort(); }
        catch (IllegalStateException alreadyClosed) {
            // The worker can close its connection manager while cancellation releases the connection.
        }
    }
}
