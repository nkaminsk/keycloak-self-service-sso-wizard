package us.illimite.keycloak.idpsetup.controllers;

import static org.junit.Assert.*;
import java.io.InputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import org.junit.Test;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransactionManager;

import us.illimite.keycloak.idpsetup.actions.RecipientRequest;
import us.illimite.keycloak.idpsetup.security.SessionRateBudget;

public class SetupAppRateLimitTest {
    @org.junit.BeforeClass public static void responseRuntime() { SetupIntegrationsResourceTest.responseRuntime(); }
    @org.junit.AfterClass public static void restoreRuntime() { SetupIntegrationsResourceTest.restoreRuntime(); }

    @Test public void registrationAndMetadataChargeSourceBeforeSelectingASession() {
        for (var route : List.<Function<SetupAppResource, Response>>of(
                resource -> resource.registration("oidc"),
                resource -> resource.importMetadata(InputStream.nullInputStream(), null))) {
            var calls = new ArrayList<String>();
            var budget = new SessionRateBudget((category, limit) -> {
                calls.add("source");
                return calls.size() == 1;
            }, (category, limit) -> { throw new AssertionError("No session was resolved"); }, 1, 1);
            var headers = proxy(HttpHeaders.class, (p, m, a) -> m.getName().equals("getCookies") ? Map.of() : null);
            var context = proxy(KeycloakContext.class, (p, m, a) -> {
                assertEquals("getRequestHeaders", m.getName());
                calls.add("session");
                return headers;
            });
            var tx = proxy(KeycloakTransactionManager.class, (p, m, a) -> null);
            var session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
                case "getContext" -> context;
                case "getTransactionManager" -> tx;
                default -> throw new AssertionError(m.getName());
            });
            var resource = withBudget(session, budget);
            try (var response = route.apply(resource)) {
                assertEquals(404, response.getStatus());
            }
            try (var response = route.apply(resource)) {
                assertEquals(429, response.getStatus());
                assertNotNull(response.getHeaderString("Retry-After"));
            }
            assertEquals(List.of("source", "session", "source"), calls);
        }
    }

    public static SetupAppResource withBudget(KeycloakSession session, SessionRateBudget budget) {
        return new SetupAppResource(session) {
            @Override RecipientRequest beginSessionRequest() { return RecipientRequest.begin(session, budget); }
        };
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
