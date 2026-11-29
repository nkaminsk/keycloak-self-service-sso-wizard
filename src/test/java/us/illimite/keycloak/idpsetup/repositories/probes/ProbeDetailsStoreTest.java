package us.illimite.keycloak.idpsetup.repositories.probes;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import us.illimite.keycloak.idpsetup.models.probes.ProbeDetails;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;

public class ProbeDetailsStoreTest {
    @Test
    public void retainsBothRunsOnlyInTheirExactScopeAndExpiresWithoutRenewal() {
        AtomicInteger now = new AtomicInteger(1000);
        Map<String, Map<String, String>> values = new HashMap<>();
        var store = new ProbeDetailsStore(session(values), now::get);
        ProbeScope scope = scope("generation");
        store.record(scope, snapshot(1, 1000)); now.set(1010); store.record(scope, snapshot(2, 1010));
        assertEquals(2, store.read(scope).size());
        assertTrue(store.read(scope("different-generation")).isEmpty());
        now.set(1900);
        assertEquals(2, store.read(scope).get(0).run());
        now.set(1910);
        assertTrue("explicit expiry must hold even when the backing cache retains entries", store.read(scope).isEmpty());
    }

    @Test
    public void removalClearsBothRunsAndMalformedRecordsAreIgnored() {
        Map<String, Map<String, String>> values = new HashMap<>();
        var store = new ProbeDetailsStore(session(values), () -> 1000);
        var scope = scope("current");
        store.record(scope, snapshot(1, 1000)); store.record(scope, snapshot(2, 1000));
        assertEquals(2, values.size());
        var key = values.keySet().iterator().next(); values.put(key, Map.of("snapshot", "{invalid"));
        assertEquals(1, store.read(scope).size());
        store.remove(scope);
        assertTrue(values.isEmpty()); assertTrue(store.read(scope).isEmpty());
    }

    private static ProbeDetails snapshot(int run, int at) {
        return new ProbeDetails(run, at, "OIDC subject (sub)", "person-123", List.of(), false, null, null);
    }
    private static ProbeScope scope(String generation) { return new ProbeScope("realm", "link", 1, generation, "provider", "a".repeat(64)); }
    static KeycloakSession session(Map<String, Map<String, String>> values) {
        SingleUseObjectProvider memory = (SingleUseObjectProvider) Proxy.newProxyInstance(SingleUseObjectProvider.class.getClassLoader(),
                new Class<?>[] { SingleUseObjectProvider.class }, (proxy, method, args) -> switch (method.getName()) {
                    case "get" -> values.get(args[0]);
                    case "remove" -> values.remove(args[0]);
                    case "contains" -> values.containsKey(args[0]);
                    case "putIfAbsent" -> values.putIfAbsent((String) args[0], Map.of()) == null;
                    case "put" -> { assertEquals(900L, args[1]); values.put((String) args[0], Map.copyOf((Map<String, String>) args[2])); yield null; }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(), new Class<?>[] { KeycloakSession.class },
                (proxy, method, args) -> { if (method.getName().equals("getProvider")) return memory; throw new UnsupportedOperationException(method.getName()); });
    }
}
