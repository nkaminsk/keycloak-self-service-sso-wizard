package us.illimite.keycloak.idpsetup.services.probes;

import static org.junit.Assert.*;

import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;

public class ProbeAttemptServiceTest {
    private static final String STATE_A = "A".repeat(43), STATE_B = "B".repeat(43);

    @Test public void brokerAdmissionChecksNeverConsumeTheAuthenticatorAttempt() {
        var now = new AtomicInteger(100);
        var service = service(new MemoryStore(), now);
        var current = scope(1, "generation-a", "provider-a", "a");
        String state = service.issue(current, 1);
        assertTrue(service.matchesCurrent(state, current));
        assertTrue(service.matchesCurrent(state, current));
        assertFalse(service.matchesCurrent(state, scope(2, "generation-a", "provider-a", "a")));
        assertTrue(service.consume(state, current).isPresent());
        assertFalse(service.matchesCurrent(state, current));
        state = service.issue(current, 2);
        now.set(1000);
        assertFalse(service.matchesCurrent(state, current));
    }

    @Test public void attemptsBindTheOriginalRevisionGenerationProviderAndDigest() {
        MemoryStore store = new MemoryStore();
        var service = service(store, new AtomicInteger(100));
        ProbeScope original = scope(1, "generation-a", "provider-a", "a");
        String state = service.issue(original, 1);
        for (ProbeScope other : new ProbeScope[] {
                scope(2, "generation-a", "provider-a", "a"), scope(1, "generation-b", "provider-a", "a"),
                scope(1, "generation-a", "provider-b", "a"), scope(1, "generation-a", "provider-a", "b"),
                new ProbeScope("other-realm", "link-a", 1, "generation-a", "provider-a", "a".repeat(64)) }) {
            assertTrue(service.consume(state, other).isEmpty());
        }
        var attempt = service.consume(state, original).orElseThrow();
        assertEquals(1, attempt.run());
        assertEquals(original, attempt.scope());
        assertTrue("wrong context must not consume the intended attempt", service.consume(state, original).isEmpty());
    }

    @Test public void expiredAndMalformedStateCannotBeConsumed() {
        MemoryStore store = new MemoryStore();
        AtomicInteger now = new AtomicInteger(100);
        var service = service(store, now);
        ProbeScope scope = scope(1, "generation-a", "provider-a", "a");
        String state = service.issue(scope, 2);
        assertTrue(service.consume(null, scope).isEmpty());
        assertTrue(service.consume(" " + state, scope).isEmpty());
        assertTrue(service.consume("C".repeat(500), scope).isEmpty());
        now.set(1000);
        assertTrue("expiry is enforced even if an underlying cache retains data", service.consume(state, scope).isEmpty());
    }

    @Test public void parallelCallbackConsumptionHasOneWinner() throws Exception {
        var service = service(new MemoryStore(), new AtomicInteger(100));
        ProbeScope scope = scope(1, "generation-a", "provider-a", "a");
        String state = service.issue(scope, 1);
        var executor = Executors.newFixedThreadPool(8);
        try {
            var attempts = new java.util.ArrayList<java.util.concurrent.Callable<Boolean>>();
            for (int i = 0; i < 24; i++) attempts.add(() -> service.consume(state, scope).isPresent());
            int winners = 0;
            for (var result : executor.invokeAll(attempts)) if (result.get()) winners++;
            assertEquals(1, winners);
        } finally { executor.shutdownNow(); }
    }

    @Test public void cacheKeysContainNoRawAttemptStateAndRunNumbersCannotBeInvented() {
        MemoryStore store = new MemoryStore();
        var service = service(store, new AtomicInteger(100));
        ProbeScope scope = scope(1, "generation-a", "provider-a", "a");
        String state = service.issue(scope, 1);
        assertFalse(store.values.keySet().iterator().next().contains(state));
        assertFalse(store.values.values().stream().anyMatch(value -> value.containsValue(state)));
        assertThrows(IllegalArgumentException.class, () -> service.issue(scope, 3));
        assertNotEquals(scope.storageKey(), scope(2, "generation-a", "provider-a", "a").storageKey());
    }

    private static ProbeScope scope(long revision, String generation, String provider, String digest) {
        return new ProbeScope("realm-a", "link-a", revision, generation, provider, digest.repeat(64));
    }
    private static ProbeAttemptService service(MemoryStore store, AtomicInteger now) {
        Queue<String> nonces = new ConcurrentLinkedQueue<>(java.util.List.of(STATE_A, STATE_B));
        return new ProbeAttemptService(store, now::get, nonces::remove);
    }
    private static final class MemoryStore implements ProbeAttemptService.AttemptStore {
        final Map<String, Map<String, String>> values = new ConcurrentHashMap<>();
        @Override public void put(String key, int ttl, Map<String, String> value) { values.put(key, Map.copyOf(value)); }
        @Override public Map<String, String> get(String key) { return values.get(key); }
        @Override public Map<String, String> remove(String key) { return values.remove(key); }
    }
}
