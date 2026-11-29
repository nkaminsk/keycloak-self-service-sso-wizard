/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.services.probes;

import java.security.SecureRandom;
import java.util.Map;
import java.util.Optional;
import java.util.function.IntSupplier;
import java.util.function.Supplier;
import org.keycloak.common.util.Base64Url;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;

/** Original OAuth state binds a callback to its issued draft/pair; current provider config is insufficient. */
public final class ProbeAttemptService {
    private static final String PREFIX = "idp-setup-attempt:";
    private static final int TTL_SECONDS = 900;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final AttemptStore store;
    private final IntSupplier clock;
    private final Supplier<String> nonce;

    public record Attempt(ProbeScope scope, int run) { }

    public interface AttemptStore {
        void put(String key, int ttl, Map<String, String> value);
        Map<String, String> get(String key);
        Map<String, String> remove(String key);
    }

    public ProbeAttemptService(KeycloakSession session) {
        this(new NativeStore(session.getProvider(SingleUseObjectProvider.class)), Time::currentTime, ProbeAttemptService::newState);
    }

    ProbeAttemptService(AttemptStore store, IntSupplier clock, Supplier<String> nonce) {
        this.store = java.util.Objects.requireNonNull(store);
        this.clock = java.util.Objects.requireNonNull(clock);
        this.nonce = java.util.Objects.requireNonNull(nonce);
    }

    public String issue(ProbeScope scope, int run) {
        if (run != 1 && run != 2) throw new IllegalArgumentException("A setup probe has exactly two runs");
        String state = nonce.get();
        if (!validState(state)) throw new IllegalStateException("Invalid generated probe state");
        store.put(key(state), TTL_SECONDS, Map.of("realm", scope.realmId(), "link", scope.linkId(),
                "revision", Long.toString(scope.draftRevision()), "generation", scope.generation(),
                "provider", scope.providerInternalId(), "digest", scope.configurationDigest(),
                "run", Integer.toString(run), "expires", Long.toString((long) clock.getAsInt() + TTL_SECONDS)));
        return state;
    }

    public Optional<Attempt> consume(String state, ProbeScope current) {
        if (!validState(state) || current == null) return Optional.empty();
        String key = key(state);
        Map<String, String> observed = store.get(key);
        if (!matches(observed, current)) return Optional.empty();
        Map<String, String> consumed = store.remove(key);
        if (!matches(consumed, current)) return Optional.empty();
        return Optional.of(new Attempt(current, Integer.parseInt(consumed.get("run"))));
    }

    /** Broker admission reads the claim; only the probe authenticator may consume it. */
    public boolean matchesCurrent(String state, ProbeScope current) {
        return validState(state) && current != null && matches(store.get(key(state)), current);
    }

    private boolean matches(Map<String, String> value, ProbeScope scope) {
        if (value == null) return false;
        try {
            return scope.realmId().equals(value.get("realm")) && scope.linkId().equals(value.get("link"))
                    && scope.draftRevision() == Long.parseLong(value.get("revision"))
                    && scope.generation().equals(value.get("generation"))
                    && scope.providerInternalId().equals(value.get("provider"))
                    && scope.configurationDigest().equals(value.get("digest"))
                    && ("1".equals(value.get("run")) || "2".equals(value.get("run")))
                    && Long.parseLong(value.get("expires")) > clock.getAsInt();
        } catch (NumberFormatException invalid) { return false; }
    }

    private static boolean validState(String state) { return state != null && state.matches("[A-Za-z0-9_-]{43}"); }
    private static String key(String state) { return PREFIX + ProbeScope.digest(state); }
    private static String newState() {
        byte[] value = new byte[32];
        RANDOM.nextBytes(value);
        return Base64Url.encode(value);
    }

    private record NativeStore(SingleUseObjectProvider values) implements AttemptStore {
        @Override public void put(String key, int ttl, Map<String, String> value) { values.put(key, ttl, value); }
        @Override public Map<String, String> get(String key) { return values.get(key); }
        @Override public Map<String, String> remove(String key) { return values.remove(key); }
    }
}
