package us.illimite.keycloak.idpsetup.repositories.probes;

import java.util.*;
import java.util.function.IntSupplier;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.idpsetup.models.probes.ProbeDetails;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;

/** Separate short-lived claim data from the value-free stability proof. Reads never extend retention. */
public final class ProbeDetailsStore {
    private static final String PREFIX = "idp-setup-probe-details:";
    private final KeycloakSession session;
    private final IntSupplier clock;
    public ProbeDetailsStore(KeycloakSession session) { this(session, Time::currentTime); }
    ProbeDetailsStore(KeycloakSession session, IntSupplier clock) { this.session = session; this.clock = clock; }

    public void record(ProbeScope scope, ProbeDetails details) {
        if (details.run() != 1 && details.run() != 2) throw new IllegalArgumentException("Invalid probe run");
        try {
            byte[] json = JsonSerialization.writeValueAsBytes(details);
            if (json.length > ProbeDetails.MAX_BYTES) return;
            cache().put(key(scope, details.run()), 900, Map.of("snapshot", new String(json, java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.io.IOException ignored) {
            // A preview must never change whether a verified sign-in passes.
        }
    }

    public List<ProbeDetails> read(ProbeScope scope) {
        List<ProbeDetails> result = new ArrayList<>();
        for (int run = 1; run <= 2; run++) {
            var stored = cache().get(key(scope, run));
            if (stored == null) continue;
            String json = stored.get("snapshot");
            if (json == null || json.length() > ProbeDetails.MAX_BYTES) continue;
            try {
                var details = JsonSerialization.readValue(json, ProbeDetails.class);
                long age = (long) clock.getAsInt() - details.recordedAt();
                if (details.run() == run && age >= 0 && age < 900) result.add(details);
            } catch (java.io.IOException | RuntimeException ignored) {
                // Missing or malformed diagnostics do not affect the proof record.
            }
        }
        return List.copyOf(result);
    }
    public void remove(ProbeScope scope) { cache().remove(key(scope, 1)); cache().remove(key(scope, 2)); }
    private static String key(ProbeScope scope, int run) { return PREFIX + scope.storageKey() + ":" + run; }
    private SingleUseObjectProvider cache() { return session.getProvider(SingleUseObjectProvider.class); }
}
