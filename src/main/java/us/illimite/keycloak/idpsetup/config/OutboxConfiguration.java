package us.illimite.keycloak.idpsetup.config;

import java.util.Map;

import org.keycloak.events.EventListenerProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;
import us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory;

/** Reads deployment settings at startup and exposes the active instance's outbox policy. */
public final class OutboxConfiguration {
    private static final String PREFIX = "KC_IDP_SETUP_OUTBOX_";

    private OutboxConfiguration() {}

    public static OutboxPolicy defaults() {
        return from(Map.of());
    }

    public static OutboxPolicy fromEnvironment() {
        return from(System.getenv());
    }

    public static OutboxPolicy from(Map<String, String> environment) {
        return new OutboxPolicy(
                value(environment, "HISTORY_DAYS", 30),
                value(environment, "EXPIRY_DAYS", 7),
                value(environment, "ENABLED_TARGET_LIMIT", 1),
                value(environment, "TOTAL_TARGET_LIMIT", 20),
                value(environment, "WORKERS", 2),
                value(environment, "CLEANUP_BATCH", 100),
                value(environment, "MAX_ATTEMPTS_PER_RUN", 20),
                value(environment, "RUN_BUDGET_SECONDS", 20),
                value(environment, "CLEANUP_INTERVAL_SECONDS", 60),
                value(environment, "DISPATCH_INTERVAL_SECONDS", 30));
    }

    public static OutboxPolicy forSession(KeycloakSession session) {
        var factory = session.getKeycloakSessionFactory()
                .getProviderFactory(EventListenerProvider.class, IdpSetupMaintenanceListenerFactory.ID);
        if (!(factory instanceof IdpSetupMaintenanceListenerFactory maintenance)) {
            throw new IllegalStateException("Outbox maintenance provider is unavailable");
        }
        return maintenance.outboxPolicy();
    }

    private static int value(Map<String, String> environment, String name, int fallback) {
        String value = environment.get(PREFIX + name);
        if (value == null) return fallback;
        if (!value.matches("[0-9]{1,9}")) throw new IllegalArgumentException("Invalid " + PREFIX + name);
        return Integer.parseInt(value);
    }
}
