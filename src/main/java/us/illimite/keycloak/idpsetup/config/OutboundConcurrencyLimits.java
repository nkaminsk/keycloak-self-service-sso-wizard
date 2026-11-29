/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.config;

import java.util.Map;

/** Deployment limits for outbound OIDC and metadata requests. */
public record OutboundConcurrencyLimits(int global, int perConnection, int acquireWaitMillis) {
    public static final String MAX_CONCURRENCY = "KC_IDP_SETUP_OUTBOUND_MAX_CONCURRENCY";
    public static final String MAX_PER_CONNECTION = "KC_IDP_SETUP_OUTBOUND_MAX_PER_CONNECTION";
    public static final String ACQUIRE_WAIT_MILLIS = "KC_IDP_SETUP_OUTBOUND_ACQUIRE_WAIT_MILLIS";

    public static OutboundConcurrencyLimits fromEnvironment() {
        return from(System.getenv());
    }

    static OutboundConcurrencyLimits from(Map<String, String> environment) {
        int global = bounded(environment.get(MAX_CONCURRENCY), 64, 1, 1_024);
        int perConnection = bounded(environment.get(MAX_PER_CONNECTION), 4, 1, global);
        int wait = bounded(environment.get(ACQUIRE_WAIT_MILLIS), 1_000, 0, 10_000);
        return new OutboundConcurrencyLimits(global, perConnection, wait);
    }

    private static int bounded(String value, int fallback, int min, int max) {
        int parsed = fallback;
        if (value != null && !value.isBlank()) {
            try {
                parsed = Integer.parseInt(value.trim());
            } catch (NumberFormatException ignored) {
                // Keep the default for malformed or overflowing values.
            }
        }
        return Math.max(min, Math.min(max, parsed));
    }
}
