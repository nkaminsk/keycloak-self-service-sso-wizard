package us.illimite.keycloak.idpsetup.models.integrations;

/** Limits for outbox retention, notification destinations, maintenance and delivery. */
public record OutboxPolicy(
        int historyDays,
        int expiryDays,
        int enabledTargetLimit,
        int totalTargetLimit,
        int workers,
        int cleanupBatch,
        int maxAttemptsPerRun,
        int runBudgetSeconds,
        int cleanupIntervalSeconds,
        int dispatchIntervalSeconds) {

    public OutboxPolicy {
        bounded("HISTORY_DAYS", historyDays, 1, 365);
        bounded("EXPIRY_DAYS", expiryDays, 1, 30);
        bounded("ENABLED_TARGET_LIMIT", enabledTargetLimit, 1, 1);
        bounded("TOTAL_TARGET_LIMIT", totalTargetLimit, 1, 500);
        if (totalTargetLimit < enabledTargetLimit) {
            throw new IllegalArgumentException("Total destination limit must cover enabled destinations");
        }
        bounded("WORKERS", workers, 1, 4);
        bounded("CLEANUP_BATCH", cleanupBatch, 1, 1000);
        bounded("MAX_ATTEMPTS_PER_RUN", maxAttemptsPerRun, 1, 1000);
        bounded("RUN_BUDGET_SECONDS", runBudgetSeconds, 1, 60);
        bounded("CLEANUP_INTERVAL_SECONDS", cleanupIntervalSeconds, 5, 3600);
        bounded("DISPATCH_INTERVAL_SECONDS", dispatchIntervalSeconds, 1, 300);
    }

    public long historySeconds() {
        return historyDays * 86_400L;
    }

    public long expirySeconds() {
        return expiryDays * 86_400L;
    }

    private static void bounded(String name, int value, int min, int max) {
        if (value < min || value > max) {
            throw new IllegalArgumentException("KC_IDP_SETUP_OUTBOX_" + name + " must be between " + min + " and " + max);
        }
    }
}
