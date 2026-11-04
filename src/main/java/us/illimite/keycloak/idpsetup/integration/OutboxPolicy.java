package us.illimite.keycloak.idpsetup.integration;

import java.util.Map;
import org.keycloak.models.KeycloakSession;
import org.keycloak.events.EventListenerProvider;
import us.illimite.keycloak.idpsetup.maintenance.IdpSetupMaintenanceListenerFactory;

/** Immutable, instance-owned limits. Invalid configuration prevents startup. */
public record OutboxPolicy(int historyDays, int expiryDays, int enabledTargetLimit, int totalTargetLimit,
                           int workers, int cleanupBatch, int maxAttemptsPerRun, int runBudgetSeconds,
                           int cleanupIntervalSeconds, int dispatchIntervalSeconds) {
    private static final String PREFIX="KC_IDP_SETUP_OUTBOX_";
    public OutboxPolicy {
        bounded("HISTORY_DAYS",historyDays,1,365); bounded("EXPIRY_DAYS",expiryDays,1,30);
        bounded("ENABLED_TARGET_LIMIT",enabledTargetLimit,1,1); bounded("TOTAL_TARGET_LIMIT",totalTargetLimit,1,500);
        if(totalTargetLimit<enabledTargetLimit) throw new IllegalArgumentException("Total destination limit must cover enabled destinations");
        bounded("WORKERS",workers,1,4); bounded("CLEANUP_BATCH",cleanupBatch,1,1000);
        bounded("MAX_ATTEMPTS_PER_RUN",maxAttemptsPerRun,1,1000); bounded("RUN_BUDGET_SECONDS",runBudgetSeconds,1,60);
        bounded("CLEANUP_INTERVAL_SECONDS",cleanupIntervalSeconds,5,3600); bounded("DISPATCH_INTERVAL_SECONDS",dispatchIntervalSeconds,1,300);
    }
    public static OutboxPolicy defaults() { return from(Map.of()); }
    public static OutboxPolicy fromEnvironment() { return from(System.getenv()); }
    public static OutboxPolicy from(Map<String,String> environment) {
        return new OutboxPolicy(value(environment,"HISTORY_DAYS",30),value(environment,"EXPIRY_DAYS",7),
                value(environment,"ENABLED_TARGET_LIMIT",1),value(environment,"TOTAL_TARGET_LIMIT",20),
                value(environment,"WORKERS",2),value(environment,"CLEANUP_BATCH",100),
                value(environment,"MAX_ATTEMPTS_PER_RUN",20),value(environment,"RUN_BUDGET_SECONDS",20),
                value(environment,"CLEANUP_INTERVAL_SECONDS",60),value(environment,"DISPATCH_INTERVAL_SECONDS",30));
    }
    public static OutboxPolicy forSession(KeycloakSession session) {
        var factory=session.getKeycloakSessionFactory().getProviderFactory(EventListenerProvider.class,IdpSetupMaintenanceListenerFactory.ID);
        if(!(factory instanceof IdpSetupMaintenanceListenerFactory maintenance))
            throw new IllegalStateException("Outbox maintenance provider is unavailable");
        return maintenance.outboxPolicy();
    }
    public long historySeconds() {return historyDays*86400L;}
    public long expirySeconds() {return expiryDays*86400L;}
    private static int value(Map<String,String> environment,String name,int fallback) {
        String value=environment.get(PREFIX+name);
        if(value==null)return fallback;
        if(!value.matches("[0-9]{1,9}"))throw new IllegalArgumentException("Invalid "+PREFIX+name);
        return Integer.parseInt(value);
    }
    private static void bounded(String name,int value,int min,int max) {
        if(value<min||value>max)throw new IllegalArgumentException(PREFIX+name+" must be between "+min+" and "+max);
    }
}
