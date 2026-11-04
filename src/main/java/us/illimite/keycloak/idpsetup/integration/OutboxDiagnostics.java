package us.illimite.keycloak.idpsetup.integration;

import java.util.Objects;
import org.keycloak.models.KeycloakSession;

/** Scope-only aggregate diagnostics; no target paths, credentials or identity data. */
public final class OutboxDiagnostics {
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.ALWAYS)
    public record Snapshot(long pending,long retrying,long leased,long delivered,long failed,long expired,
                           Long oldestOutstandingAt,long oldestOutstandingAgeSeconds,long enabledDestinations,
                           long totalDestinations,OutboxPolicy policy) {}
    private final IntegrationInspectionRepository repository;
    private final OutboxPolicy policy;
    public OutboxDiagnostics(IntegrationInspectionRepository repository,OutboxPolicy policy) {this.repository=Objects.requireNonNull(repository);this.policy=Objects.requireNonNull(policy);}
    public OutboxDiagnostics(KeycloakSession session) {this(new IntegrationInspectionRepository(session),OutboxPolicy.forSession(session));}
    public Snapshot inspect(String realmId,String organizationId,long now) {
        if(realmId==null||realmId.isBlank()||organizationId==null||organizationId.isBlank())throw new IllegalArgumentException("Owner scope required");
        var counts=repository.deliveryCounts(realmId,organizationId);
        Long oldest=repository.oldestOutstandingAt(realmId,organizationId);
        return snapshot(realmId,counts,oldest,now);
    }
    public Snapshot inspectRealm(String realmId,long now) {
        var counts=repository.realmDeliveryCounts(realmId);
        return snapshot(realmId,counts,repository.realmOldestOutstandingAt(realmId),now);
    }
    private Snapshot snapshot(String realmId,java.util.Map<String,Long> counts,Long oldest,long now) {
        var destinations=repository.realmDestinations(realmId);
        return new Snapshot(counts.getOrDefault("PENDING",0L),counts.getOrDefault("RETRY",0L),counts.getOrDefault("LEASED",0L),
                counts.getOrDefault("DELIVERED",0L),counts.getOrDefault("FAILED",0L),counts.getOrDefault("EXPIRED",0L),
                oldest,oldest==null?0:Math.max(0,now-oldest),destinations.enabled(),destinations.total(),policy);
    }
}
