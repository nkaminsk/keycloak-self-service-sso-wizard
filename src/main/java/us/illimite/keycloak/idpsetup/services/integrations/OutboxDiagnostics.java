package us.illimite.keycloak.idpsetup.services.integrations;

import java.util.Objects;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;
import us.illimite.keycloak.idpsetup.models.api.OutboxSnapshot;
import us.illimite.keycloak.idpsetup.repositories.integrations.IntegrationInspectionRepository;

/** Scope-only aggregate diagnostics; no target paths, credentials or identity data. */
public final class OutboxDiagnostics {
    private final IntegrationInspectionRepository repository;
    private final OutboxPolicy policy;
    public OutboxDiagnostics(IntegrationInspectionRepository repository,OutboxPolicy policy) {this.repository=Objects.requireNonNull(repository);this.policy=Objects.requireNonNull(policy);}
    public OutboxDiagnostics(KeycloakSession session) {this(new IntegrationInspectionRepository(session),OutboxConfiguration.forSession(session));}
    public OutboxSnapshot inspect(String realmId,String organizationId,long now) {
        if(realmId==null||realmId.isBlank()||organizationId==null||organizationId.isBlank())throw new IllegalArgumentException("Owner scope required");
        var counts=repository.deliveryCounts(realmId,organizationId);
        Long oldest=repository.oldestOutstandingAt(realmId,organizationId);
        return snapshot(realmId,counts,oldest,now);
    }
    public OutboxSnapshot inspectRealm(String realmId,long now) {
        var counts=repository.realmDeliveryCounts(realmId);
        return snapshot(realmId,counts,repository.realmOldestOutstandingAt(realmId),now);
    }
    private OutboxSnapshot snapshot(String realmId,java.util.Map<String,Long> counts,Long oldest,long now) {
        var destinations=repository.realmDestinations(realmId);
        return new OutboxSnapshot(counts.getOrDefault("PENDING",0L),counts.getOrDefault("RETRY",0L),counts.getOrDefault("LEASED",0L),
                counts.getOrDefault("DELIVERED",0L),counts.getOrDefault("FAILED",0L),counts.getOrDefault("EXPIRED",0L),
                oldest,oldest==null?0:Math.max(0,now-oldest),destinations.enabled(),destinations.total(),policy);
    }
}
