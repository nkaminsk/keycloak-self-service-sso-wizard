package us.illimite.keycloak.idpsetup.integration;

import java.util.Objects;
import org.keycloak.models.KeycloakSession;

/** Call within the same native transaction as the lifecycle mutation. */
public final class OutboxService {
    private final OutboxEventRepository repository;
    private final OutboxPolicy policy;
    public OutboxService(KeycloakSession session) { this(new OutboxEventRepository(session),OutboxPolicy.forSession(session)); }
    public OutboxService(OutboxEventRepository repository) { this(repository,OutboxPolicy.defaults()); }
    public OutboxService(OutboxEventRepository repository,OutboxPolicy policy) {
        this.repository=Objects.requireNonNull(repository);this.policy=Objects.requireNonNull(policy);
    }

    public void record(IntegrationEvent event) {
        Objects.requireNonNull(event);
        IntegrationEventEntity row = new IntegrationEventEntity();
        row.id=event.id(); row.realmId=event.realmId(); row.organizationId=event.organizationId();
        row.resourceId=event.resourceId(); row.category=event.category().name(); row.status=event.status().name();
        row.revision=event.revision(); row.policyRevision=event.policyRevision(); row.occurredAt=event.occurredAt();

        repository.append(row,policy.enabledTargetLimit());
    }
}
