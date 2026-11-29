package us.illimite.keycloak.idpsetup.services.integrations;

import java.util.Objects;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxEventRepository;

/** Call within the same native transaction as the lifecycle mutation. */
public final class OutboxService {
    private final OutboxEventRepository repository;
    private final OutboxPolicy policy;
    public OutboxService(KeycloakSession session) { this(new OutboxEventRepository(session),OutboxConfiguration.forSession(session)); }
    public OutboxService(OutboxEventRepository repository) { this(repository,OutboxConfiguration.defaults()); }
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
