package us.illimite.keycloak.idpsetup.services.integrations;

import java.time.Instant;
import java.util.UUID;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService;

/** Transaction-local bridge. Values from identity claims, profiles and credentials are never accepted. */
public final class LifecycleOutbox {
    private LifecycleOutbox() {}
    public static void record(KeycloakSession session,String organizationId,String resourceId,
            IntegrationEvent.Category category,IntegrationEvent.Status status,long revision,long policyRevision) {
        new OutboxService(session).record(new IntegrationEvent(UUID.randomUUID().toString(),
                session.getContext().getRealm().getId(),organizationId,resourceId,category,status,
                revision,policyRevision,Instant.now().getEpochSecond()));
    }
    public static IntegrationEvent.Status setupStatus(SetupAuditService.AuditEvent event) {
        if(event.outcome()!=SetupAuditService.Outcome.SUCCESS)return IntegrationEvent.Status.FAILED;
        return switch(event.eventType()) {
            case ACTIVATED,CREDENTIALS_ROTATED,MAINTENANCE_COMPLETED,PROVISIONING_ENABLED -> IntegrationEvent.Status.ACTIVE;
            case LINK_REVOKED,LINK_EXPIRED,CANCELLED,CLEANED_UP -> IntegrationEvent.Status.REVOKED;
            case FAILED -> IntegrationEvent.Status.FAILED;
            case TEST_SUCCEEDED -> IntegrationEvent.Status.COMPLETED;
            default -> IntegrationEvent.Status.PENDING;
        };
    }
    public static void setup(KeycloakSession session,SetupAuditService.AuditEvent event) {
        setup(session,event,UUID.randomUUID().toString());
    }
    public static void setup(KeycloakSession session,SetupAuditService.AuditEvent event,String auditId) {
        // Withdrawal is audited while the already activated SSO connection keeps its lifecycle state.
        if(event.setupLinkId()==null||event.eventType()==SetupAuditEventType.PROVISIONING_WITHDRAWN)return;
        new OutboxService(session).record(new IntegrationEvent(auditId,event.realmId(),event.organizationId(),event.setupLinkId(),
                IntegrationEvent.Category.SETUP,setupStatus(event),0,0,Instant.now().getEpochSecond()));
    }
}
