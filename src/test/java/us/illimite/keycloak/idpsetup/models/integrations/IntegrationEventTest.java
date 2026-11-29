package us.illimite.keycloak.idpsetup.models.integrations;

import static org.junit.Assert.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.services.integrations.LifecycleOutbox;

public class IntegrationEventTest {
    @Test public void maintenanceCompletionHasItsOwnAuditTypeAndRemainsAnActiveLifecycleNotification() {
        var type = us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType.valueOf("MAINTENANCE_COMPLETED");
        var event = new us.illimite.keycloak.idpsetup.services.audit.SetupAuditService.AuditEvent("realm", null, "link", "provider", null,
                type, us.illimite.keycloak.idpsetup.services.audit.SetupAuditService.Outcome.SUCCESS, null);
        assertEquals(IntegrationEvent.Status.ACTIVE, LifecycleOutbox.setupStatus(event));
    }
    @Test public void provisioningAfterActivationKeepsTheConnectionActiveForNotifications() {
        var event = new us.illimite.keycloak.idpsetup.services.audit.SetupAuditService.AuditEvent("realm", null, "link", "provider", null,
                us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType.PROVISIONING_ENABLED,
                us.illimite.keycloak.idpsetup.services.audit.SetupAuditService.Outcome.SUCCESS, null);
        assertEquals(IntegrationEvent.Status.ACTIVE, LifecycleOutbox.setupStatus(event));
    }
    @Test public void payloadHasOnlyClosedRedactedFields() {
        IntegrationEvent event = new IntegrationEvent("evt-1", "realm-1", "org-1", "resource-1",
                IntegrationEvent.Category.SETUP, IntegrationEvent.Status.ACTIVE, 7, 12, 1761000000L);
        assertEquals("{\"schemaVersion\":1,\"id\":\"evt-1\",\"realmId\":\"realm-1\",\"organizationId\":\"org-1\",\"resourceId\":\"resource-1\",\"category\":\"SETUP\",\"status\":\"ACTIVE\",\"revision\":7,\"policyRevision\":12,\"occurredAt\":1761000000}", event.json());
        assertFalse(event.json().contains("secret"));
        assertFalse(event.json().contains("claim"));
    }

    @Test(expected = IllegalArgumentException.class) public void rejectsUnboundedIdentifier() {
        new IntegrationEvent("x".repeat(37), "realm", "org", "resource",
                IntegrationEvent.Category.SETUP, IntegrationEvent.Status.ACTIVE, 1, 1, 1);
    }
}
