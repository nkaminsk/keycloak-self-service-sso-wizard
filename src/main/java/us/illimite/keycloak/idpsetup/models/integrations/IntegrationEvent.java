package us.illimite.keycloak.idpsetup.models.integrations;

import java.util.Objects;

/** Closed, immutable event schema: identifiers, enums and revisions only. */
public record IntegrationEvent(String id, String realmId, String organizationId, String resourceId,
        Category category, Status status, long revision, long policyRevision, long occurredAt) {
    /** DOMAIN is read-only compatibility for retained event history; no domain events are produced. */
    public enum Category { SETUP, DOMAIN }
    public enum Status { PENDING, ACTIVE, SUSPENDED, REVOKED, FAILED, COMPLETED }

    public IntegrationEvent {
        id = identifier(id, 36);
        realmId = identifier(realmId, 36);
        organizationId = organizationId == null ? null : identifier(organizationId, 255);
        resourceId = identifier(resourceId, 255);
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(status, "status");
        if (revision < 0 || policyRevision < 0 || occurredAt < 0) throw new IllegalArgumentException("Invalid event revision or time");
    }

    private static String identifier(String value, int max) {
        if (value == null || value.isBlank() || value.length() > max
                || !value.matches("[A-Za-z0-9._:-]+")) throw new IllegalArgumentException("Invalid event identifier");
        return value;
    }

    public String json() {
        return "{\"schemaVersion\":1,\"id\":\"" + id + "\",\"realmId\":\"" + realmId
                + "\",\"organizationId\":" + (organizationId == null ? "null" : "\"" + organizationId + "\"") + ",\"resourceId\":\"" + resourceId
                + "\",\"category\":\"" + category + "\",\"status\":\"" + status
                + "\",\"revision\":" + revision + ",\"policyRevision\":" + policyRevision
                + ",\"occurredAt\":" + occurredAt + "}";
    }
}
