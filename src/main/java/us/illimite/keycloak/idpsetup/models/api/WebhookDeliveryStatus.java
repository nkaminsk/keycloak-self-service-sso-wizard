package us.illimite.keycloak.idpsetup.models.api;

public record WebhookDeliveryStatus(String id, String eventId, String webhookId, String state, int attempts,
                                    long nextAttemptAt, Integer lastHttpStatus, String organizationId, long occurredAt) {}
