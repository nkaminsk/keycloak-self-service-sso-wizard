package us.illimite.keycloak.idpsetup.models.api;

import java.util.Set;

import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;

public record SetupDeploymentConfiguration(
        boolean developmentMode,
        boolean organizationsEnabled,
        boolean publicHttps,
        boolean sharedRateKeyConfigured,
        boolean webhookEncryptionKeyConfigured,
        Set<String> approvedNotificationOrigins,
        SetupRateLimits rates,
        OutboxPolicy outbox) {}
