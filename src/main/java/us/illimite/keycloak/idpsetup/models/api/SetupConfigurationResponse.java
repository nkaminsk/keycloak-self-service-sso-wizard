package us.illimite.keycloak.idpsetup.models.api;

public record SetupConfigurationResponse(
        int schemaVersion,
        String keycloakVersion,
        String pluginVersion,
        String realmName,
        String setupBaseUrl,
        SetupProfileSettings profileSettings,
        RealmNotificationState notification,
        SetupDeploymentConfiguration deployment) {}
