package us.illimite.keycloak.idpsetup.models.api;

public record SetupLinkAccessResponse(boolean platformOwner, boolean realmWideAllowed, boolean organizationsEnabled,
        boolean provisioningAvailable) {}
