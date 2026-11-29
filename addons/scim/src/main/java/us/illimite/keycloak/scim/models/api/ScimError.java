package us.illimite.keycloak.scim.models.api;

public record ScimError(String error, String errorDescription, String correlationId) {}
