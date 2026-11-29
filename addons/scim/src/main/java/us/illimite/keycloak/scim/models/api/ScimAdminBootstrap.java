package us.illimite.keycloak.scim.models.api;

public record ScimAdminBootstrap(String serverBaseUrl, String loginRealm, String clientId, boolean multiRealm) {}
