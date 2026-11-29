package us.illimite.keycloak.scim.models.api;

public record CredentialView(String id, long expiresAt, boolean revoked) {}
