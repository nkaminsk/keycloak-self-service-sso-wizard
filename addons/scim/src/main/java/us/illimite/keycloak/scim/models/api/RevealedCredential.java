package us.illimite.keycloak.scim.models.api;

public record RevealedCredential(String id, String secret, long expiresAt) {
    @Override public String toString() {
        return "RevealedCredential[redacted]";
    }
}
