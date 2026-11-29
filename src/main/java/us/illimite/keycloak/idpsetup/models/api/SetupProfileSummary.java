package us.illimite.keycloak.idpsetup.models.api;

public record SetupProfileSummary(String id, String name, boolean enabled, int revision, long version, String scope) {
    public SetupProfileSummary(String id, String name, boolean enabled, int revision, long version) {
        this(id, name, enabled, revision, version, "REALM");
    }
}
