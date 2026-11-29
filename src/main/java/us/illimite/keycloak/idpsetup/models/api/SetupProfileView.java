package us.illimite.keycloak.idpsetup.models.api;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public record SetupProfileView(String id, String name, boolean enabled, long version, int revision,
                               SetupPolicy policy, String policyHash, String scope) {
    public SetupProfileView(String id, String name, boolean enabled, long version, int revision,
                            SetupPolicy policy, String policyHash) {
        this(id, name, enabled, version, revision, policy, policyHash, "REALM");
    }
}
