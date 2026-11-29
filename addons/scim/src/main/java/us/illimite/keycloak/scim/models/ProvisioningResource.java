package us.illimite.keycloak.scim.models;

public record ProvisioningResource(String id, String nativeId, String externalId, boolean active, long version, boolean offboarding) {
    public ProvisioningResource(String id, String nativeId, String externalId, boolean active, long version){
        this(id, nativeId, externalId, active, version, false);
    }
}
