package us.illimite.keycloak.scim.models;

import us.illimite.keycloak.scim.errors.ProvisioningException;

/**
 * Server-resolved scope. Never construct from an HTTP body, header or organization selector. A null organization
 * means a realm-wide connection; a present organization is never blank.
 */
public record ProvisioningScope(String realmId, String organizationId, String connectionId) {
    public ProvisioningScope {
        if (realmId == null || realmId.isBlank() || (organizationId != null && organizationId.isBlank())
                || connectionId == null || connectionId.isBlank()) throw new ProvisioningException("invalid_scope");
    }
    public static ProvisioningScope realmWide(String realmId, String connectionId) {
        return new ProvisioningScope(realmId, null, connectionId);
    }
    /** True for a connection bound to the realm and its identity provider, with no organization. */
    public boolean realmWide() {
        return organizationId == null;
    }
}
