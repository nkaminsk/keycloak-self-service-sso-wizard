package us.illimite.keycloak.scim.repositories.management;

import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;

public interface ManagementStore {
    ProvisioningConnectionEntity find(ManagementScope scope,String id,boolean lock);
    void insert(ProvisioningConnectionEntity row);
    void flush();
    /** Locks the owner scope before checking its quota and the provider reservation. */
    void admit(ManagementScope scope,int limit);
    void lockProvider(String realmId, String providerId);
    void lockProviderForActivation(ProvisioningScope scope);
    void requireUnreservedProvider(String realmId, String providerId, String exceptConnection);
    default boolean bindingPresent(ProvisioningConnectionEntity row) {return true;}
    boolean hasActiveResources(ProvisioningScope scope);
    boolean deactivateAccess(ProvisioningScope scope);
    void advanceRevision(ProvisioningConnectionEntity row);
    void retireCredentials(ProvisioningScope scope, long now);
}
