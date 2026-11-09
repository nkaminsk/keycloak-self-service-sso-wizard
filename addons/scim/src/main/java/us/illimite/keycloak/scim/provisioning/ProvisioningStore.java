package us.illimite.keycloak.scim.provisioning;

import java.util.List;

/** Uses the current Keycloak transaction. Lock connection before resource/native rows. */
public interface ProvisioningStore {
    /** Called only after a successful lifecycle mutation, within the same transaction. */
    default void changed(ProvisionedResourceEntity resource) {}
    ProvisioningConnectionEntity lockConnection(ProvisioningScope scope);
    ProvisioningConnectionEntity clientConnection(String realmId,String clientId);
    /** The scope recorded on this realm's connection, or null. Not locked; callers lock it before trusting it. */
    ProvisioningScope connectionScope(String realmId,String connectionId);
    ProvisionedResourceEntity lockResource(ProvisioningScope scope,String id);
    ProvisionedResourceEntity findExternal(ProvisioningScope scope,String kind,String hash);
    void insert(ProvisionedResourceEntity entity);
    void insert(ProvisioningCredentialEntity entity);
    ProvisioningCredentialEntity credential(String id);
    default ProvisioningCredentialEntity lockedCredential(ProvisioningScope scope,String id) {return credential(id);}
    long otherUserBindings(ProvisioningScope scope,String userId);
    List<ProvisionedResourceEntity> resources(ProvisioningScope scope,String kind);
    default List<ProvisionedResourceEntity> resourcesByNativeIds(ProvisioningScope scope,String kind,java.util.Set<String> nativeIds) {
        return resources(scope,kind).stream().filter(row->nativeIds.contains(row.nativeId)).toList();
    }
    /** Bound the complete active access graph before connection deactivation. */
    default List<ProvisionedResourceEntity> activeResources(ProvisioningScope scope,int max) {
        return java.util.stream.Stream.concat(resources(scope,"USER").stream(),resources(scope,"GROUP").stream())
                .filter(row->row.active&&!row.deleted).limit(max).toList();
    }
    /** Current locking read; caller already holds the connection lock. */
    List<ProvisioningCredentialEntity> credentials(ProvisioningScope scope,int max);
    void flush();
}
