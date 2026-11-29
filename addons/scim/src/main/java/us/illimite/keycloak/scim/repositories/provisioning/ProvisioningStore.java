package us.illimite.keycloak.scim.repositories.provisioning;

import java.util.List;

import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;

/** Uses the current Keycloak transaction. Lock connection before resource/native rows. */
public interface ProvisioningStore {
    int NATIVE_ID_BATCH = 1000;
    record CredentialUsage(String id, long expiresAt, boolean revoked) {}

    /** Called only after a successful lifecycle mutation, within the same transaction. */
    default void changed(ProvisionedResourceEntity resource) {}
    ProvisioningConnectionEntity lockConnection(ProvisioningScope scope);
    ProvisioningConnectionEntity clientConnection(String realmId,String clientId);
    ProvisionedResourceEntity lockResource(ProvisioningScope scope,String id);
    ProvisionedResourceEntity findExternal(ProvisioningScope scope,String kind,String hash);
    void insert(ProvisionedResourceEntity entity);
    void insert(ProvisioningCredentialEntity entity);
    /** Resolves immutable routing only. The caller locks and validates the connection and credential next. */
    ProvisioningScope credentialScope(String realmId, String credentialId);
    ProvisioningCredentialEntity lockedCredential(ProvisioningScope scope,String id);
    long otherUserBindings(ProvisioningScope scope,String userId);
    List<ProvisionedResourceEntity> resources(ProvisioningScope scope,String kind);
    /** Query only the supplied IDs in this connection and kind; accepts at most NATIVE_ID_BATCH IDs. */
    List<ProvisionedResourceEntity> resourcesByNativeIds(ProvisioningScope scope,String kind,java.util.Set<String> nativeIds);
    /** Stable group-first batch, with completed projections excluded on subsequent calls. */
    default List<ProvisionedResourceEntity> activeResources(ProvisioningScope scope,int max) {
        return java.util.stream.Stream.concat(resources(scope,"GROUP").stream(),resources(scope,"USER").stream())
                .filter(row->row.active&&!row.deleted).limit(max).toList();
    }
    /** Bounded current locking read for quota accounting; caller already holds the connection lock. */
    List<CredentialUsage> credentialUsage(ProvisioningScope scope, int max);
    void flush();
}
