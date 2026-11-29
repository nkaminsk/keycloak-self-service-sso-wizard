package us.illimite.keycloak.scim.repositories.provisioning;

import jakarta.persistence.*;
import java.util.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;

/**
 * All lookups constrain ownership in SQL; connection locking serializes retries and lifecycle state. Only the
 * connection row carries the organization (null for realm-wide); credentials and resources belong to their connection.
 */
public final class JpaProvisioningStore implements ProvisioningStore {
    private final EntityManager em;
    private final LockModeType resourceLock;
    private java.util.function.Consumer<ProvisioningScope> lockScope=scope->{};
    private final java.util.function.Consumer<ProvisionedResourceEntity> events;
    /** Only SCIM resource requests choose a shared directory fence. Management retains its exclusive scope lock. */
    public JpaProvisioningStore(KeycloakSession session, LockModeType directoryMode, java.util.function.Consumer<ProvisionedResourceEntity> events) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager(), events,
                directoryMode == null ? LockModeType.PESSIMISTIC_WRITE : directoryMode);
        lockScope = scope -> {
            ProvisioningOwnership.lockProviderForConnection(em,scope);
            boolean exists=directoryMode==null?ProvisioningOwnership.lockOrganization(em,scope)
                    :ProvisioningOwnership.lockDirectoryOrganization(em,scope,directoryMode);
            if(!exists)throw new ProvisioningException("not_found");
        };
    }
    public JpaProvisioningStore(EntityManager em) {this(em,row -> {});}
    public JpaProvisioningStore(EntityManager em,java.util.function.Consumer<ProvisionedResourceEntity> events) {
        this(em,events,LockModeType.PESSIMISTIC_WRITE);
    }
    private JpaProvisioningStore(EntityManager em,java.util.function.Consumer<ProvisionedResourceEntity> events,LockModeType resourceLock) {
        this.em=Objects.requireNonNull(em);this.events=Objects.requireNonNull(events);this.resourceLock=resourceLock;
    }
    /** JPQL for "this connection's organization": realm-wide connections have none. */
    public static String organization(String alias,String organizationId) {
        return organizationId==null?alias+".organizationId is null":alias+".organizationId=:org";
    }
    public static <T> TypedQuery<T> bindOrganization(TypedQuery<T> query,String organizationId) {
        return organizationId==null?query:query.setParameter("org",organizationId);
    }
    @Override public void changed(ProvisionedResourceEntity resource) {events.accept(resource);}
    @Override public ProvisioningConnectionEntity lockConnection(ProvisioningScope scope) {
        lockScope.accept(scope);
        var predicate = " from ProvisioningConnectionEntity c where c.id=:connection and c.realmId=:realm and "
                + organization("c", scope.organizationId());
        Long version = bindOrganization(em.createQuery("select c.version" + predicate, Long.class)
                .setParameter("connection", scope.connectionId()).setParameter("realm", scope.realmId()),
                scope.organizationId()).setLockMode(resourceLock).getSingleResultOrNull();
        if (version == null) return null;

        // Compare against the locked SQL revision before reusing an instance from the persistence context or snapshot.
        // A locked entity query against a stale managed instance can fail during Hibernate's version check.
        var row = em.find(ProvisioningConnectionEntity.class, scope.connectionId());
        if (row != null && row.version == version) return row;
        if (row != null) em.detach(row);
        return bindOrganization(em.createQuery("select c" + predicate, ProvisioningConnectionEntity.class)
                .setParameter("connection", scope.connectionId()).setParameter("realm", scope.realmId()),
                scope.organizationId()).setLockMode(resourceLock).getSingleResult();
    }
    @Override public ProvisionedResourceEntity lockResource(ProvisioningScope scope,String id) {
        var resource=refreshLocked(scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.id=:id")
            .setParameter("id",id).setLockMode(resourceLock).getResultStream().findFirst().orElse(null));
        return resource!=null&&resource.id.equals(id)?resource:null;
    }
    @Override public ProvisionedResourceEntity findExternal(ProvisioningScope scope,String kind,String hash) {
        return refreshLocked(scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.kind=:kind and r.externalIdHash=:hash")
            .setParameter("kind",kind).setParameter("hash",hash).setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultStream().findFirst().orElse(null));
    }
    @Override public void insert(ProvisionedResourceEntity row) {em.persist(row);}
    @Override public void insert(ProvisioningCredentialEntity row) {em.persist(row);}
    public void insert(ProvisioningConnectionEntity row) {em.persist(row);}
    @Override public ProvisioningScope credentialScope(String realmId, String credentialId) {
        return em.createQuery("select p.id,p.organizationId from ProvisioningCredentialEntity c, ProvisioningConnectionEntity p"
                        + " where c.id=:credential and c.realmId=:realm and p.id=c.connectionId and p.realmId=c.realmId",
                        Object[].class)
                .setParameter("credential", credentialId).setParameter("realm", realmId).getResultList().stream()
                .findFirst().map(row -> new ProvisioningScope(realmId, (String) row[1], (String) row[0])).orElse(null);
    }
    @Override public ProvisioningCredentialEntity lockedCredential(ProvisioningScope scope,String id) {
        return em.createQuery("select c from ProvisioningCredentialEntity c where c.id=:id and c.realmId=:realm and c.connectionId=:connection",ProvisioningCredentialEntity.class)
            .setParameter("id",id).setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId())
            .setLockMode(resourceLock).getSingleResultOrNull();
    }
    @Override public long otherUserBindings(ProvisioningScope scope,String userId) {
        // Terminally disabled connections retain history for cleanup without reserving ownership.
        return em.createQuery("select count(r) from ProvisionedResourceEntity r where r.realmId=:realm and r.kind='USER'"
                        + " and r.nativeId=:user and r.connectionId<>:connection"
                        + " and not exists (select c.id from ProvisioningConnectionEntity c where c.realmId=r.realmId"
                        + " and c.id=r.connectionId and c.state='DISABLED')", Long.class)
            .setParameter("realm",scope.realmId()).setParameter("user",userId).setParameter("connection",scope.connectionId()).getSingleResult();
    }
    @Override public List<ProvisionedResourceEntity> resources(ProvisioningScope scope,String kind) {
        return scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.kind=:kind order by r.id")
            .setParameter("kind",kind).getResultList();
    }
    @Override public List<ProvisionedResourceEntity> resourcesByNativeIds(ProvisioningScope scope,String kind,Set<String> nativeIds) {
        if(nativeIds.isEmpty())return List.of();
        if(nativeIds.size()>NATIVE_ID_BATCH)throw new ProvisioningException("invalid_members");
        return scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.kind=:kind and r.nativeId in :nativeIds")
            .setParameter("kind",kind).setParameter("nativeIds",nativeIds).setMaxResults(1001).getResultList();
    }
    @Override public ProvisioningConnectionEntity clientConnection(String realmId,String clientId) {
        var candidates = em.createQuery("select c.id,c.organizationId from ProvisioningConnectionEntity c"
                        + " where c.realmId=:realm and c.clientId=:client", Object[].class)
                .setParameter("realm", realmId).setParameter("client", clientId).getResultList();
        if (candidates.isEmpty()) return null;
        var candidate = candidates.get(0);
        return lockConnection(new ProvisioningScope(realmId, (String) candidate[1], (String) candidate[0]));
    }
    @Override public List<ProvisionedResourceEntity> activeResources(ProvisioningScope scope,int max) {
        if(max<1||max>1001)throw new IllegalArgumentException("Invalid deactivation bound");
        return scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.active=true and r.deleted=false order by r.kind,r.id")
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).setMaxResults(max).getResultList();
    }
    @Override public List<CredentialUsage> credentialUsage(ProvisioningScope scope,int max) {
        if(max<1||max>101)throw new IllegalArgumentException("Invalid credential bound");
        // A second entity refresh can fall back to a stale MySQL snapshot after a successful locking read.
        return em.createQuery("select c.id,c.expiresAt,c.revoked from ProvisioningCredentialEntity c"
                        + " where c.realmId=:realm and c.connectionId=:connection order by c.id", Object[].class)
            .setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId())
            .setLockMode(LockModeType.PESSIMISTIC_WRITE).setMaxResults(max).getResultList().stream()
            .map(row -> new CredentialUsage((String) row[0], (long) row[1], (boolean) row[2])).toList();
    }
    @Override public void flush() {em.flush();}
    private TypedQuery<ProvisionedResourceEntity> scoped(ProvisioningScope scope,String query) {
        return em.createQuery(query,ProvisionedResourceEntity.class).setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId());
    }
    private <T> T refreshLocked(T row) {if(row!=null)em.refresh(row,resourceLock);return row;}

    public static LockModeType directoryLock(boolean read) {
        return read ? LockModeType.PESSIMISTIC_READ : LockModeType.PESSIMISTIC_WRITE;
    }
}
