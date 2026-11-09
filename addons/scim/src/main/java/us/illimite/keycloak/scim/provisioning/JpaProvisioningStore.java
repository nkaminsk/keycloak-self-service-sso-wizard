package us.illimite.keycloak.scim.provisioning;

import jakarta.persistence.*;
import java.util.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

/**
 * All lookups constrain ownership in SQL; connection locking serializes retries and lifecycle state. Only the
 * connection row carries the organization (null for realm-wide); credentials and resources belong to their connection.
 */
public final class JpaProvisioningStore implements ProvisioningStore {
    private final EntityManager em;
    private java.util.function.Consumer<ProvisioningScope> lockScope=scope->{};
    private final java.util.function.Consumer<ProvisionedResourceEntity> events;
    public JpaProvisioningStore(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager(),row ->
                us.illimite.keycloak.scim.rest.ScimNativeEvents.resource(session,row));
        lockScope=scope->{if(!ProvisioningOwnership.lockOrganization(em,scope))throw new ProvisioningException("not_found");};
    }
    public JpaProvisioningStore(EntityManager em) {this(em,row -> {});}
    public JpaProvisioningStore(EntityManager em,java.util.function.Consumer<ProvisionedResourceEntity> events) {
        this.em=Objects.requireNonNull(em);this.events=Objects.requireNonNull(events);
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
        var query=em.createQuery("select c from ProvisioningConnectionEntity c where c.id=:connection and c.realmId=:realm and "
                +organization("c",scope.organizationId()),ProvisioningConnectionEntity.class)
            .setParameter("connection",scope.connectionId()).setParameter("realm",scope.realmId());
        return refreshLocked(bindOrganization(query,scope.organizationId()).setLockMode(LockModeType.PESSIMISTIC_WRITE)
            .getResultStream().findFirst().orElse(null));
    }
    @Override public ProvisioningScope connectionScope(String realmId,String connectionId) {
        return em.createQuery("select c from ProvisioningConnectionEntity c where c.id=:connection and c.realmId=:realm",ProvisioningConnectionEntity.class)
            .setParameter("connection",connectionId).setParameter("realm",realmId).getResultStream().findFirst()
            .map(ProvisioningScope::of).orElse(null);
    }
    @Override public ProvisionedResourceEntity lockResource(ProvisioningScope scope,String id) {
        return refreshLocked(scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.id=:id")
            .setParameter("id",id).setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultStream().findFirst().orElse(null));
    }
    @Override public ProvisionedResourceEntity findExternal(ProvisioningScope scope,String kind,String hash) {
        return refreshLocked(scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.kind=:kind and r.externalIdHash=:hash")
            .setParameter("kind",kind).setParameter("hash",hash).setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultStream().findFirst().orElse(null));
    }
    @Override public void insert(ProvisionedResourceEntity row) {em.persist(row);}
    @Override public void insert(ProvisioningCredentialEntity row) {em.persist(row);}
    public void insert(ProvisioningConnectionEntity row) {em.persist(row);}
    @Override public ProvisioningCredentialEntity credential(String id) {
        // Do not cache a pre-lock credential; refresh after the connection lock on authentication.
        var row=em.find(ProvisioningCredentialEntity.class,id);if(row!=null)em.refresh(row);return row;
    }
    @Override public ProvisioningCredentialEntity lockedCredential(ProvisioningScope scope,String id) {
        return refreshLocked(em.createQuery("select c from ProvisioningCredentialEntity c where c.id=:id and c.realmId=:realm and c.connectionId=:connection",ProvisioningCredentialEntity.class)
            .setParameter("id",id).setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId())
            .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultStream().findFirst().orElse(null));
    }
    @Override public long otherUserBindings(ProvisioningScope scope,String userId) {
        return em.createQuery("select count(r) from ProvisionedResourceEntity r where r.realmId=:realm and r.kind='USER' and r.nativeId=:user and r.connectionId<>:connection",Long.class)
            .setParameter("realm",scope.realmId()).setParameter("user",userId).setParameter("connection",scope.connectionId()).getSingleResult();
    }
    @Override public List<ProvisionedResourceEntity> resources(ProvisioningScope scope,String kind) {
        return scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.kind=:kind order by r.id")
            .setParameter("kind",kind).getResultList();
    }
    @Override public List<ProvisionedResourceEntity> resourcesByNativeIds(ProvisioningScope scope,String kind,Set<String> nativeIds) {
        if(nativeIds.isEmpty())return List.of();
        if(nativeIds.size()>1000)throw new ProvisioningException("invalid_members");
        return scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.kind=:kind and r.nativeId in :nativeIds")
            .setParameter("kind",kind).setParameter("nativeIds",nativeIds).setMaxResults(1001).getResultList();
    }
    @Override public ProvisioningConnectionEntity clientConnection(String realmId,String clientId) {
        var candidate=em.createQuery("select c from ProvisioningConnectionEntity c where c.realmId=:realm and c.clientId=:client",ProvisioningConnectionEntity.class)
            .setParameter("realm",realmId).setParameter("client",clientId).getResultStream().findFirst().orElse(null);
        if(candidate==null)return null;
        lockScope.accept(ProvisioningScope.of(candidate));
        return refreshLocked(em.createQuery("select c from ProvisioningConnectionEntity c where c.realmId=:realm and c.clientId=:client",ProvisioningConnectionEntity.class)
            .setParameter("realm",realmId).setParameter("client",clientId).setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultStream().findFirst().orElse(null));
    }
    @Override public List<ProvisionedResourceEntity> activeResources(ProvisioningScope scope,int max) {
        if(max<1||max>1001)throw new IllegalArgumentException("Invalid deactivation bound");
        return scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection and r.active=true and r.deleted=false order by r.id")
                .setMaxResults(max).getResultList();
    }
    @Override public List<ProvisioningCredentialEntity> credentials(ProvisioningScope scope,int max) {
        if(max<1||max>101)throw new IllegalArgumentException("Invalid credential bound");
        var rows=em.createQuery("select c from ProvisioningCredentialEntity c where c.realmId=:realm and c.connectionId=:connection order by c.id",ProvisioningCredentialEntity.class)
            .setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId())
            .setLockMode(LockModeType.PESSIMISTIC_WRITE).setMaxResults(max).getResultList();
        rows.forEach(this::refreshLocked);return rows;
    }
    @Override public void flush() {em.flush();}
    private TypedQuery<ProvisionedResourceEntity> scoped(ProvisioningScope scope,String query) {
        return em.createQuery(query,ProvisionedResourceEntity.class).setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId());
    }
    private <T> T refreshLocked(T row) {if(row!=null)em.refresh(row,LockModeType.PESSIMISTIC_WRITE);return row;}
}
