package us.illimite.keycloak.scim.repositories.management;

import static us.illimite.keycloak.scim.repositories.provisioning.JpaProvisioningStore.bindOrganization;
import static us.illimite.keycloak.scim.repositories.provisioning.JpaProvisioningStore.organization;

import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.TypedQuery;
import java.util.List;
import java.util.Objects;

import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.repositories.provisioning.JpaProvisioningStore;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningOwnership;

/** Metadata access is always constrained by the current realm and owner scope (an organization, or realm-wide). */
public final class JpaManagementStore implements ManagementStore {
    private final EntityManager em;
    private final java.util.function.Predicate<ProvisioningScope> deactivate;
    private final java.util.function.Consumer<ProvisioningScope> lockOrganization;
    private final java.util.function.Predicate<ProvisioningConnectionEntity> binding;
    public JpaManagementStore(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager());
    }

    public JpaManagementStore(EntityManager em){this(em,scope->{throw new ManagementException("deactivation_unavailable");});}
    public JpaManagementStore(EntityManager em,java.util.function.Predicate<ProvisioningScope> deactivate){
        this(em,deactivate,scope->{},row->true);
    }
    public JpaManagementStore(EntityManager em,java.util.function.Predicate<ProvisioningScope> deactivate,
            java.util.function.Consumer<ProvisioningScope> lockOrganization,java.util.function.Predicate<ProvisioningConnectionEntity> binding) {
        this.em=Objects.requireNonNull(em);this.deactivate=Objects.requireNonNull(deactivate);this.lockOrganization=Objects.requireNonNull(lockOrganization);this.binding=Objects.requireNonNull(binding);
    }
    public boolean bindingPresent(ProvisioningConnectionEntity row){return binding.test(row);}
    public boolean hasActiveResources(ProvisioningScope scope){return !new JpaProvisioningStore(em).activeResources(scope,1).isEmpty();}
    public boolean deactivateAccess(ProvisioningScope scope){return deactivate.test(scope);}
    public void advanceRevision(ProvisioningConnectionEntity row){em.lock(row,LockModeType.PESSIMISTIC_FORCE_INCREMENT);}
    public ProvisioningConnectionEntity find(ManagementScope scope,String id,boolean lock) {
        if (lock) {
            var connection = new ProvisioningScope(scope.realmId(), scope.organizationId(), id);
            ProvisioningOwnership.lockProviderForConnection(em, connection);
            lockOrganization.accept(connection);
        }
        var query=bindOrganization(em.createQuery("select c from ProvisioningConnectionEntity c where c.id=:id and c.realmId=:realm and "
                +organization("c",scope.organizationId()),ProvisioningConnectionEntity.class),scope.organizationId())
                .setParameter("id",id).setParameter("realm",scope.realmId());
        if(lock)query.setLockMode(LockModeType.PESSIMISTIC_WRITE);
        var row=query.getResultStream().findFirst().orElse(null);
        if(row!=null && lock)em.refresh(row,LockModeType.PESSIMISTIC_WRITE);
        return row;
    }
    public List<ProvisioningConnectionEntity> list(ManagementScope scope,int first,int max) {
        if(first<0||max<1||max>100)throw new ManagementException("invalid_request");
        return bindOrganization(em.createQuery("select c from ProvisioningConnectionEntity c where c.realmId=:realm and "
                +organization("c",scope.organizationId())+" order by c.id",ProvisioningConnectionEntity.class),scope.organizationId())
                .setParameter("realm",scope.realmId()).setFirstResult(first).setMaxResults(max).getResultList();
    }
    /** Listing reconciles a page in one transaction, so acquire every provider before any organization lock. */
    public void lockProvidersForPage(ManagementScope scope, List<ProvisioningConnectionEntity> connections) {
        connections.stream().map(row -> row.targetProviderId).filter(Objects::nonNull).distinct().sorted()
                .forEach(provider -> ProvisioningOwnership.lockProvider(em, scope.realmId(), provider, LockModeType.PESSIMISTIC_READ));
    }
    /** Credentials are reached only through a connection in this owner scope. */
    public List<ProvisioningCredentialEntity> credentials(ManagementScope scope,String connectionId) {
        return bindOrganization(em.createQuery("select c from ProvisioningCredentialEntity c where c.realmId=:realm and c.connectionId=:connection"
                + " and exists (select p.id from ProvisioningConnectionEntity p where p.id=c.connectionId and p.realmId=:realm and "
                + organization("p",scope.organizationId())+") order by c.id",ProvisioningCredentialEntity.class),scope.organizationId())
                .setParameter("realm",scope.realmId()).setParameter("connection",connectionId)
                .setMaxResults(100).getResultList();
    }
    @Override public void lockProvider(String realmId, String providerId) {
        if (!ProvisioningOwnership.lockProvider(em, realmId, providerId, LockModeType.PESSIMISTIC_WRITE))
            throw new ManagementException("invalid_provider");
    }
    @Override public void lockProviderForActivation(ProvisioningScope scope) {
        ProvisioningOwnership.lockProviderForConnection(em, scope, LockModeType.PESSIMISTIC_WRITE);
    }
    @Override public void requireUnreservedProvider(String realmId, String providerId, String exceptConnection) {
        var query = reservations(em, realmId, providerId, exceptConnection);
        if (!query.setLockMode(LockModeType.PESSIMISTIC_READ).setMaxResults(1).getResultList().isEmpty())
            throw new ManagementException("provisioning_already_enabled");
    }
    /** Called for current reads only after the native provider lock has been acquired. */
    public static TypedQuery<ProvisioningConnectionEntity> reservations(EntityManager em, String realmId,
            String providerId, String exceptConnection) {
        return reservations(em, realmId, providerId, exceptConnection, null);
    }
    public static TypedQuery<ProvisioningConnectionEntity> reservationForDisable(EntityManager em, String realmId,
            String providerId, String expectedConnection) {
        return reservations(em, realmId, providerId, null, expectedConnection);
    }
    private static TypedQuery<ProvisioningConnectionEntity> reservations(EntityManager em, String realmId,
            String providerId, String exceptConnection, String expectedConnection) {
        var query = em.createQuery("select c from ProvisioningConnectionEntity c where c.realmId=:realm"
                        + " and c.targetProviderId=:provider and c.state <> 'DISABLED'"
                        + (exceptConnection == null ? "" : " and c.id <> :except")
                        + (expectedConnection == null ? "" : " and c.id = :expected")
                        + " order by c.organizationId, c.id", ProvisioningConnectionEntity.class)
                .setParameter("realm", realmId).setParameter("provider", providerId);
        if (exceptConnection != null) query.setParameter("except", exceptConnection);
        if (expectedConnection != null) query.setParameter("expected", expectedConnection);
        return query;
    }
    @Override public void retireCredentials(ProvisioningScope scope, long now) {
        em.createQuery("update ProvisioningCredentialEntity c set c.revoked=true, c.revokedAt=:now, c.version=c.version+1"
                        + " where c.realmId=:realm and c.connectionId=:connection and c.revoked=false")
                .setParameter("now", now).setParameter("realm", scope.realmId())
                .setParameter("connection", scope.connectionId()).executeUpdate();
    }
    public void admit(ManagementScope scope,int limit) {
        if(limit<1||limit>100)throw new IllegalArgumentException("Invalid connection limit");
        lockOwnerForAdmission(scope);
        // Same-scope admissions must serialize before taking a reservation read that can gap-lock on MySQL.
        if (scope.providerId() != null) requireUnreservedProvider(scope.realmId(), scope.providerId(), null);
        count(scope,limit);
    }
    private void lockOwnerForAdmission(ManagementScope scope) {
        if(scope.realmWide()) {
            // Realm-wide connections share one quota per realm, serialized on the realm row.
            if(em.createQuery("select r.id from RealmEntity r where r.id=:realm",String.class).setParameter("realm",scope.realmId())
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList().size()!=1)throw new ManagementException("not_found");
            return;
        }
        var organizations=em.createQuery("select o from OrganizationEntity o where o.realmId=:realm and o.id=:org and o.enabled=true")
            .setParameter("realm",scope.realmId()).setParameter("org",scope.organizationId())
            .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList();
        if(organizations.size()!=1)throw new ManagementException("not_found");
        em.refresh(organizations.get(0),LockModeType.PESSIMISTIC_WRITE);
    }
    private void count(ManagementScope scope,int limit) {
        // Locking scalar reads bypass an older MySQL consistent-read snapshot after waiting for admission.
        var ids=bindOrganization(em.createQuery("select c.id from ProvisioningConnectionEntity c where c.realmId=:realm and "
                +organization("c",scope.organizationId()),String.class),scope.organizationId())
            .setParameter("realm",scope.realmId())
            .setLockMode(LockModeType.PESSIMISTIC_READ).setMaxResults(limit).getResultList();
        if(ids.size()>=limit)throw new ManagementException("provisioning_connection_limit");
    }
    public void insert(ProvisioningConnectionEntity row){em.persist(row);}
    public void flush(){em.flush();}

    public JpaManagementStore(KeycloakSession session, java.util.function.Predicate<ProvisioningScope> deactivate,
            java.util.function.Consumer<ProvisioningScope> lockOrganization, java.util.function.Predicate<ProvisioningConnectionEntity> binding) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager(), deactivate, lockOrganization, binding);
    }

    public boolean hasReservation(String realmId, String providerId, boolean lock) {
        var query = reservations(em, realmId, providerId, null);
        if (lock) query.setLockMode(LockModeType.PESSIMISTIC_READ);
        return !query.setMaxResults(1).getResultList().isEmpty();
    }

    public ProvisioningConnectionEntity currentForProvider(String realmId, String providerInternalId) {
        return em.createQuery("select c from ProvisioningConnectionEntity c where c.realmId=:realm "
                        + "and c.targetProviderId=:provider order by case when c.state='DISABLED' then 1 else 0 end,"
                        + " c.stateChangedAt desc, c.id",
                        ProvisioningConnectionEntity.class)
                .setParameter("realm", realmId)
                .setParameter("provider", providerInternalId).setMaxResults(1)
                .getResultStream().findFirst().orElse(null);
    }

    public List<ProvisioningConnectionEntity> pendingDisable(String realmId, String providerId, String expectedConnectionId) {
        return reservationForDisable(em, realmId, providerId, expectedConnectionId)
                .setLockMode(LockModeType.PESSIMISTIC_READ).setMaxResults(1).getResultList();
    }
}
