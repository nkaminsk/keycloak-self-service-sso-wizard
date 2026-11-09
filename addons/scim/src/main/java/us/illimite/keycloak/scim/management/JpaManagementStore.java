package us.illimite.keycloak.scim.management;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Objects;
import us.illimite.keycloak.scim.provisioning.*;
import static us.illimite.keycloak.scim.provisioning.JpaProvisioningStore.bindOrganization;
import static us.illimite.keycloak.scim.provisioning.JpaProvisioningStore.organization;

/** Metadata access is always constrained by the current realm and owner scope (an organization, or realm-wide). */
public final class JpaManagementStore implements ProvisioningConnectionManager.Store {
    private final EntityManager em;
    private final java.util.function.Consumer<ProvisioningScope> deactivate;
    private final java.util.function.Consumer<ProvisioningScope> lockOrganization;
    private final java.util.function.Predicate<ProvisioningConnectionEntity> binding;
    public JpaManagementStore(EntityManager em){this(em,scope->{throw new ManagementException("deactivation_unavailable");});}
    public JpaManagementStore(EntityManager em,java.util.function.Consumer<ProvisioningScope> deactivate){
        this(em,deactivate,scope->{},row->true);
    }
    public JpaManagementStore(EntityManager em,java.util.function.Consumer<ProvisioningScope> deactivate,
            java.util.function.Consumer<ProvisioningScope> lockOrganization,java.util.function.Predicate<ProvisioningConnectionEntity> binding) {
        this.em=Objects.requireNonNull(em);this.deactivate=Objects.requireNonNull(deactivate);this.lockOrganization=Objects.requireNonNull(lockOrganization);this.binding=Objects.requireNonNull(binding);
    }
    public boolean bindingPresent(ProvisioningConnectionEntity row){return binding.test(row);}
    public void deactivateAccess(ProvisioningScope scope){deactivate.accept(scope);}
    public ProvisioningConnectionEntity find(ManagementScope scope,String id,boolean lock) {
        if(lock)lockOrganization.accept(new ProvisioningScope(scope.realmId(),scope.organizationId(),id));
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
    /** Credentials are reached only through a connection in this owner scope. */
    public List<ProvisioningCredentialEntity> credentials(ManagementScope scope,String connectionId) {
        return bindOrganization(em.createQuery("select c from ProvisioningCredentialEntity c where c.realmId=:realm and c.connectionId=:connection"
                + " and exists (select p.id from ProvisioningConnectionEntity p where p.id=c.connectionId and p.realmId=:realm and "
                + organization("p",scope.organizationId())+") order by c.id",ProvisioningCredentialEntity.class),scope.organizationId())
                .setParameter("realm",scope.realmId()).setParameter("connection",connectionId)
                .setMaxResults(100).getResultList();
    }
    public void admit(ManagementScope scope,int limit) {
        if(limit<1||limit>100)throw new IllegalArgumentException("Invalid connection limit");
        if(scope.realmWide()) {
            // Realm-wide connections share one quota per realm, serialized on the realm row.
            if(em.createQuery("select r.id from RealmEntity r where r.id=:realm",String.class).setParameter("realm",scope.realmId())
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList().size()!=1)throw new ManagementException("not_found");
            count(scope,limit);
            return;
        }
        var organizations=em.createQuery("select o from OrganizationEntity o where o.realmId=:realm and o.id=:org and o.enabled=true")
            .setParameter("realm",scope.realmId()).setParameter("org",scope.organizationId())
            .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList();
        if(organizations.size()!=1)throw new ManagementException("not_found");
        em.refresh(organizations.get(0),LockModeType.PESSIMISTIC_WRITE);
        count(scope,limit);
    }
    private void count(ManagementScope scope,int limit) {
        // Locking scalar reads bypass an older MySQL consistent-read snapshot after waiting for admission.
        var ids=bindOrganization(em.createQuery("select c.id from ProvisioningConnectionEntity c where c.realmId=:realm and "
                +organization("c",scope.organizationId()),String.class),scope.organizationId())
            .setParameter("realm",scope.realmId())
            .setLockMode(LockModeType.PESSIMISTIC_WRITE).setMaxResults(limit).getResultList();
        if(ids.size()>=limit)throw new ManagementException("provisioning_connection_limit");
    }
    public void insert(ProvisioningConnectionEntity row){em.persist(row);}
    public void flush(){em.flush();}
}
