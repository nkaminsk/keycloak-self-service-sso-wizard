package us.illimite.keycloak.scim.repositories.provisioning;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;

/** Current native SQL reads. No native row is ever modified by these checks. */
public final class ProvisioningOwnership {
    private ProvisioningOwnership() {}

    /** The immutable connection pin establishes provider → organization → connection lock order. */
    public static void lockProviderForConnection(EntityManager em, ProvisioningScope scope) {
        lockProviderForConnection(em, scope, LockModeType.PESSIMISTIC_READ);
    }

    public static void lockProviderForConnection(EntityManager em, ProvisioningScope scope, LockModeType mode) {
        // A missing native provider is handled as drift by the caller. Cleanup and safe disable still need the row.
        var query = em.createQuery("select c.targetProviderId from ProvisioningConnectionEntity c "
                        + "where c.realmId=:realm and c.id=:connection and c.targetProviderId is not null and "
                        + JpaProvisioningStore.organization("c", scope.organizationId()), String.class)
                .setParameter("realm", scope.realmId()).setParameter("connection", scope.connectionId());
        JpaProvisioningStore.bindOrganization(query, scope.organizationId()).getResultList()
                .forEach(provider -> lockProvider(em, scope.realmId(), provider, mode));
    }

    public static boolean lockProvider(EntityManager em, String realm, String provider, LockModeType mode) {
        return !em.createQuery("select p.internalId from IdentityProviderEntity p where p.realmId=:realm and p.internalId=:id", String.class)
                .setParameter("realm", realm).setParameter("id", provider).setLockMode(mode).getResultList().isEmpty();
    }

    /**
     * Take this before connection locks. Disabled-but-existing organizations still own metadata. Realm-wide scopes
     * are owned by the realm itself; its removal deletes their metadata, so only existence is checked.
     */
    public static boolean lockOrganization(EntityManager em,ProvisioningScope scope){
        return lockOrganization(em,scope,LockModeType.PESSIMISTIC_WRITE);
    }
    public static boolean lockOrganization(EntityManager em, ProvisioningScope scope, LockModeType mode) {
        if(scope.realmWide())return !em.createQuery("select r.id from RealmEntity r where r.id=:realm",String.class)
            .setParameter("realm",scope.realmId()).setMaxResults(1).getResultList().isEmpty();
        return !em.createQuery("select o.id from OrganizationEntity o where o.realmId=:realm and o.id=:id",String.class)
            .setParameter("realm",scope.realmId()).setParameter("id",scope.organizationId())
            .setLockMode(mode).setMaxResults(1).getResultList().isEmpty();
    }

    /** SCIM operations share the organization lifecycle fence. Its root group serializes directory writers
     * in this organization independently of readers on other connections. Owner changes retain the exclusive fence. */
    public static boolean lockDirectoryOrganization(EntityManager em, ProvisioningScope scope, LockModeType resourceMode) {
        if(!lockOrganization(em,scope,LockModeType.PESSIMISTIC_READ))return false;
        if(scope.realmWide()||resourceMode==LockModeType.PESSIMISTIC_READ)return true;
        return !em.createQuery("select g.id from GroupEntity g where g.realm=:realm and g.id="
                        +"(select o.groupId from OrganizationEntity o where o.realmId=:realm and o.id=:org)",String.class)
                .setParameter("realm",scope.realmId()).setParameter("org",scope.organizationId())
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList().isEmpty();
    }
    public static boolean bindingPresent(EntityManager em,ProvisioningConnectionEntity row){
        if(row.clientId!=null&&!exists(em,"ClientEntity",row.realmId,row.clientId))return false;
        if(row.targetProviderId!=null){
            if(!lockProvider(em,row.realmId,row.targetProviderId,LockModeType.PESSIMISTIC_READ))return false;
            var orgs=em.createQuery("select p.organization.id from OrganizationIdentityProviderEntity p where p.identityProviderId=:provider",String.class)
                .setParameter("provider",row.targetProviderId).setLockMode(LockModeType.PESSIMISTIC_READ).setMaxResults(2).getResultList();
            // A realm-wide connection's provider must stay outside every organization; an organization connection's
            // provider must stay bound to exactly that organization.
            if(row.organizationId==null){if(!orgs.isEmpty())return false;}
            else if(orgs.size()!=1||!row.organizationId.equals(orgs.get(0)))return false;
        }
        return true;
    }
    private static boolean exists(EntityManager em,String entity,String realm,String id){
        return !em.createQuery("select n.id from "+entity+" n where n.realmId=:realm and n.id=:id",String.class)
            .setParameter("realm",realm).setParameter("id",id).setLockMode(LockModeType.PESSIMISTIC_READ).setMaxResults(1).getResultList().isEmpty();
    }

    public static boolean hasExclusiveBrokerSubject(EntityManager em, ProvisioningScope scope, String userId,
            String providerId, String subject) {
        if (providerId == null || subject == null) return false;
        // Read current scalar values under lock. Database collations can fold case in opaque broker identifiers.
        var links = em.createQuery("select p.alias, f.identityProvider, f.userId from IdentityProviderEntity p, "
                        + "FederatedIdentityEntity f where p.realmId=:realm and p.internalId=:provider "
                        + "and f.realmId=:realm and f.user.id=:user", Object[].class)
                .setParameter("realm", scope.realmId()).setParameter("provider", providerId)
                .setParameter("user", userId).setLockMode(LockModeType.PESSIMISTIC_READ).setMaxResults(2).getResultList();
        if (links.size() != 1) return false;
        var link = links.get(0);
        return link[0] != null && link[0].equals(link[1]) && subject.equals(link[2]);
    }
}
