package us.illimite.keycloak.scim.provisioning;

import jakarta.persistence.EntityManager;
import java.util.function.Function;

/** Metadata-only maintenance, joining one fresh transaction per connection. */
public final class ProvisioningCleanup {
    public enum Ownership { PRESENT, MISSING_ORGANIZATION, BROKEN_BINDING }
    public record Stats(int checked,int credentialsDeleted,int resourcesDeleted,int connectionsDeleted,int recoveryRequired,int credentialsInitialized) {
        public int deleted(){return credentialsDeleted+resourcesDeleted+connectionsDeleted;}
        public int metadataWork(){return deleted()+credentialsInitialized;}
        public Stats plus(Stats other){return new Stats(checked+other.checked,credentialsDeleted+other.credentialsDeleted,resourcesDeleted+other.resourcesDeleted,connectionsDeleted+other.connectionsDeleted,recoveryRequired+other.recoveryRequired,credentialsInitialized+other.credentialsInitialized);}
    }
    private final EntityManager em;
    private final ProvisioningPolicy policy;
    private final Function<ProvisioningConnectionEntity,Ownership> ownership;
    public ProvisioningCleanup(EntityManager em,ProvisioningPolicy policy,Function<ProvisioningConnectionEntity,Ownership> ownership){this.em=em;this.policy=policy;this.ownership=ownership;}
    public Stats clean(ProvisioningScope scope,long now,int budget){
        if(budget<1||budget>policy.cleanupBatch())throw new IllegalArgumentException("Invalid cleanup budget");
        var row=new JpaProvisioningStore(em).lockConnection(scope);
        if(row==null)return new Stats(0,0,0,0,0,0);
        row.checkedAt=now;
        Ownership current=ownership.apply(row);
        int recovery=0;
        if(current==Ownership.MISSING_ORGANIZATION){if(row.orphanedAt==null)row.orphanedAt=now;}
        else {
            row.orphanedAt=null;
            if(current==Ownership.BROKEN_BINDING&&!"DISABLED".equals(row.state)&&!"RECOVERY_REQUIRED".equals(row.state)){
                row.state="RECOVERY_REQUIRED";row.stateChangedAt=now;recovery=1;
            }
        }
        if(row.stateChangedAt==null)row.stateChangedAt=now;
        long cutoff=now-policy.retentionSeconds();
        int credentials=0,resources=0,parent=0,initialized=0;
        // Unknown historic revocation times start their own conservative grace period. Selection is
        // initialized rows consume the same work budget as deletions, including across connections.
        var unknown=scoped(scope,"select c from ProvisioningCredentialEntity c where c.realmId=:realm and c.connectionId=:connection and c.revoked=true and c.revokedAt is null order by c.id",ProvisioningCredentialEntity.class)
            .setLockMode(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE).setMaxResults(budget).getResultList();
        for(var c:unknown){
            em.refresh(c,jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
            if(c.revoked&&c.revokedAt==null){c.revokedAt=now;initialized++;}
        }
        int remaining=budget-initialized;
        if(remaining>0){credentials+=deleteCredentials(scope,cutoff,remaining,false);remaining=budget-initialized-credentials;}
        if(remaining>0){credentials+=deleteCredentials(scope,cutoff,remaining,true);remaining=budget-initialized-credentials;}
        boolean eligible=(current==Ownership.MISSING_ORGANIZATION&&row.orphanedAt<=cutoff)
            ||(current!=Ownership.MISSING_ORGANIZATION&&("DRAFT".equals(row.state)||"DISABLED".equals(row.state))&&row.stateChangedAt<=cutoff);

        if(eligible&&remaining>0){
            var children=scoped(scope,"select r from ProvisionedResourceEntity r where r.realmId=:realm and r.connectionId=:connection order by r.id",ProvisionedResourceEntity.class)
                .setLockMode(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE).setMaxResults(remaining).getResultList();
            for(var child:children){em.remove(child);resources++;}
            remaining-=resources;em.flush();
            if(remaining>0&&!hasChildren(scope,"ProvisionedResourceEntity")&&!hasChildren(scope,"ProvisioningCredentialEntity")){em.remove(row);parent=1;}
        }
        em.flush();return new Stats(1,credentials,resources,parent,recovery,initialized);
    }
    private int deleteCredentials(ProvisioningScope scope,long cutoff,int max,boolean revoked){
        String time=revoked?"revokedAt":"expiresAt";
        var rows=scoped(scope,"select c from ProvisioningCredentialEntity c where c.realmId=:realm and c.connectionId=:connection and c.revoked=:revoked and c."+time+"<=:cutoff order by c."+time+",c.id",ProvisioningCredentialEntity.class)
            .setParameter("revoked",revoked).setParameter("cutoff",cutoff).setLockMode(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE).setMaxResults(max).getResultList();
        int removed=0;
        for(var c:rows){
            em.refresh(c,jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
            if(c.revoked==revoked&&(revoked?c.revokedAt!=null&&c.revokedAt<=cutoff:c.expiresAt<=cutoff)){em.remove(c);removed++;}
        }
        return removed;
    }
    private boolean hasChildren(ProvisioningScope scope,String entity){
        return !scoped(scope,"select r.id from "+entity+" r where r.realmId=:realm and r.connectionId=:connection",String.class)
            .setLockMode(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE).setMaxResults(1).getResultList().isEmpty();
    }
    private <T> jakarta.persistence.TypedQuery<T> scoped(ProvisioningScope scope,String query,Class<T> type){
        return em.createQuery(query,type).setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId());
    }
}
