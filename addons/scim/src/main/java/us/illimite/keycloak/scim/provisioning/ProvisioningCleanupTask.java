package us.illimite.keycloak.scim.provisioning;

import java.time.Instant;
import java.util.List;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.timer.ScheduledTask;

/** Independent bounded transactions prevent one large graph from monopolizing maintenance. */
public final class ProvisioningCleanupTask implements ScheduledTask {
    private final ProvisioningPolicy policy;
    public ProvisioningCleanupTask(ProvisioningPolicy policy){this.policy=java.util.Objects.requireNonNull(policy);}
    @Override public void run(KeycloakSession session){
        var factory=session.getKeycloakSessionFactory();
        KeycloakModelUtils.suspendJtaTransaction(factory,()->{
            long now=Instant.now().getEpochSecond();
            var scopes=KeycloakModelUtils.runJobInTransactionWithResult(factory,s->candidates(s.getProvider(JpaConnectionProvider.class).getEntityManager(),now,policy.cleanupBatch()));
            var total=new ProvisioningCleanup.Stats(0,0,0,0,0,0);
            for(var scope:scopes){
                int remaining=policy.cleanupBatch()-total.metadataWork();if(remaining==0)break;
                var stats=KeycloakModelUtils.runJobInTransactionWithResult(factory,s->{
                    var em=s.getProvider(JpaConnectionProvider.class).getEntityManager();
                     ProvisioningOwnership.lockProviderForConnection(em, scope);
                    boolean organization=ProvisioningOwnership.lockOrganization(em,scope);
                    return new ProvisioningCleanup(em,policy,row->!organization?ProvisioningCleanup.Ownership.MISSING_ORGANIZATION:
                        ProvisioningOwnership.bindingPresent(em,row)?ProvisioningCleanup.Ownership.PRESENT:ProvisioningCleanup.Ownership.BROKEN_BINDING).clean(scope,now,remaining);
                });total=total.plus(stats);
            }
        });
    }
    public static List<ProvisioningScope> candidates(jakarta.persistence.EntityManager em,long now,int max){
        if(max<1||max>1000)throw new IllegalArgumentException("Invalid cleanup bound");
        return em.createQuery("select c from ProvisioningConnectionEntity c where c.checkedAt<:now order by c.checkedAt,c.id",ProvisioningConnectionEntity.class)
            .setParameter("now",now).setMaxResults(max).getResultList().stream()
            .map(ProvisioningScope::of).toList();
    }
}
