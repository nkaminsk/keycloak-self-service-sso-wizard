package us.illimite.keycloak.scim.jobs;

import java.time.Instant;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.timer.ScheduledTask;

import us.illimite.keycloak.scim.config.ProvisioningPolicy;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningCleanup;

/** Independent bounded transactions prevent one large graph from monopolizing maintenance. */
public final class ProvisioningCleanupTask implements ScheduledTask {
    private final ProvisioningPolicy policy;
    public ProvisioningCleanupTask(ProvisioningPolicy policy){this.policy=java.util.Objects.requireNonNull(policy);}
    @Override public void run(KeycloakSession session){
        var factory=session.getKeycloakSessionFactory();
        KeycloakModelUtils.suspendJtaTransaction(factory,()->{
            long now=Instant.now().getEpochSecond();
            var scopes=KeycloakModelUtils.runJobInTransactionWithResult(factory,s -> ProvisioningCleanup.candidates(s, now, policy.cleanupBatch()));
            var total=new ProvisioningCleanup.Stats(0,0,0,0,0,0);
            for(var scope:scopes){
                int remaining=policy.cleanupBatch()-total.metadataWork();if(remaining==0)break;
                var stats=KeycloakModelUtils.runJobInTransactionWithResult(factory,
                        s -> ProvisioningCleanup.clean(s, policy, scope, now, remaining));
                total=total.plus(stats);
            }
        });
    }

}
