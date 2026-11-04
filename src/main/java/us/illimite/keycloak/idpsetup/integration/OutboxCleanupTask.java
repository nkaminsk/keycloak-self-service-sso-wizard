package us.illimite.keycloak.idpsetup.integration;

import java.time.Instant;
import java.util.Objects;
import org.keycloak.models.KeycloakSession;
import org.keycloak.timer.ScheduledTask;
import org.keycloak.models.utils.KeycloakModelUtils;

/** Always scheduled, including when delivery keys or approved origins are unavailable. */
public final class OutboxCleanupTask implements ScheduledTask {
    private final OutboxPolicy policy;
    public OutboxCleanupTask(OutboxPolicy policy) {this.policy=Objects.requireNonNull(policy);}
    @Override public void run(KeycloakSession session) {
        var factory=session.getKeycloakSessionFactory();
        KeycloakModelUtils.suspendJtaTransaction(factory,()->new OutboxStore(factory,policy).cleanup(Instant.now().getEpochSecond()));
    }
}
