package us.illimite.keycloak.idpsetup.integration;

import java.util.Objects;
import org.keycloak.models.KeycloakSession;
import org.keycloak.timer.ScheduledTask;

/** The shared Keycloak timer only submits; worker threads own claim, transport and completion. */
public final class OutboxMaintenanceTask implements ScheduledTask {
    private final OutboxWorkers workers;
    public OutboxMaintenanceTask(OutboxWorkers workers) {this.workers=Objects.requireNonNull(workers);}
    @Override public void run(KeycloakSession session) {workers.submit();}
}
