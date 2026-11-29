package us.illimite.keycloak.idpsetup.jobs;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.IntSupplier;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository.DueLink;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository.DueWork;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService;
import us.illimite.keycloak.idpsetup.services.invitations.IdentityProviderSetupService;

/** Each page is selected before its native mutations. Each realm batch commits independently. */
public final class SetupMaintenance {
    private static final Logger LOG = Logger.getLogger(SetupMaintenance.class);
    private static final int LINK_BATCH = 100;
    private static final int RETENTION_BATCH = 500;
    private final KeycloakSessionFactory factory;

    public SetupMaintenance(KeycloakSessionFactory factory) { this.factory = factory; }

    public enum Decision { RESET, FINALIZE, FAIL }

    public static Decision decide(boolean ownedDraftExists, boolean completionPresent) {
        if (completionPresent) return Decision.FINALIZE;
        return ownedDraftExists ? Decision.RESET : Decision.FAIL;
    }

    /** The timer stays available while a backlog drains. Each job runs at most once concurrently per node. */
    public static Runnable background(Executor executor, Runnable job) {
        var running = new AtomicBoolean();
        return () -> {
            if (!running.compareAndSet(false, true)) return;
            try {
                executor.execute(() -> {
                    try {
                        job.run();
                    } catch (RuntimeException failure) {
                        LOG.warn("Setup maintenance will retry on its next tick", failure);
                    } finally {
                        running.set(false);
                    }
                });
            } catch (RuntimeException rejected) {
                running.set(false);
                LOG.warn("Could not schedule setup maintenance", rejected);
            }
        };
    }

    public void cleanup() {
        int now = Time.currentTime();
        var policy = DeploymentPolicy.fromEnvironment();
        process(DueWork.EXPIRE, now, now);
        process(DueWork.PURGE_EXPIRED, now - policy.expiredRetentionDays() * 86400, now);
        int terminalCutoff = now - policy.terminalRetentionDays() * 86400;
        drain(() -> KeycloakModelUtils.runJobInTransactionWithResult(factory,
                session -> new SetupLinkRepository(session).removeTerminalBefore(terminalCutoff, RETENTION_BATCH)));
        int auditCutoff = now - policy.auditRetentionDays() * 86400;
        drain(() -> KeycloakModelUtils.runJobInTransactionWithResult(factory,
                session -> SetupAuditService.cleanupBefore(session, auditCutoff, RETENTION_BATCH)));
    }

    public void reconcile() {
        int now = Time.currentTime();
        process(DueWork.RECONCILE, now - 600, now);
    }

    static void drain(IntSupplier deleteAndCommit) {
        while (!Thread.currentThread().isInterrupted() && deleteAndCommit.getAsInt() == RETENTION_BATCH) {
            // A full, committed batch is followed immediately by the next transaction.
        }
    }

    private void process(DueWork work, int cutoff, int now) {
        visitDue(after -> KeycloakModelUtils.runJobInTransactionWithResult(factory,
                session -> new SetupLinkRepository(session).dueLinks(work, cutoff, after, LINK_BATCH)),
                (realmId, batch) -> KeycloakModelUtils.runJobInTransaction(factory, session -> {
                    var realm = session.realms().getRealm(realmId);
                    if (realm == null) return;
                    session.getContext().setRealm(realm);
                    var lifecycle = new IdentityProviderSetupService(session);
                    for (DueLink link : batch) lifecycle.maintainDueLink(work, link.id(), cutoff, now);
                }));
    }

    static void visitDue(Function<DueLink, List<DueLink>> select, BiConsumer<String, List<DueLink>> commitRealm) {
        DueLink after = null;
        while (!Thread.currentThread().isInterrupted()) {
            List<DueLink> page = select.apply(after);
            if (page.isEmpty()) return;
            var byRealm = page.stream().collect(Collectors.groupingBy(DueLink::realmId, LinkedHashMap::new, Collectors.toList()));
            byRealm.forEach((realmId, batch) -> commitBatch(commitRealm, realmId, batch));
            if (page.size() < LINK_BATCH) return;
            after = page.get(page.size() - 1);
        }
    }

    private static void commitBatch(BiConsumer<String, List<DueLink>> commitRealm, String realmId, List<DueLink> batch) {
        try {
            commitRealm.accept(realmId, batch);
        } catch (RuntimeException failure) {
            LOG.warnf(failure, "Maintenance batch failed for realm %s", realmId);
            // Retry siblings independently after rollback so one bad row cannot starve the others.
            if (batch.size() == 1) return;
            for (DueLink link : batch) {
                try {
                    commitRealm.accept(realmId, List.of(link));
                } catch (RuntimeException isolated) {
                    LOG.warnf(isolated, "Setup link %s will be retried on the next sweep", link.id());
                }
            }
        }
    }
}
