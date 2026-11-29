/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.providers.events;

import java.time.Duration;

import org.keycloak.Config.Scope;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.timer.TimerProvider;

import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;
import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.config.WebhookConfiguration;
import us.illimite.keycloak.idpsetup.jobs.SetupMaintenance;
import us.illimite.keycloak.idpsetup.jobs.SetupRateLimitCleanupTask;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService;

/**
 * Houses the background-maintenance concerns for self-service setup links, registered once at boot in
 * {@link #postInit}:
 * <ul>
 *   <li><b>Realm deletion cleanup</b> - the {@code IDENTITY_PROVIDER_SETUP_LINK} table is contributed by this
 *   extension and has no foreign key to the realm, so its rows are not cascaded when a realm is removed. A
 *   {@link RealmModel.RealmRemovedEvent} listener deletes them.</li>
 *   <li><b>Expired-draft cleanup</b> - a scheduled task expires abandoned links and removes their hidden draft
 *   providers (see {@link SetupMaintenance}).</li>
 *   <li><b>Abuse-control cleanup</b> - a frequent bounded task removes expired rate-limit buckets.</li>
 * </ul>
 * This is registered as an {@code EventListenerProviderFactory} purely to get the global {@code postInit} hook;
 * it does not handle login/admin events, so {@link #create} returns a no-op provider.
 */
public class IdpSetupMaintenanceListenerFactory implements EventListenerProviderFactory {

    public static final String ID = "idp-setup-maintenance";
    private final OutboxPolicy outboxPolicy = OutboxConfiguration.fromEnvironment();
    private us.illimite.keycloak.idpsetup.jobs.OutboxWorkers outboxWorkers;
    private java.util.concurrent.ExecutorService webhookRequests;
    public OutboxPolicy outboxPolicy() { return outboxPolicy; }

    private static final long CLEANUP_INTERVAL_MILLIS = Duration.ofMinutes(5).toMillis();
    private static final long RECONCILIATION_INTERVAL_MILLIS = Duration.ofMinutes(5).toMillis();
    private static final long RATE_LIMIT_CLEANUP_INTERVAL_MILLIS = Duration.ofMinutes(1).toMillis();

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return NoopEventListener.INSTANCE;
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        DeploymentPolicy.fromEnvironment().rateLimitHmacKey();
        factory.register(event -> {
            if (event instanceof RealmModel.RealmRemovedEvent removed) {
                us.illimite.keycloak.idpsetup.repositories.realms.SetupRealmCleanup.remove(
                        removed.getKeycloakSession(), removed.getRealm().getId());
                new SetupLinkRepository(removed.getKeycloakSession()).removeByRealm(removed.getRealm().getId());
                SetupAuditService.removeByRealm(removed.getKeycloakSession(), removed.getRealm().getId());
            }
        });

        try (KeycloakSession session = factory.create()) {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            var maintenance = new SetupMaintenance(factory);
            var workers = session.getProvider(org.keycloak.executors.ExecutorsProvider.class).getExecutor("idp-setup-maintenance");
            timer.schedule(SetupMaintenance.background(workers, maintenance::cleanup),
                    CLEANUP_INTERVAL_MILLIS, "idp-setup-link-cleanup");
            timer.schedule(SetupMaintenance.background(workers, maintenance::reconcile),
                    RECONCILIATION_INTERVAL_MILLIS, "idp-setup-activation-reconciliation");
            timer.scheduleTask(new SetupRateLimitCleanupTask(), RATE_LIMIT_CLEANUP_INTERVAL_MILLIS,
                    "idp-setup-rate-limit-cleanup");
            timer.scheduleTask(new us.illimite.keycloak.idpsetup.jobs.OutboxCleanupTask(outboxPolicy),
                    Duration.ofSeconds(outboxPolicy.cleanupIntervalSeconds()).toMillis(), "idp-setup-outbox-cleanup");
            if (WebhookConfiguration.hasEncryptionKeySetting()) {
                try {
                    var secrets = us.illimite.keycloak.idpsetup.security.WebhookSecrets.fromEnvironment();
                    boolean development = DeploymentPolicy.fromEnvironment().developmentMode();
                    var origins = WebhookConfiguration.approvedOrigins(development);
                    if (!origins.isEmpty()) {
                        webhookRequests = new java.util.concurrent.ThreadPoolExecutor(outboxPolicy.workers(),outboxPolicy.workers(),
                                30,java.util.concurrent.TimeUnit.SECONDS,new java.util.concurrent.SynchronousQueue<>(),work->{
                                    var thread=new Thread(work,"idp-setup-webhook-request");thread.setDaemon(true);return thread;
                                });
                        // Copy only the TLS socket factory. No native session survives into a network call.
                        var tls = java.util.Objects.requireNonNull(session.getProvider(org.keycloak.truststore.TruststoreProvider.class),
                                "Keycloak truststore provider required").getSSLSocketFactory();
                        var transport = new us.illimite.keycloak.idpsetup.clients.webhooks.PinnedWebhookTransport(
                                new us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy(),tls,webhookRequests);
                        var dispatcher = new us.illimite.keycloak.idpsetup.services.integrations.OutboxDispatcher(
                                new us.illimite.keycloak.idpsetup.repositories.integrations.OutboxStore(factory,outboxPolicy),secrets,origins,development,transport::post);
                        outboxWorkers = new us.illimite.keycloak.idpsetup.jobs.OutboxWorkers(outboxPolicy,dispatcher::dispatchOne);
                        timer.scheduleTask(new us.illimite.keycloak.idpsetup.jobs.OutboxMaintenanceTask(outboxWorkers),
                                Duration.ofSeconds(outboxPolicy.dispatchIntervalSeconds()).toMillis(), "idp-setup-webhook-outbox");
                    }
                } catch (IllegalArgumentException | IllegalStateException unavailable) {
                    close();
                    org.jboss.logging.Logger.getLogger(getClass()).warn("Webhooks are unavailable: check their deployment key and approved origins");
                }
            }
        }
    }

    @Override
    public void init(Scope config) {
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public void close() {
        if (outboxWorkers != null) outboxWorkers.close();
        if (webhookRequests != null) {
            webhookRequests.shutdownNow();
            try { webhookRequests.awaitTermination(2,java.util.concurrent.TimeUnit.SECONDS); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        }
    }

    /** No-op listener: this factory exists only for its {@code postInit} registrations. */
    private static final class NoopEventListener implements EventListenerProvider {

        static final NoopEventListener INSTANCE = new NoopEventListener();

        @Override
        public void onEvent(Event event) {
        }

        @Override
        public void onEvent(AdminEvent event, boolean includeRepresentation) {
        }

        @Override
        public void close() {
        }
    }
}
