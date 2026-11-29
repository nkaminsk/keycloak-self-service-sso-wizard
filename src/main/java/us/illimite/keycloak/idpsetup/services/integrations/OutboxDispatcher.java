package us.illimite.keycloak.idpsetup.services.integrations;

import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;

import us.illimite.keycloak.idpsetup.errors.NetworkPolicyException;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxStore;
import us.illimite.keycloak.idpsetup.security.WebhookSecrets;

/** Claims and acknowledges in fresh transactions; delivery runs after the claim commits. */
public final class OutboxDispatcher {
    @FunctionalInterface public interface Transport { int post(URI target,String eventId,String json,byte[] key) throws IOException; }
    private final OutboxStore store;
    private final WebhookSecrets secrets;
    private final Set<String> approvedOrigins;
    private final boolean developmentMode;
    private final Transport transport;
    public OutboxDispatcher(OutboxStore store,WebhookSecrets secrets,Set<String> approvedOrigins,
                            boolean developmentMode,Transport transport) {
        this.store=Objects.requireNonNull(store); this.secrets=Objects.requireNonNull(secrets);
        this.approvedOrigins=Set.copyOf(approvedOrigins); this.developmentMode=developmentMode;
        this.transport=Objects.requireNonNull(transport);
    }
    public boolean dispatchOne() { return dispatchOne(Instant.now().getEpochSecond(),true); }
    /** Deterministic scheduler seam for lease/retry tests. */
    public boolean dispatchOne(long now) { return dispatchOne(now,false); }
    private boolean dispatchOne(long now,boolean realClock) {
        OutboxStore.Lease lease=store.claim("webhook-dispatcher",now,30);
        if(lease==null) return false;
        Integer status=null;
        try {
            OutboxStore.Delivery delivery=store.load(lease);
            if(delivery==null) { store.fail(lease,realClock?Instant.now().getEpochSecond():now,null); return true; }
            URI target=WebhookTargets.requireApproved(delivery.target(),approvedOrigins,developmentMode);
            if(!WebhookTargets.origin(target).equals(delivery.approvedOrigin())) throw new IllegalArgumentException("Origin changed");
            byte[] secret=secrets.decryptRealm(delivery.realmId(),delivery.webhookId(),delivery.keyCiphertext());
            try { status=transport.post(target,delivery.event().id(),delivery.event().json(),secret); }
            finally { java.util.Arrays.fill(secret,(byte)0); }
            long completedAt=realClock?Instant.now().getEpochSecond():now;
            if(status>=200&&status<300) store.ack(lease,completedAt);
            else store.fail(lease,completedAt,status);
        } catch(IOException|IllegalArgumentException|NetworkPolicyException error) {
            store.fail(lease,realClock?Instant.now().getEpochSecond():now,status);
        }
        return true;
    }
}
