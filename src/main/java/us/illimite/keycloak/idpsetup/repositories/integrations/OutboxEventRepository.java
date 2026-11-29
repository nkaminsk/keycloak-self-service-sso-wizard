package us.illimite.keycloak.idpsetup.repositories.integrations;

import java.util.Objects;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.KeycloakModelUtils;

import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.RealmNotificationEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;

/** Appends bounded fanout in the lifecycle mutation's transaction; capacity failure marks that transaction. */
public final class OutboxEventRepository {
    private final EntityManager em;
    private final Runnable rollbackOnly;
    public OutboxEventRepository(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager(),
                () -> session.getTransactionManager().setRollbackOnly());
    }
    public OutboxEventRepository(EntityManager em) { this(em, () -> em.getTransaction().setRollbackOnly()); }
    private OutboxEventRepository(EntityManager em, Runnable rollbackOnly) {
        this.em = Objects.requireNonNull(em); this.rollbackOnly = rollbackOnly;
    }

    public void append(IntegrationEventEntity row, int enabledTargetLimit) {
        var targets = em.createQuery("select t.id from WebhookTargetEntity t where t.realmId=:realm and t.organizationId is null and t.enabled=true", String.class)
                .setParameter("realm", row.realmId).setLockMode(LockModeType.PESSIMISTIC_WRITE)
                .setMaxResults(enabledTargetLimit + 1).getResultList();
        if (targets.size() > enabledTargetLimit) {
            rollbackOnly.run();
            throw new IllegalStateException("Enabled webhook destination limit exceeded; lifecycle transaction rolled back");
        }
        em.persist(row);
        for (String webhookId : targets) {
            var delivery = new WebhookDeliveryEntity();
            delivery.id = KeycloakModelUtils.generateId(); delivery.eventId = row.id; delivery.webhookId = webhookId;
            delivery.realmId = row.realmId; delivery.organizationId = row.organizationId; delivery.state = "PENDING";
            delivery.nextAttemptAt = row.occurredAt; em.persist(delivery);
        }
    }

    /** Realm removal runs in the same native transaction, with deliveries deleted before their events. */
    public void removeByRealm(String realmId) {
        if (realmId == null || realmId.isBlank()) throw new IllegalArgumentException("Realm required");
        em.createQuery("delete from WebhookDeliveryEntity d where d.realmId=:realm").setParameter("realm", realmId).executeUpdate();
        em.createQuery("delete from IntegrationEventEntity e where e.realmId=:realm").setParameter("realm", realmId).executeUpdate();
        em.createQuery("delete from WebhookTargetEntity t where t.realmId=:realm").setParameter("realm", realmId).executeUpdate();
        em.createQuery("delete from RealmNotificationEntity n where n.realmId=:realm").setParameter("realm", realmId).executeUpdate();
    }
}
