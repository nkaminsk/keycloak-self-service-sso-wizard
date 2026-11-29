package us.illimite.keycloak.idpsetup.repositories.integrations;

import java.util.List;
import jakarta.persistence.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.db.RealmNotificationEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;

/** Current realm notification records and their native realm/control/target locks share the caller's transaction. */
public final class RealmNotificationRepository {
    private final EntityManager em;
    public RealmNotificationRepository(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager());
    }
    public RealmNotificationRepository(EntityManager em) { this.em = java.util.Objects.requireNonNull(em); }

    public void lockRealm(String realm) {
        if (realm == null || realm.isBlank()) throw new IllegalArgumentException("Realm required");
        if (em.createQuery("select r.id from RealmEntity r where r.id=:realm", String.class).setParameter("realm", realm)
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList().size() != 1)
            throw new IllegalArgumentException("Realm unavailable");
    }
    public RealmNotificationEntity control(String realm) {
        var rows = em.createQuery("select n from RealmNotificationEntity n where n.realmId=:realm", RealmNotificationEntity.class)
                .setParameter("realm", realm).setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList();
        if (rows.isEmpty()) return null;
        var row = rows.get(0); em.refresh(row, LockModeType.PESSIMISTIC_WRITE); return row;
    }
    public WebhookTargetEntity target(String realm, RealmNotificationEntity control) {
        if (control == null || control.targetId == null) return null;
        var row = em.find(WebhookTargetEntity.class, control.targetId, LockModeType.PESSIMISTIC_WRITE);
        if (row != null) em.refresh(row, LockModeType.PESSIMISTIC_WRITE);
        if (row == null || !realm.equals(row.realmId) || row.organizationId != null)
            throw new IllegalStateException("Notification scope integrity failure");
        return row;
    }
    public List<String> retainedTargets(String realm, int max) {
        // Scalar locking reads observe freshly committed rows under MySQL REPEATABLE READ too.
        return em.createQuery("select t.id from WebhookTargetEntity t where t.realmId=:realm and t.organizationId is null", String.class)
                .setParameter("realm", realm).setLockMode(LockModeType.PESSIMISTIC_WRITE).setMaxResults(max).getResultList();
    }
    public void insert(RealmNotificationEntity control) { em.persist(control); }
    public void insert(WebhookTargetEntity target) { em.persist(target); }
}
