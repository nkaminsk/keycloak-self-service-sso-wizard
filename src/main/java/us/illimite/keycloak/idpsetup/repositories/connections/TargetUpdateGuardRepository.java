package us.illimite.keycloak.idpsetup.repositories.connections;

import jakarta.persistence.EntityManager;

import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.db.TargetUpdateGuardEntity;

/** Tracks the maintenance revision while the caller holds the native target write lock. */
public final class TargetUpdateGuardRepository {
    private final EntityManager em;

    public TargetUpdateGuardRepository(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager());
    }

    TargetUpdateGuardRepository(EntityManager em) {
        this.em = em;
    }

    public long snapshot(String realmId, String targetId) {
        var row = em.find(TargetUpdateGuardEntity.class, targetId);
        if (row == null) {
            row = new TargetUpdateGuardEntity();
            row.setTargetId(targetId);
            row.setRealmId(realmId);
            row.setRevision(0);
            em.persist(row);
            em.flush();
        } else {
            em.refresh(row);
        }
        if (!realmId.equals(row.getRealmId())) {
            throw new IllegalStateException("Target revision scope mismatch");
        }
        return row.getRevision();
    }

    public boolean advance(String realmId, String targetId, Long expected) {
        if (expected == null || expected < 0 || expected == Long.MAX_VALUE) return false;
        int changed = em.createQuery("update TargetUpdateGuardEntity g set g.revision=g.revision+1 "
                        + "where g.targetId=:target and g.realmId=:realm and g.revision=:expected")
                .setParameter("target", targetId)
                .setParameter("realm", realmId)
                .setParameter("expected", expected)
                .executeUpdate();
        em.flush();
        return changed == 1;
    }
}
