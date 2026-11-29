package us.illimite.keycloak.idpsetup.repositories.audit;

import jakarta.persistence.EntityManager;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity;

/** Audit persistence joins the caller's native transaction, including retention and realm deletion. */
public final class SetupAuditRepository {
    private final EntityManager em;

    public SetupAuditRepository(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager());
    }
    SetupAuditRepository(EntityManager em) { this.em = em; }

    public void persist(SetupAuditEventEntity event) { em.persist(event); }

    public int cleanupBefore(int cutoff, int max) {
        var ids = em.createQuery("select a.id from SetupAuditEventEntity a "
                + "where a.createdAt < :cutoff order by a.createdAt", String.class)
                .setParameter("cutoff", cutoff).setMaxResults(Math.min(500, max)).getResultList();
        return ids.isEmpty() ? 0 : em.createQuery("delete from SetupAuditEventEntity a where a.id in :ids")
                .setParameter("ids", ids).executeUpdate();
    }

    public void removeByRealm(String realmId) {
        em.createQuery("delete from SetupAuditEventEntity a where a.realmId = :realmId")
                .setParameter("realmId", realmId).executeUpdate();
    }
}
