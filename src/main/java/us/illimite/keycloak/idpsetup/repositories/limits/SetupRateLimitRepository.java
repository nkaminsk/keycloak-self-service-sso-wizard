package us.illimite.keycloak.idpsetup.repositories.limits;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.KeycloakModelUtils;

import us.illimite.keycloak.idpsetup.models.db.SetupRateLimitEntity;

/** Owns independently committed bucket admissions and their native database locks. */
public final class SetupRateLimitRepository {
    private final KeycloakSession session;
    public SetupRateLimitRepository(KeycloakSession session) { this.session = session; }

    public boolean increment(String key, int windowStart, int limit) {
        RuntimeException failure = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                return KeycloakModelUtils.runJobInTransactionWithResult(session.getKeycloakSessionFactory(),
                        fresh -> increment(entityManager(fresh), key, windowStart, limit));
            } catch (RuntimeException e) {
                failure = e;
                Thread.yield();
            }
        }
        throw failure;
    }

    static boolean increment(EntityManager em, String key, int windowStart, int limit) {
        SetupRateLimitEntity bucket = em.find(SetupRateLimitEntity.class, key, LockModeType.PESSIMISTIC_WRITE);
        if (bucket == null) {
            bucket = new SetupRateLimitEntity();
            bucket.setBucketKey(key); bucket.setWindowStart(windowStart); bucket.setRequestCount(1);
            em.persist(bucket);
            return true;
        }
        if (bucket.getRequestCount() >= limit) return false;
        bucket.setRequestCount(bucket.getRequestCount() + 1);
        return true;
    }

    public int cleanup(int beforeWindow, int max) { return cleanup(entityManager(session), beforeWindow, max); }

    static int cleanup(EntityManager em, int beforeWindow, int max) {
        var ids = em.createQuery("select r.bucketKey from SetupRateLimitEntity r "
                + "where r.windowStart < :cutoff order by r.windowStart", String.class)
                .setParameter("cutoff", beforeWindow).setMaxResults(Math.min(500, max)).getResultList();
        return ids.isEmpty() ? 0 : em.createQuery("delete from SetupRateLimitEntity r where r.bucketKey in :ids")
                .setParameter("ids", ids).executeUpdate();
    }
    private static EntityManager entityManager(KeycloakSession session) {
        return session.getProvider(JpaConnectionProvider.class).getEntityManager();
    }
}
