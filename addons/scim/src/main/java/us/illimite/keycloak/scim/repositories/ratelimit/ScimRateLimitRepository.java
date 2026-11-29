package us.illimite.keycloak.scim.repositories.ratelimit;

import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import jakarta.persistence.LockModeType;
import jakarta.persistence.EntityManager;

import us.illimite.keycloak.scim.models.db.ScimRateLimitEntity;

/** Persistent, row-locked fixed-window buckets. */
public final class ScimRateLimitRepository {
    private ScimRateLimitRepository() {}

    public static boolean increment(KeycloakSession session, String key, int windowStart, int limit) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        ScimRateLimitEntity bucket = em.find(ScimRateLimitEntity.class, key, LockModeType.PESSIMISTIC_WRITE);
        if (bucket == null) {
            bucket = new ScimRateLimitEntity();
            bucket.setBucketKey(key);
            bucket.setWindowStart(windowStart);
            bucket.setRequestCount(1);
            em.persist(bucket);
            return true;
        }
        if (bucket.getRequestCount() >= limit) return false;
        bucket.setRequestCount(bucket.getRequestCount() + 1);
        return true;
    }

    public static int cleanup(KeycloakSession session, int beforeWindow, int max) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        var ids = em.createQuery("select r.bucketKey from ScimRateLimitEntity r "
                + "where r.windowStart < :cutoff order by r.windowStart", String.class)
                .setParameter("cutoff", beforeWindow).setMaxResults(Math.min(500, max)).getResultList();
        return ids.isEmpty() ? 0 : em.createQuery("delete from ScimRateLimitEntity r where r.bucketKey in :ids")
                .setParameter("ids", ids).executeUpdate();
    }
}
