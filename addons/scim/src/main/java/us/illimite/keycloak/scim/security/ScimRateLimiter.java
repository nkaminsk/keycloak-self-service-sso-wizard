/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.scim.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import org.keycloak.common.util.Base64Url;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.KeycloakModelUtils;

/** Cluster-safe fixed-window limiter using independently committed HMAC-keyed database buckets. */
public final class ScimRateLimiter {
    public static final int WINDOW_SECONDS = 60;

    @FunctionalInterface
    interface Store { boolean increment(String bucketKey, int windowStart, int limit); }

    private final Store store;
    private final byte[] hmacKey;
    private final String category;
    private final int limit;
    private final String remoteAddress;

    ScimRateLimiter(Store store, byte[] hmacKey, String category, int limit, String remoteAddress) {
        this.store = store;
        this.hmacKey = hmacKey.clone();
        this.category = category;
        this.limit = limit;
        this.remoteAddress = normalize(remoteAddress);
    }

    public ScimRateLimiter(KeycloakSession session, String category, int limit) {
        this(independentStore(session),
                ScimDeploymentPolicy.fromEnvironment().rateLimitHmacKey(), category, limit, remoteAddress(session));
    }

    private static Store independentStore(KeycloakSession session) {
        return (bucket, window, max) -> {
            RuntimeException failure = null;
            for (int attempt = 0; attempt < 3; attempt++) {
                try {
                    return KeycloakModelUtils.runJobInTransactionWithResult(
                            session.getKeycloakSessionFactory(),
                            nested -> increment(nested, bucket, window, max));
                } catch (RuntimeException e) {
                    failure = e;
                    Thread.yield();
                }
            }
            throw failure;
        };
    }

    public boolean tryAcquire(String realmId, int now) {
        if (realmId == null) return false;
        int windowStart = now - Math.floorMod(now, WINDOW_SECONDS);
        String bucket = hmac(realmId + "\0" + category + "\0"
                + remoteAddress + "\0" + windowStart);
        return store.increment(bucket, windowStart, limit);
    }

    private static String remoteAddress(KeycloakSession session) {
        if (session.getContext().getConnection() == null) return "unknown";
        return normalize(session.getContext().getConnection().getRemoteAddr());
    }

    private static String normalize(String address) {
        return address == null || address.isBlank() ? "unknown" : address.trim().toLowerCase(Locale.ROOT);
    }

    private String hmac(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
            return Base64Url.encode(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA-256 is unavailable", e);
        }
    }

    private static boolean increment(KeycloakSession session, String key, int windowStart, int limit) {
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
