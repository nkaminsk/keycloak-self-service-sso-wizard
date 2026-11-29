/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.keycloak.common.util.Base64Url;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.repositories.limits.SetupRateLimitRepository;

/** Cluster-safe fixed-window limiter using independently committed HMAC-keyed database buckets. */
public final class SetupRateLimiter {
    public static final int WINDOW_SECONDS = 60;

    @FunctionalInterface
    interface Store { boolean increment(String bucketKey, int windowStart, int limit); }

    private final Store store;
    private final byte[] hmacKey;
    private final String category;
    private final int limit;
    private final String remoteAddress;

    SetupRateLimiter(Store store, byte[] hmacKey, String category, int limit, String remoteAddress) {
        this.store = store;
        this.hmacKey = hmacKey.clone();
        this.category = category;
        this.limit = limit;
        this.remoteAddress = normalize(remoteAddress);
    }

    public SetupRateLimiter(KeycloakSession session, String category, int limit) {
        this(new SetupRateLimitRepository(session)::increment,
                DeploymentPolicy.fromEnvironment().rateLimitHmacKey(), category, limit, remoteAddress(session));
    }

    public boolean tryAcquire(String realmId, int now) {
        return tryAcquire(realmId, now, false);
    }

    /** A session category already identifies its invitation; changing source IP must not reset its allowance. */
    public boolean tryAcquireForSession(String realmId, int now) {
        return tryAcquire(realmId, now, true);
    }

    private boolean tryAcquire(String realmId, int now, boolean forSession) {
        if (realmId == null) return false;
        int windowStart = now - Math.floorMod(now, WINDOW_SECONDS);
        // Preserve existing address buckets, and domain-separate setup-session buckets without an address.
        String bucket = hmac(forSession
                ? "setup-session\0" + realmId + "\0" + category + "\0" + windowStart
                : realmId + "\0" + category + "\0" + remoteAddress + "\0" + windowStart);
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

    public static int cleanup(KeycloakSession session, int beforeWindow, int max) {
        return new SetupRateLimitRepository(session).cleanup(beforeWindow, max);
    }
}
