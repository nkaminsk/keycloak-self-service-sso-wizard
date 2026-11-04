/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.security;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

public class SetupRateLimiterTest {
    @Test
    public void exchangeBucketRejectsRequestAfterLimitAndResetsNextWindow() {
        Map<String, Integer> counts = new HashMap<>();
        SetupRateLimiter limiter = new SetupRateLimiter(
                (key, window, limit) -> counts.merge(key, 1, Integer::sum) <= limit,
                "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8),
                "exchange", 10, " 203.0.113.10 ");
        for (int i = 0; i < 10; i++) assertTrue(limiter.tryAcquire("realm", 100));
        assertFalse(limiter.tryAcquire("realm", 100));
        assertTrue(limiter.tryAcquire("realm", 161));
    }

    @Test
    public void persistedBucketContainsOnlyFixedLengthHmac() {
        String[] persistedKey = new String[1];
        SetupRateLimiter limiter = new SetupRateLimiter((key, window, limit) -> {
            persistedKey[0] = key;
            return true;
        }, "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8),
                "session", 60, "203.0.113.10");

        assertTrue(limiter.tryAcquire("customer-realm", 100));
        assertEquals(43, persistedKey[0].length());
        assertFalse(persistedKey[0].contains("203.0.113.10"));
        assertFalse(persistedKey[0].contains("customer-realm"));
    }
}
