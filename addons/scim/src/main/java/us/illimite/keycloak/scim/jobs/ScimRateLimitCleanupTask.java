/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.scim.jobs;

import java.util.function.IntSupplier;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.timer.ScheduledTask;

import us.illimite.keycloak.scim.repositories.ratelimit.ScimRateLimitRepository;
import us.illimite.keycloak.scim.security.ScimRateLimiter;

/** Frequently removes expired abuse-control buckets without coupling them to slower link retention work. */
public final class ScimRateLimitCleanupTask implements ScheduledTask {
    private static final int BATCH_SIZE = 500;

    @FunctionalInterface
    interface Cleanup {
        int remove(KeycloakSession session, int beforeWindow, int max);
    }

    private final IntSupplier currentTime;
    private final Cleanup cleanup;

    public ScimRateLimitCleanupTask() {
        this(Time::currentTime, ScimRateLimitRepository::cleanup);
    }

    ScimRateLimitCleanupTask(IntSupplier currentTime, Cleanup cleanup) {
        this.currentTime = currentTime;
        this.cleanup = cleanup;
    }

    @Override
    public void run(KeycloakSession session) {
        int now = currentTime.getAsInt();
        int currentWindow = now - Math.floorMod(now, ScimRateLimiter.WINDOW_SECONDS);
        cleanup.remove(session, currentWindow - ScimRateLimiter.WINDOW_SECONDS, BATCH_SIZE);
    }
}
