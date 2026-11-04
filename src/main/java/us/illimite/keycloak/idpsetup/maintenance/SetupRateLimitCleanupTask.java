/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.maintenance;

import java.util.function.IntSupplier;

import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.timer.ScheduledTask;

import us.illimite.keycloak.idpsetup.security.SetupRateLimiter;

/** Frequently removes expired abuse-control buckets without coupling them to slower link retention work. */
public final class SetupRateLimitCleanupTask implements ScheduledTask {
    private static final int BATCH_SIZE = 500;

    @FunctionalInterface
    interface Cleanup {
        int remove(KeycloakSession session, int beforeWindow, int max);
    }

    private final IntSupplier currentTime;
    private final Cleanup cleanup;

    public SetupRateLimitCleanupTask() {
        this(Time::currentTime, SetupRateLimiter::cleanup);
    }

    SetupRateLimitCleanupTask(IntSupplier currentTime, Cleanup cleanup) {
        this.currentTime = currentTime;
        this.cleanup = cleanup;
    }

    @Override
    public void run(KeycloakSession session) {
        int now = currentTime.getAsInt();
        int currentWindow = now - Math.floorMod(now, SetupRateLimiter.WINDOW_SECONDS);
        cleanup.remove(session, currentWindow - SetupRateLimiter.WINDOW_SECONDS, BATCH_SIZE);
    }
}
