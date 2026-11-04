/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.maintenance;

import static org.junit.Assert.assertEquals;

import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

public class SetupRateLimitCleanupTaskTest {
    @Test
    public void cleanupUsesBoundedBatchAndKeepsTwoRecentWindows() {
        AtomicInteger cutoff = new AtomicInteger();
        AtomicInteger batch = new AtomicInteger();
        SetupRateLimitCleanupTask task = new SetupRateLimitCleanupTask(() -> 1_000,
                (session, beforeWindow, max) -> {
                    cutoff.set(beforeWindow);
                    batch.set(max);
                    return 0;
                });

        task.run(null);

        assertEquals(900, cutoff.get());
        assertEquals(500, batch.get());
    }
}
