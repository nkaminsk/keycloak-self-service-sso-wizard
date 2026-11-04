/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.network;

import java.io.IOException;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Concurrency budget for customer-controlled outbound calls. Every call holds one permit from a JVM-wide pool and one
 * from its partition (a single connection or invitation). Each partition is capped within the finite shared budget;
 * several busy partitions can still exhaust that budget. Callers wait briefly for capacity before failing.
 */
public final class OutboundBulkhead {
    public static final String MAX_CONCURRENCY = "KC_IDP_SETUP_OUTBOUND_MAX_CONCURRENCY";
    public static final String MAX_PER_CONNECTION = "KC_IDP_SETUP_OUTBOUND_MAX_PER_CONNECTION";
    public static final String ACQUIRE_WAIT_MILLIS = "KC_IDP_SETUP_OUTBOUND_ACQUIRE_WAIT_MILLIS";
    static final int DEFAULT_MAX_CONCURRENCY = 64;
    static final int DEFAULT_MAX_PER_CONNECTION = 4;
    static final long DEFAULT_ACQUIRE_WAIT_MILLIS = 1_000;

    private static final OutboundBulkhead SHARED = fromEnvironment();

    private final Semaphore global;
    private final int perPartition;
    private final long waitNanos;
    private final ConcurrentHashMap<String, Partition> partitions = new ConcurrentHashMap<>();

    public OutboundBulkhead(int globalLimit, int perPartition, long waitMillis) {
        if (globalLimit < 1 || perPartition < 1 || perPartition > globalLimit || waitMillis < 0) {
            throw new IllegalArgumentException("Invalid outbound concurrency limits");
        }
        this.global = new Semaphore(globalLimit, true);
        this.perPartition = perPartition;
        this.waitNanos = TimeUnit.MILLISECONDS.toNanos(waitMillis);
    }

    /** The process-wide budget shared by setup-managed OIDC backchannels and metadata imports. */
    public static OutboundBulkhead shared() {
        return SHARED;
    }

    static OutboundBulkhead fromEnvironment() {
        int globalLimit = bounded(System.getenv(MAX_CONCURRENCY), DEFAULT_MAX_CONCURRENCY, 1, 1_024);
        int perConnection = bounded(System.getenv(MAX_PER_CONNECTION), DEFAULT_MAX_PER_CONNECTION, 1, globalLimit);
        long wait = bounded(System.getenv(ACQUIRE_WAIT_MILLIS), (int) DEFAULT_ACQUIRE_WAIT_MILLIS, 0, 10_000);
        return new OutboundBulkhead(globalLimit, perConnection, wait);
    }

    public Permit acquire(String partitionKey) throws BusyException {
        return acquire(partitionKey, System.nanoTime() + waitNanos);
    }

    /** Waits no longer than the configured acquisition wait or the request's absolute nanoTime deadline. */
    public Permit acquire(String partitionKey, long deadlineNanos) throws BusyException {
        String key = Objects.requireNonNull(partitionKey, "partitionKey");
        long deadline = System.nanoTime() + Math.min(waitNanos, remaining(deadlineNanos));
        Partition partition = partitions.compute(key, (ignored, existing) -> {
            Partition joined = existing == null ? new Partition(perPartition) : existing;
            joined.users++;
            return joined;
        });
        boolean partitionHeld = false;
        boolean acquired = false;
        try {
            partitionHeld = partition.permits.tryAcquire(remaining(deadline), TimeUnit.NANOSECONDS);
            if (!partitionHeld) throw new BusyException();
            if (!global.tryAcquire(remaining(deadline), TimeUnit.NANOSECONDS)) throw new BusyException();
            acquired = true;
            return new Permit(this, key, partition);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new BusyException();
        } finally {
            if (!acquired) {
                if (partitionHeld) partition.permits.release();
                leave(key, partition);
            }
        }
    }

    int activePartitions() {
        return partitions.size();
    }

    private void leave(String key, Partition partition) {
        partitions.computeIfPresent(key, (ignored, existing) ->
                existing == partition && --existing.users == 0 ? null : existing);
    }

    private static long remaining(long deadline) {
        return Math.max(0, deadline - System.nanoTime());
    }

    private static int bounded(String value, int fallback, int min, int max) {
        int parsed = fallback;
        if (value != null && !value.isBlank()) {
            try { parsed = Integer.parseInt(value.trim()); } catch (NumberFormatException ignored) { parsed = fallback; }
        }
        return Math.max(min, Math.min(max, parsed));
    }

    private static final class Partition {
        final Semaphore permits;
        int users;

        Partition(int limit) {
            permits = new Semaphore(limit, true);
        }
    }

    /** Held for the full lifetime of one outbound request; closing more than once releases only once. */
    public static final class Permit implements AutoCloseable {
        private final OutboundBulkhead owner;
        private final String key;
        private final Partition partition;
        private final AtomicBoolean closed = new AtomicBoolean();

        private Permit(OutboundBulkhead owner, String key, Partition partition) {
            this.owner = owner; this.key = key; this.partition = partition;
        }

        /**
         * Transfers this permit to one task. Cancellation releases a task that has not started; once run begins,
         * only the worker releases the permit, after the action actually ends even if it ignores interruption.
         */
        public <T> FutureTask<T> task(Callable<T> action) {
            return new FutureTask<>(action) {
                private final AtomicBoolean claimed = new AtomicBoolean();

                @Override public void run() {
                    if (!claimed.compareAndSet(false, true)) return;
                    try { super.run(); }
                    finally { Permit.this.close(); }
                }

                @Override protected void done() {
                    if (isCancelled() && claimed.compareAndSet(false, true)) Permit.this.close();
                }
            };
        }

        @Override
        public void close() {
            if (!closed.compareAndSet(false, true)) return;
            owner.global.release();
            partition.permits.release();
            owner.leave(key, partition);
        }
    }

    public static final class BusyException extends IOException {
        public BusyException() {
            super("Outbound transport is busy");
        }
    }
}
