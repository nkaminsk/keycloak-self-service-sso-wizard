/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.security;

import java.util.Objects;

import jakarta.ws.rs.core.Response.Status;

import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

/**
 * Two-tier budget for setup-session requests. Every request counts against its source address's aggregate ceiling;
 * a request with a resolved setup session also counts against that session's own budget. Recipients sharing one
 * office NAT therefore do not exhaust each other's setup, while invalid sessions cannot create per-session buckets.
 */
public final class SessionRateBudget {
    static final String ADDRESS_CATEGORY = "session";
    static final String SESSION_CATEGORY_PREFIX = "session:";

    @FunctionalInterface
    public interface Limiter {
        boolean tryAcquire(String category, int limit);
    }

    private final Limiter addressLimiter;
    private final Limiter sessionLimiter;
    private final int perAddress;
    private final int perSession;

    public SessionRateBudget(Limiter addressLimiter, Limiter sessionLimiter, int perAddress, int perSession) {
        this.addressLimiter = Objects.requireNonNull(addressLimiter);
        this.sessionLimiter = Objects.requireNonNull(sessionLimiter);
        if (perAddress < 1 || perSession < 1) throw new IllegalArgumentException("Invalid session rate limits");
        this.perAddress = perAddress;
        this.perSession = perSession;
    }

    public void requireAddress() {
        if (!addressLimiter.tryAcquire(ADDRESS_CATEGORY, perAddress)) throw limited();
    }

    public void requireSession(String linkId) {
        if (!sessionLimiter.tryAcquire(SESSION_CATEGORY_PREFIX + Objects.requireNonNull(linkId), perSession)) throw limited();
    }

    private static IdentityProviderSetupException limited() {
        return new IdentityProviderSetupException("rate_limit_exceeded", "Too many requests", Status.TOO_MANY_REQUESTS);
    }
}
