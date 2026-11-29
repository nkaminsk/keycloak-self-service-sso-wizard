/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.actions;

import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.sessions.SetupSession;
import us.illimite.keycloak.idpsetup.security.SessionRateBudget;
import us.illimite.keycloak.idpsetup.security.SetupRateLimiter;
import us.illimite.keycloak.idpsetup.security.SetupSessionCookies;
import us.illimite.keycloak.idpsetup.services.sessions.SetupSessionService;

/** Prepares a recipient request before a setup workflow reads or changes link state. */
public final class RecipientRequest {
    private final KeycloakSession session;
    private final SessionRateBudget budget;

    private RecipientRequest(KeycloakSession session, SessionRateBudget budget) {
        this.session = session;
        this.budget = budget;
    }

    public static void requireExchangeBudget(KeycloakSession session) {
        int limit = DeploymentPolicy.fromEnvironment().exchangeRateLimit();
        String realmId = session.getContext().getRealm().getId();
        if (!new SetupRateLimiter(session, "exchange", limit).tryAcquire(realmId, Time.currentTime())) {
            throw new IdentityProviderSetupException(
                    "rate_limit_exceeded", "Too many requests", Response.Status.TOO_MANY_REQUESTS);
        }
    }

    public static RecipientRequest begin(KeycloakSession session) {
        var policy = DeploymentPolicy.fromEnvironment();
        String realmId = session.getContext().getRealm().getId();
        return begin(session, new SessionRateBudget(
                (category, limit) -> new SetupRateLimiter(session, category, limit).tryAcquire(realmId, Time.currentTime()),
                (category, limit) -> new SetupRateLimiter(session, category, limit).tryAcquireForSession(realmId, Time.currentTime()),
                policy.sessionAddressRateLimit(), policy.sessionRateLimit()));
    }

    /** Charge the source before cookie lookup, CSRF validation or request-body decoding. */
    public static RecipientRequest begin(KeycloakSession session, SessionRateBudget budget) {
        budget.requireAddress();
        return new RecipientRequest(session, budget);
    }

    public SetupSession requireSession() {
        var selected = selectedCookie();
        var resolved = new SetupSessionService(session).require(selected.token(), Time::currentTime);
        chargeSelectedSession(selected, resolved.linkId());
        return resolved;
    }

    public SetupSession requireSessionCsrf(String csrfToken) {
        var selected = selectedCookie();
        var resolved = new SetupSessionService(session).requireCsrf(selected.token(), csrfToken, Time::currentTime);
        chargeSelectedSession(selected, resolved.linkId());
        return resolved;
    }

    public SetupSessionService.RecoveryResult recover(String recoveryHeader, String origin, String fetchSite) {
        SetupSessionCookies.requireRecoveryHeaders(session, recoveryHeader, origin, fetchSite);
        var selected = selectedCookie();
        var recovered = new SetupSessionService(session).recover(selected.token(), Time::currentTime);
        chargeSelectedSession(selected, recovered.contextId());
        return recovered;
    }

    public NewCookie activity(String csrfToken) {
        var selected = selectedCookie();
        var renewed = new SetupSessionService(session).activity(selected.token(), csrfToken, Time::currentTime);
        chargeSelectedSession(selected, renewed.linkId());
        return SetupSessionCookies.issue(session, renewed.linkId(), selected.token(), renewed.expiresAt());
    }

    private SetupSessionCookies.Selection selectedCookie() {
        var headers = session.getContext().getRequestHeaders();
        return SetupSessionCookies.select(headers.getHeaderString(SetupSessionCookies.CONTEXT_HEADER), headers.getCookies());
    }

    private void chargeSelectedSession(SetupSessionCookies.Selection selected, String resolvedId) {
        SetupSessionCookies.requireContext(selected.contextId(), resolvedId);
        budget.requireSession(resolvedId);
    }
}
