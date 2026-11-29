/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.security;

import java.util.HashSet;
import java.util.Set;

import jakarta.ws.rs.core.Response.Status;

import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.RealmModel;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;

/**
 * A connection created through a setup link is controlled by its recipient and goes live on the realm's default
 * first-broker-login flow. That flow decides whether a brokered identity whose email or username matches an existing
 * local account can attach to it. Native {@code idp-auto-link} does so without the account holder proving ownership,
 * which would let any recipient sign in as any matching account, so activation refuses such a realm configuration.
 */
public final class FirstBrokerLoginFlowPolicy {
    /** Native authenticators that set an existing user on the brokered session without an ownership proof. */
    static final Set<String> UNVERIFIED_LINKING_AUTHENTICATORS = Set.of("idp-auto-link");
    private static final int MAX_DEPTH = 16;

    private FirstBrokerLoginFlowPolicy() {
    }

    public static void requireSafe(RealmModel realm) {
        AuthenticationFlowModel flow = realm.getFirstBrokerLoginFlow();
        if (flow == null || flow.getId() == null) throw unsafe();
        inspect(realm, flow.getId(), new HashSet<>(), 0);
    }

    private static void inspect(RealmModel realm, String flowId, Set<String> visiting, int depth) {
        if (depth > MAX_DEPTH || !visiting.add(flowId)) throw unsafe();
        realm.getAuthenticationExecutionsStream(flowId).forEach(execution -> {
            if (execution.getRequirement() == AuthenticationExecutionModel.Requirement.DISABLED) return;
            if (execution.isAuthenticatorFlow()) {
                if (execution.getFlowId() == null) throw unsafe();
                inspect(realm, execution.getFlowId(), visiting, depth + 1);
            } else if (UNVERIFIED_LINKING_AUTHENTICATORS.contains(execution.getAuthenticator())) {
                throw unsafe();
            }
        });
        visiting.remove(flowId);
    }

    private static IdentityProviderSetupException unsafe() {
        return new IdentityProviderSetupException("unsafe_first_broker_login_flow",
                "The realm's first broker login flow links existing accounts without verification", Status.CONFLICT);
    }
}
