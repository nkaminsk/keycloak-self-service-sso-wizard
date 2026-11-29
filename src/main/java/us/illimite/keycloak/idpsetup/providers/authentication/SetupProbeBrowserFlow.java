/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.providers.authentication;

import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.RealmModel;

/**
 * Browser-flow override for the dedicated probe client. Its only step is the native identity-provider redirector, so
 * the default browser entry starts through {@code kc_idp_hint} without local login forms. Draft providers enforce
 * probe admission separately. Native registration and other broker routes remain subject to realm policies.
 * Managed automatically; a modified flow is a conflict rather than something to silently repair.
 */
public final class SetupProbeBrowserFlow {
    public static final String FLOW_ALIAS = "idp-setup-probe-browser";
    static final String IDENTITY_PROVIDER_REDIRECTOR = "identity-provider-redirector";

    private SetupProbeBrowserFlow() {
    }

    public static AuthenticationFlowModel ensureFlow(RealmModel realm) {
        AuthenticationFlowModel existing = realm.getFlowByAlias(FLOW_ALIAS);
        if (existing != null) {
            var executions = realm.getAuthenticationExecutionsStream(existing.getId()).toList();
            if (!"basic-flow".equals(existing.getProviderId()) || !existing.isTopLevel() || existing.isBuiltIn()
                    || executions.size() != 1
                    || !IDENTITY_PROVIDER_REDIRECTOR.equals(executions.get(0).getAuthenticator())
                    || executions.get(0).isAuthenticatorFlow()
                    || executions.get(0).getRequirement() != AuthenticationExecutionModel.Requirement.REQUIRED) {
                throw new IllegalStateException("Dedicated setup probe browser flow conflict");
            }
            return existing;
        }

        AuthenticationFlowModel flow = new AuthenticationFlowModel();
        flow.setAlias(FLOW_ALIAS);
        flow.setDescription("Redirect-only browser flow for the self-service identity provider setup test client. "
                + "Managed automatically.");
        flow.setProviderId("basic-flow");
        flow.setTopLevel(true);
        flow.setBuiltIn(false);
        flow = realm.addAuthenticationFlow(flow);

        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setParentFlow(flow.getId());
        execution.setAuthenticator(IDENTITY_PROVIDER_REDIRECTOR);
        execution.setRequirement(AuthenticationExecutionModel.Requirement.REQUIRED);
        execution.setAuthenticatorFlow(false);
        execution.setPriority(10);
        realm.addAuthenticatorExecution(execution);
        return flow;
    }
}
