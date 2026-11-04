/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.auth;

import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Creates (idempotently) the dedicated "first broker login" flow that runs only {@link SetupProbeAuthenticator}.
 * Draft setup providers are pointed at this flow so every test login is intercepted as a probe and no user is
 * ever created; on activation the provider's flow is reset to the realm default.
 */
public final class SetupProbeFlow {

    public static final String FLOW_ALIAS = "idp-setup-probe";

    private SetupProbeFlow() {
    }

    /**
     * @return the probe-only first-broker-login flow for the realm, creating it on first use.
     */
    public static AuthenticationFlowModel ensureFlow(KeycloakSession session, RealmModel realm) {
        AuthenticationFlowModel existing = realm.getFlowByAlias(FLOW_ALIAS);
        if (existing != null) {
            var executions = realm.getAuthenticationExecutionsStream(existing.getId()).toList();
            if (!"basic-flow".equals(existing.getProviderId()) || !existing.isTopLevel() || existing.isBuiltIn()
                    || executions.size() != 1
                    || !SetupProbeAuthenticatorFactory.PROVIDER_ID.equals(executions.get(0).getAuthenticator())
                    || executions.get(0).isAuthenticatorFlow()
                    || executions.get(0).getRequirement() != AuthenticationExecutionModel.Requirement.REQUIRED) {
                throw new IllegalStateException("Dedicated setup probe flow conflict");
            }
            return existing;
        }

        AuthenticationFlowModel flow = new AuthenticationFlowModel();
        flow.setAlias(FLOW_ALIAS);
        flow.setDescription("Probe-only first broker login for self-service identity provider setup drafts. "
                + "Verifies the returned identifier is stable and never creates a user. Managed automatically.");
        flow.setProviderId("basic-flow");
        flow.setTopLevel(true);
        flow.setBuiltIn(false);
        flow = realm.addAuthenticationFlow(flow);

        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setParentFlow(flow.getId());
        execution.setAuthenticator(SetupProbeAuthenticatorFactory.PROVIDER_ID);
        execution.setRequirement(AuthenticationExecutionModel.Requirement.REQUIRED);
        execution.setAuthenticatorFlow(false);
        execution.setPriority(10);
        realm.addAuthenticatorExecution(execution);

        return flow;
    }
}
