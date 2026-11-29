package us.illimite.keycloak.idpsetup.security;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.*;

import org.junit.Test;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.RealmModel;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;

/**
 * Customer-controlled identity providers go live on the realm's default first-broker-login flow. That flow must not
 * attach an existing local account to a brokered identity without the account holder proving ownership.
 */
public class FirstBrokerLoginFlowPolicyTest {
    private final Map<String, List<AuthenticationExecutionModel>> flows = new HashMap<>();
    private String topLevel = "first-broker";

    @Test
    public void keycloakDefaultShapeWithVerificationIsAccepted() {
        flows.put("first-broker", List.of(step("idp-review-profile", Requirement.REQUIRED),
                subflow("user-creation", Requirement.REQUIRED)));
        flows.put("user-creation", List.of(step("idp-create-user-if-unique", Requirement.ALTERNATIVE),
                subflow("handle-existing", Requirement.ALTERNATIVE)));
        flows.put("handle-existing", List.of(step("idp-confirm-link", Requirement.REQUIRED),
                subflow("verification", Requirement.REQUIRED)));
        flows.put("verification", List.of(step("idp-email-verification", Requirement.ALTERNATIVE),
                step("idp-username-password-form", Requirement.ALTERNATIVE)));

        FirstBrokerLoginFlowPolicy.requireSafe(realm());
    }

    @Test
    public void enabledAutomaticLinkingAnywhereInTheTreeIsRejected() {
        for (Requirement enabled : List.of(Requirement.REQUIRED, Requirement.ALTERNATIVE, Requirement.CONDITIONAL)) {
            flows.put("first-broker", List.of(subflow("user-creation", Requirement.REQUIRED)));
            flows.put("user-creation", List.of(step("idp-create-user-if-unique", Requirement.ALTERNATIVE),
                    subflow("auto", Requirement.ALTERNATIVE)));
            flows.put("auto", List.of(step("idp-detect-existing-broker-user", Requirement.REQUIRED),
                    step("idp-auto-link", enabled)));

            var failure = assertThrows(enabled.name(), IdentityProviderSetupException.class,
                    () -> FirstBrokerLoginFlowPolicy.requireSafe(realm()));
            assertEquals("unsafe_first_broker_login_flow", failure.getError());
        }
    }

    @Test
    public void disabledAutomaticLinkingIsIgnored() {
        flows.put("first-broker", List.of(step("idp-create-user-if-unique", Requirement.REQUIRED),
                step("idp-auto-link", Requirement.DISABLED)));
        FirstBrokerLoginFlowPolicy.requireSafe(realm());
    }

    @Test
    public void missingOrCyclicFlowsFailClosed() {
        topLevel = null;
        assertEquals("unsafe_first_broker_login_flow", assertThrows(IdentityProviderSetupException.class,
                () -> FirstBrokerLoginFlowPolicy.requireSafe(realm())).getError());

        topLevel = "first-broker";
        flows.put("first-broker", List.of(subflow("loop", Requirement.REQUIRED)));
        flows.put("loop", List.of(subflow("first-broker", Requirement.REQUIRED)));
        assertEquals("unsafe_first_broker_login_flow", assertThrows(IdentityProviderSetupException.class,
                () -> FirstBrokerLoginFlowPolicy.requireSafe(realm())).getError());
    }

    private static AuthenticationExecutionModel step(String authenticator, Requirement requirement) {
        var execution = new AuthenticationExecutionModel();
        execution.setAuthenticator(authenticator); execution.setRequirement(requirement);
        return execution;
    }

    private static AuthenticationExecutionModel subflow(String flowId, Requirement requirement) {
        var execution = new AuthenticationExecutionModel();
        execution.setAuthenticatorFlow(true); execution.setFlowId(flowId); execution.setRequirement(requirement);
        return execution;
    }

    private RealmModel realm() {
        return (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(), new Class<?>[] {RealmModel.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getFirstBrokerLoginFlow" -> {
                        if (topLevel == null) yield null;
                        var flow = new AuthenticationFlowModel(); flow.setId(topLevel); flow.setAlias(topLevel); yield flow;
                    }
                    case "getAuthenticationExecutionsStream" -> flows.getOrDefault((String) args[0], List.of()).stream();
                    default -> throw new AssertionError(method.getName());
                });
    }
}
