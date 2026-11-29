package us.illimite.keycloak.idpsetup.providers.authentication;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import org.junit.Test;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.RealmModel;

/** The probe client may only start a broker redirect; it must never offer a password or other local login. */
public class SetupProbeBrowserFlowTest {
    private final List<AuthenticationFlowModel> flows = new ArrayList<>();
    private final List<AuthenticationExecutionModel> executions = new ArrayList<>();

    @Test
    public void createsATopLevelFlowWhoseOnlyStepIsTheIdentityProviderRedirector() {
        AuthenticationFlowModel flow = SetupProbeBrowserFlow.ensureFlow(realm());

        assertEquals("idp-setup-probe-browser", flow.getAlias());
        assertEquals("basic-flow", flow.getProviderId());
        assertTrue(flow.isTopLevel());
        assertFalse(flow.isBuiltIn());
        assertEquals(1, executions.size());
        assertEquals("identity-provider-redirector", executions.get(0).getAuthenticator());
        assertEquals(AuthenticationExecutionModel.Requirement.REQUIRED, executions.get(0).getRequirement());
        assertEquals(flow.getId(), executions.get(0).getParentFlow());

        assertSame(flow, SetupProbeBrowserFlow.ensureFlow(realm()));
        assertEquals("existing flow is reused, not duplicated", 1, flows.size());
    }

    @Test
    public void existingFlowWithAnAdditionalLocalLoginStepIsRejected() {
        SetupProbeBrowserFlow.ensureFlow(realm());
        var password = new AuthenticationExecutionModel();
        password.setAuthenticator("auth-username-password-form");
        password.setRequirement(AuthenticationExecutionModel.Requirement.ALTERNATIVE);
        executions.add(password);

        assertThrows(IllegalStateException.class, () -> SetupProbeBrowserFlow.ensureFlow(realm()));
    }

    private RealmModel realm() {
        return (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(), new Class<?>[] {RealmModel.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getFlowByAlias" -> flows.stream().filter(f -> f.getAlias().equals(args[0])).findFirst().orElse(null);
                    case "addAuthenticationFlow" -> {
                        var flow = (AuthenticationFlowModel) args[0];
                        flow.setId("flow-" + (flows.size() + 1)); flows.add(flow); yield flow;
                    }
                    case "addAuthenticatorExecution" -> { executions.add((AuthenticationExecutionModel) args[0]); yield args[0]; }
                    case "getAuthenticationExecutionsStream" -> executions.stream().filter(e -> args[0].equals(e.getParentFlow())
                            || e.getParentFlow() == null);
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }
}
