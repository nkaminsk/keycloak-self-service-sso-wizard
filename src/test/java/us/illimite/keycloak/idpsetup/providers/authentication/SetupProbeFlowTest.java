package us.illimite.keycloak.idpsetup.providers.authentication;

import static org.junit.Assert.assertThrows;
import java.lang.reflect.Proxy;
import java.util.stream.Stream;
import org.junit.Test;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.RealmModel;

public class SetupProbeFlowTest {
    @Test public void existingFlowWithAdditionalExecutionIsRejected() {
        AuthenticationFlowModel flow = new AuthenticationFlowModel();
        flow.setId("flow");
        flow.setProviderId("basic-flow");
        flow.setTopLevel(true);
        flow.setBuiltIn(false);
        AuthenticationExecutionModel probe = new AuthenticationExecutionModel();
        probe.setAuthenticator(SetupProbeAuthenticatorFactory.PROVIDER_ID);
        probe.setRequirement(AuthenticationExecutionModel.Requirement.REQUIRED);
        probe.setAuthenticatorFlow(false);
        AuthenticationExecutionModel unsafe = new AuthenticationExecutionModel();
        unsafe.setAuthenticator("idp-create-user-if-unique");
        RealmModel realm = (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(),
                new Class<?>[] { RealmModel.class }, (proxy, method, args) -> switch (method.getName()) {
                    case "getFlowByAlias" -> flow;
                    case "getAuthenticationExecutionsStream" -> Stream.of(probe, unsafe);
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        assertThrows(IllegalStateException.class, () -> SetupProbeFlow.ensureFlow(null, realm));
    }
}
