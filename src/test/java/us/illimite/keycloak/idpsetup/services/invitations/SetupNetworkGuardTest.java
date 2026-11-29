package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.*;
import org.junit.Test;
import org.keycloak.models.*;
import org.keycloak.representations.idm.IdentityProviderRepresentation;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest;
import us.illimite.keycloak.idpsetup.models.api.OidcConfigurationRequest;

public class SetupNetworkGuardTest {
    @Test public void bothNewAndClonedOidcDraftsRequireGuardBeforeNativeCreation() throws Exception {
        var context = (KeycloakContext) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{KeycloakContext.class}, (p,m,a) -> null);
        var session = (KeycloakSession) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{KeycloakSession.class},
                (p,m,a) -> m.getName().equals("getContext") ? context : null);
        var service = new IdentityProviderSetupService(session, new DeploymentPolicy(true));
        var request = new IdentityProviderSetupDraftRequest(); request.setProviderType("oidc");
        var oidc = new OidcConfigurationRequest();
        oidc.setIssuer("http://localhost:8080"); oidc.setAuthorizationUrl("http://localhost:8080/auth");
        oidc.setTokenUrl("http://localhost:8080/token"); oidc.setJwksUrl("http://localhost:8080/jwks");
        oidc.setClientId("client"); oidc.setClientSecret("literal-secret"); request.setOidc(oidc);
        var build = IdentityProviderSetupService.class.getDeclaredMethod("toIdentityProviderRepresentation",
                IdentityProviderSetupDraftRequest.class, String.class, String.class, Map.class, boolean.class);
        build.setAccessible(true);
        for (boolean cloned : List.of(false, true)) {
            var result = (IdentityProviderRepresentation) build.invoke(service, request, "draft", "link",
                    Map.of("idp.setup.networkGuard", "false"), cloned);
            assertEquals("oidc", result.getProviderId());
            assertEquals("true", result.getConfig().get("idp.setup.networkGuard"));
            assertEquals("link", result.getConfig().get("kc.setup.link.id"));
        }
    }
}
