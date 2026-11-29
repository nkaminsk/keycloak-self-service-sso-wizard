package us.illimite.keycloak.idpsetup.providers.broker;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.*;
import jakarta.ws.rs.ForbiddenException;
import org.junit.Test;
import org.keycloak.models.*;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider.AuthenticationCallback;

import us.illimite.keycloak.idpsetup.controllers.SetupIntegrationsResourceTest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.providers.authentication.SetupProbeAuthenticatorFactory;
import us.illimite.keycloak.idpsetup.services.probes.ProbeAttemptService;
import us.illimite.keycloak.idpsetup.services.probes.ProbeConfigurationFingerprint;
import us.illimite.keycloak.idpsetup.services.registration.SetupTestClient;

public class DraftBrokerGuardTest {
    @org.junit.BeforeClass public static void responseRuntime() { SetupIntegrationsResourceTest.responseRuntime(); }
    @org.junit.AfterClass public static void restoreRuntime() { SetupIntegrationsResourceTest.restoreRuntime(); }

    @Test public void onlyCurrentProbeClientAndIssuedStateAreAdmittedWithoutConsuming() {
        var f = new Fixture();
        f.guard.require(f.auth);
        f.guard.require(f.auth);
        assertTrue(f.attempts.consume(f.state, f.scope).isPresent());
        assertThrows(ForbiddenException.class, () -> f.guard.require(f.auth));
    }
    @Test public void nativeAccountLinkingAndOrdinaryApplicationClientsAreDeniedBeforeCallback() {
        var f = new Fixture();
        f.clientId = "account-console";
        assertThrows(ForbiddenException.class, () -> f.guard.require(f.auth));
        f.clientId = SetupTestClient.CLIENT_ID;
        for (String note : List.of("LINKING_IDENTITY_PROVIDER", "kc_action_linking_identity_provider")) {
            f.notes.put(note, "true");
            assertThrows(ForbiddenException.class, () -> f.guard.require(f.auth));
            f.notes.clear();
        }
        f.authenticatedUser = proxy(UserModel.class, (m, a) -> null);
        assertThrows(ForbiddenException.class, () -> f.guard.require(f.auth));
    }
    @Test public void staleConfigurationExpiredCapabilityAndTerminalLinksFailClosed() {
        var f = new Fixture();
        f.provider.getConfig().put("tokenUrl", "https://changed.invalid");
        assertThrows(ForbiddenException.class, () -> f.guard.require(f.auth));
        final var expired = new Fixture(); expired.link.setExpiresAt(0);
        assertThrows(ForbiddenException.class, () -> expired.guard.require(expired.auth));
        final var revoked = new Fixture(); revoked.link.setStatus(IdentityProviderSetupStatus.REVOKED);
        assertThrows(ForbiddenException.class, () -> revoked.guard.require(revoked.auth));
    }
    @Test public void callbackAdmissionRejectsExistingFederatedUsers() {
        var f = new Fixture();
        var context = new BrokeredIdentityContext("subject", f.provider);
        context.setAuthenticationSession(f.auth);
        f.linked = true;
        assertThrows(ForbiddenException.class, () -> f.guard.requireUnlinked(context));
        f.linked = false;
        f.guard.requireUnlinked(context);
    }
    @Test public void callbackRechecksRequiredProbeExecutionAfterFlowConfigurationChanges() {
        var f = new Fixture();
        var identity = new BrokeredIdentityContext("subject", f.provider);
        identity.setAuthenticationSession(f.auth);
        var callback = f.guard.wrap(proxy(AuthenticationCallback.class, (method, args) -> {
            if (method.equals("getAndVerifyAuthenticationSession")) return f.auth;
            throw new AssertionError("Unexpected callback: " + method);
        }));
        assertSame(f.auth, callback.getAndVerifyAuthenticationSession("native-state"));
        f.probe.setRequirement(AuthenticationExecutionModel.Requirement.DISABLED);
        assertThrows(ForbiddenException.class, () -> callback.authenticated(identity));
        assertTrue(f.attempts.consume(f.state, f.scope).isPresent());
    }
    @Test public void nativeCallbackCannotProceedWithWrongRestoredClientOrExistingAccount() {
        var f = new Fixture();
        var delegated = new ArrayList<String>();
        AuthenticationCallback nativeCallback = proxy(AuthenticationCallback.class, (method, args) -> {
            delegated.add(method);
            return method.equals("getAndVerifyAuthenticationSession") ? f.auth : null;
        });
        var callback = f.guard.wrap(nativeCallback);
        f.clientId = "ordinary-application";
        assertThrows(ForbiddenException.class, () -> callback.getAndVerifyAuthenticationSession("native-state"));
        assertEquals(List.of("getAndVerifyAuthenticationSession"), delegated);
        f.clientId = SetupTestClient.CLIENT_ID;
        assertSame(f.auth, callback.getAndVerifyAuthenticationSession("native-state"));
        var identity = new BrokeredIdentityContext("subject", f.provider); identity.setAuthenticationSession(f.auth);
        f.linked = true;
        assertThrows(ForbiddenException.class, () -> callback.authenticated(identity));
        assertFalse(delegated.contains("authenticated"));
        f.linked = false;
        callback.authenticated(identity);
        assertTrue(delegated.contains("authenticated"));
        assertTrue(f.attempts.consume(f.state, f.scope).isPresent());
    }
    @Test public void callbackAlsoRejectsKeycloakLegacyFederatedIdentityMigration() {
        var f = new Fixture();
        var identity = new BrokeredIdentityContext("subject", f.provider); identity.setAuthenticationSession(f.auth);
        identity.setLegacyId("legacy-subject"); f.legacyLinked = true;
        assertThrows(ForbiddenException.class, () -> f.guard.requireUnlinked(identity));
        f.legacyLinked = false;
        f.guard.requireUnlinked(identity);
    }
    @Test public void retiredPrivateJwtCannotReuseAnAlreadyIssuedProbeAttempt() {
        var f = new Fixture("private_key_jwt");
        assertThrows(ForbiddenException.class, () -> f.guard.require(f.auth));
        assertTrue(f.attempts.consume(f.state, f.scope).isPresent());
    }
    private static final class Fixture {
        String clientId = SetupTestClient.CLIENT_ID;
        UserModel authenticatedUser;
        boolean linked;
        boolean legacyLinked;
        final Map<String, String> notes = new HashMap<>();
        final Map<String, Map<String, String>> memory = new HashMap<>();
        final IdentityProviderModel provider = new IdentityProviderModel();
        final IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        final AuthenticationExecutionModel probe = new AuthenticationExecutionModel();
        final RealmModel realm = proxy(RealmModel.class, (m,a) -> switch (m) {
            case "getId" -> "realm"; case "getFlowByAlias" -> flow();
            case "getAuthenticationExecutionsStream" -> java.util.stream.Stream.of(probe);
            default -> null;
        });
        final ClientModel client = proxy(ClientModel.class, (m,a) -> m.equals("getClientId") ? clientId : null);
        final AuthenticationSessionModel auth = proxy(AuthenticationSessionModel.class, (m,a) -> switch(m) {
            case "getClient" -> client; case "getRealm" -> realm; case "getClientNote" -> this.state;
            case "getAuthNote" -> notes.get(a[0]); case "getAuthenticatedUser" -> authenticatedUser; default -> null;
        });
        final SingleUseObjectProvider objects = proxy(SingleUseObjectProvider.class, (m,a) -> switch(m) {
            case "put" -> { memory.put((String)a[0], (Map<String,String>)a[2]); yield null; }
            case "get" -> memory.get(a[0]); case "remove" -> memory.remove(a[0]); default -> null;
        });
        final IdentityProviderStorageProvider providers = proxy(IdentityProviderStorageProvider.class, (m,a) ->
                m.equals("getByAlias") ? provider : m.equals("getMappersByAliasStream") ? java.util.stream.Stream.empty() : null);
        final UserProvider users = proxy(UserProvider.class, (m,a) -> {
            boolean found = m.equals("getUserByFederatedIdentity") && (linked || (legacyLinked
                    && "legacy-subject".equals(((FederatedIdentityModel)a[1]).getUserId())));
            return found ? proxy(UserModel.class, (n,b) -> null) : null;
        });
        final KeycloakContext context = proxy(KeycloakContext.class, (m,a) -> m.equals("getRealm") ? realm : null);
        final KeycloakSession session = proxy(KeycloakSession.class, (m,a) -> switch(m) {
            case "getContext" -> context; case "identityProviders" -> providers; case "users" -> users;
            case "getProvider" -> a[0] == SingleUseObjectProvider.class ? objects : null; default -> null;
        });
        final ProbeAttemptService attempts = new ProbeAttemptService(session);
        final ProbeScope scope;
        String state;
        final DraftBrokerGuard guard;
        Fixture() { this("client_secret_post"); }
        Fixture(String authenticationMethod) {
            probe.setAuthenticator(SetupProbeAuthenticatorFactory.PROVIDER_ID);
            probe.setRequirement(AuthenticationExecutionModel.Requirement.REQUIRED);
            provider.setAlias("draft"); provider.setInternalId("provider"); provider.setProviderId("oidc");
            provider.setEnabled(true); provider.setHideOnLogin(true); provider.setOrganizationIds(Set.of());
            provider.setFirstBrokerLoginFlowId("flow"); provider.setConfig(new HashMap<>());
            provider.getConfig().put(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY, "link");
            provider.getConfig().put("clientAuthMethod", authenticationMethod);
            link.setId("link"); link.setRealmId("realm"); link.setExpiresAt(Integer.MAX_VALUE);
            link.setSessionExpiresAt(Integer.MAX_VALUE); link.setStatus(IdentityProviderSetupStatus.TEST_STARTED);
            link.setPendingIdentityProviderAlias("draft"); link.setPendingProviderInternalId("provider");
            link.setDraftRevision(1); link.setProbeGeneration("generation");
            link.setTestConfigurationDigest(ProbeConfigurationFingerprint.compute(provider, java.util.stream.Stream.empty()));
            scope = new ProbeScope("realm","link",1,"generation","provider",link.getTestConfigurationDigest());
            state = attempts.issue(scope,1);
            guard = new DraftBrokerGuard(session, provider, id -> link);
        }
        AuthenticationFlowModel flow() {
            var flow = new AuthenticationFlowModel();
            flow.setId("flow"); flow.setProviderId("basic-flow"); flow.setTopLevel(true);
            return flow;
        }
    }
    private interface Invocation { Object invoke(String method, Object[] args); }
    private static <T> T proxy(Class<T> type, Invocation invocation) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},(p,m,a) -> invocation.invoke(m.getName(),a)));
    }
}
