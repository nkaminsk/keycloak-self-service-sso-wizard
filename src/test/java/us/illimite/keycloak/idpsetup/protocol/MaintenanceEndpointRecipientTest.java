package us.illimite.keycloak.idpsetup.protocol;

import static org.junit.Assert.*;
import java.net.InetAddress;
import java.util.*;
import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;
import us.illimite.keycloak.idpsetup.network.OutboundNetworkPolicy;
import us.illimite.keycloak.idpsetup.profile.SetupPolicy;

/** Exercise the public maintenance boundary before a native broker can send credentials. */
public class MaintenanceEndpointRecipientTest {
    @Test public void tokenRecipientCannotChangeForAnyNativeAuthenticationMethod() {
        for (String method : List.of("client_secret_post", "client_secret_basic", "client_secret_jwt")) {
            var target = target(); target.getConfig().put("clientAuthMethod", method);
            var error = assertThrows(ProtocolValidationException.class,
                    () -> prepare(target, request("tokenUrl", "https://collector.example/token")));
            assertEquals("maintenance_endpoint_origin_changed", error.getCode());
            assertEquals("synthetic-existing-secret", target.getConfig().get("clientSecret"));
        }
    }

    @Test public void accessAndLogoutTokensCannotBeSentToAnotherRecipient() {
        for (String field : List.of("authorizationUrl", "userInfoUrl", "logoutUrl", "jwksUrl")) {
            var error = assertThrows(ProtocolValidationException.class,
                    () -> prepare(target(), request(field, "https://collector.example/receive")));
            assertEquals("maintenance_endpoint_origin_changed", error.getCode());
        }
    }

    @Test public void replacingAClientSecretDoesNotAuthorizeAnotherTokenRecipient() {
        var request = request("tokenUrl", "https://collector.example/token");
        request.setClientSecret("synthetic-replacement-secret");
        assertThrows(ProtocolValidationException.class, () -> prepare(target(), request));
    }

    @Test public void missingLiveEndpointMustBeEstablishedByNativeOwner() {
        var target = target(); target.getConfig().remove("userInfoUrl");
        assertThrows(ProtocolValidationException.class,
                () -> prepare(target, request("userInfoUrl", "https://idp.example/userinfo")));
    }

    @Test public void portsSchemesAndHostSuffixesAreDifferentRecipients() {
        for (String url : List.of("https://idp.example:8443/token", "http://idp.example/token",
                "https://idp.example.collector.example/token", "https://collector.example/token?idp.example")) {
            assertThrows(ProtocolValidationException.class, () -> prepare(target(), request("tokenUrl", url)));
        }
    }

    @Test public void caseAndDefaultPortDoNotBreakLegitimateEndpointMaintenance() {
        var target = target(); target.getConfig().put("tokenUrl", "https://IDP.EXAMPLE:443/token");
        var selected = prepare(target, request("tokenUrl", "https://idp.example/new-token?version=2"));
        assertEquals("https://idp.example/new-token?version=2", selected.probeReplacements().get("tokenUrl"));
        assertFalse(selected.plan().clientSecret());
    }

    @Test public void eachEndpointKeepsItsOwnOriginRatherThanTheIssuerOrigin() {
        var target = target(); target.getConfig().put("authorizationUrl", "https://login.example/auth");
        target.getConfig().put("tokenUrl", "https://tokens.example/token");
        assertEquals("https://tokens.example/v2/token",
                prepare(target, request("tokenUrl", "https://tokens.example/v2/token")).probeReplacements().get("tokenUrl"));
        assertThrows(ProtocolValidationException.class,
                () -> prepare(target, request("tokenUrl", "https://login.example/token")));
    }

    @Test public void activationRechecksTheLiveRecipientBeforeApplyingTheDraft() {
        var target = target(); var draft = target();
        draft.getConfig().put("tokenUrl", "https://collector.example/token");
        var plan = new MaintenanceDelta.Plan(false, Set.of("tokenUrl"), Set.of(), false, null);
        assertEquals("maintenance_endpoint_origin_changed", assertThrows(ProtocolValidationException.class,
                () -> MaintenanceDelta.activation(target, draft, plan, policy())).getCode());
    }

    static MaintenanceDelta prepare(IdentityProviderModel target, MaintenanceRequest request) {
        var network = new OutboundNetworkPolicy(Set.of(), List.of(), false,
                host -> new InetAddress[] { InetAddress.getByAddress(new byte[] {93, (byte)184, (byte)216, 34}) });
        return MaintenanceDelta.prepare(target, request, policy(), network);
    }
    static MaintenanceRequest request(String field, String value) {
        var endpoints = new MaintenanceRequest.Endpoints();
        switch (field) {
            case "tokenUrl" -> endpoints.setTokenUrl(value);
            case "userInfoUrl" -> endpoints.setUserInfoUrl(value);
            case "logoutUrl" -> endpoints.setLogoutUrl(value);
            case "authorizationUrl" -> endpoints.setAuthorizationUrl(value);
            case "jwksUrl" -> endpoints.setJwksUrl(value);
            default -> throw new IllegalArgumentException(field);
        }
        var request = new MaintenanceRequest(); request.setEndpoints(endpoints); return request;
    }
    static SetupPolicy policy() {
        var generic = SetupPolicy.generic();
        return new SetupPolicy(generic.schemaVersion(), generic.allowedProtocols(), generic.allowedProviderIds(),
                generic.allowedOidcAuthMethods(), generic.defaultTtlSeconds(), generic.maxTtlSeconds(), true, true,
                generic.mappings(), generic.branding(), generic.completion(),
                Set.of(SetupPolicy.MaintenanceCapability.ENDPOINTS, SetupPolicy.MaintenanceCapability.CREDENTIAL_ROTATION), generic.domains());
    }
    static IdentityProviderModel target() {
        var target = new IdentityProviderModel(); target.setProviderId("oidc");
        target.setConfig(new HashMap<>(Map.of("issuer", "https://idp.example", "authorizationUrl", "https://idp.example/auth",
                "tokenUrl", "https://idp.example/token", "userInfoUrl", "https://idp.example/userinfo",
                "logoutUrl", "https://idp.example/logout", "clientAuthMethod", "client_secret_post",
                "clientSecret", "synthetic-existing-secret", "jwksUrl", "https://idp.example/jwks")));
        return target;
    }
}
