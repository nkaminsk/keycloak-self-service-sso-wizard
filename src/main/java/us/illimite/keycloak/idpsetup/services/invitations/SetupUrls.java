package us.illimite.keycloak.idpsetup.services.invitations;

import java.net.URI;

import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.urls.UrlType;

import us.illimite.keycloak.idpsetup.services.registration.SetupTestClient;

/** Resolves invitation, registration and sign-in URLs for the current realm. */
final class SetupUrls {
    private final KeycloakSession session;
    private final RealmModel realm;

    SetupUrls(KeycloakSession session, RealmModel realm) {
        this.session = session;
        this.realm = realm;
    }

    String invitation(String ticket) {
        URI base = requestBase();
        // The browser exchanges the fragment once. The ticket stays out of request URLs and proxy logs.
        return base == null ? null : SetupTestClient.redirectUri(base, realm.getName()) + "#ticket=" + ticket;
    }

    String brokerCallback(String alias) {
        URI base = requestBase();
        return base == null ? null : KeycloakUriBuilder.fromUri(base)
                .path("realms/{realm}/broker/{alias}/endpoint").build(realm.getName(), alias).toString();
    }

    String realmEntityId() {
        URI base = requestBase();
        return base == null ? null : KeycloakUriBuilder.fromUri(base)
                .path("realms/{realm}").build(realm.getName()).toString();
    }

    String startTest() {
        URI base = requestBase();
        return base == null ? null : KeycloakUriBuilder.fromUri(base)
                .path("realms/{realm}/idp-setup/session/test").build(realm.getName()).toString();
    }

    String probeLogin(String alias, String state) {
        URI base = frontendBase();
        if (base == null) return null;
        return KeycloakUriBuilder.fromUri(base)
                .path("realms/{realm}/protocol/openid-connect/auth")
                .queryParam("client_id", SetupTestClient.CLIENT_ID)
                .queryParam("redirect_uri", SetupTestClient.redirectUri(base, realm.getName()))
                .queryParam("response_type", "code")
                .queryParam("scope", "openid")
                .queryParam("kc_idp_hint", alias)
                // The probe never redeems a code. Its public client requires S256 with a discarded verifier.
                .queryParam("code_challenge", SetupTestClient.throwawayCodeChallenge())
                .queryParam("code_challenge_method", "S256")
                .queryParam("state", state)
                // Even an existing target-realm session must sign in again through the broker.
                .queryParam("prompt", "login")
                .build(realm.getName()).toString();
    }

    private URI requestBase() {
        try {
            return session.getContext().getUri().getBaseUri();
        } catch (RuntimeException noHttpContext) {
            return null;
        }
    }

    private URI frontendBase() {
        try {
            return session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
        } catch (RuntimeException noHttpContext) {
            return null;
        }
    }
}
