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
package us.illimite.keycloak.idpsetup.services.registration;

import java.net.URI;
import java.util.Set;

import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Creates (idempotently) the dedicated public client the setup wizard's test logins run through. Using a
 * purpose-built client - rather than borrowing {@code account-console} - means the test flow does not depend on
 * the account console being enabled. The authorization code is never exchanged: test URLs carry a PKCE challenge
 * whose verifier is discarded, and the client's default browser flow redirects to a hinted provider. The
 * redirect URI is only ever validated (the probe authenticator redirects back to the wizard before any code is
 * issued), so it is registered as the wizard URL. The client is removed automatically when its realm is deleted.
 */
public final class SetupTestClient {

    public static final String CLIENT_ID = "idp-setup-probe-v2";
    static final String PKCE_METHOD_ATTRIBUTE = "pkce.code.challenge.method";
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    private SetupTestClient() {
    }

    /**
     * @return the dedicated test-login client for the realm, creating it on first use. The client requires PKCE and
     * runs a redirect-only browser flow. Invitation-owned drafts enforce their own probe admission checks;
     * this public client's flow override does not replace native realm registration or broker policies.
     */
    public static ClientModel ensure(KeycloakSession session, RealmModel realm) {
        URI baseUri = session.getContext().getUri().getBaseUri();
        String redirectUri = redirectUri(baseUri, realm.getName());
        String browserFlowId = us.illimite.keycloak.idpsetup.providers.authentication.SetupProbeBrowserFlow.ensureFlow(realm).getId();
        ClientModel existing = realm.getClientByClientId(CLIENT_ID);
        if (existing != null) {
            if (!valid(existing, redirectUri)) throw new IllegalStateException("Dedicated setup probe client conflict");
            harden(existing, browserFlowId);
            return existing;
        }

        ClientModel client = realm.addClient(CLIENT_ID);
        client.setName("Identity provider self-service setup (test login)");
        client.setDescription("Used by the self-service identity provider setup wizard to run test logins through "
                + "draft providers. Managed automatically; not intended for any other use.");
        client.setProtocol("openid-connect");
        client.setEnabled(true);
        client.setPublicClient(true);
        client.setStandardFlowEnabled(true);
        client.setImplicitFlowEnabled(false);
        client.setDirectAccessGrantsEnabled(false);
        client.setServiceAccountsEnabled(false);
        client.setFullScopeAllowed(false);
        client.setAttribute("idp.setup.probe", "v2");
        client.setRedirectUris(Set.of(redirectUri));
        client.setWebOrigins(Set.of());
        harden(client, browserFlowId);
        return client;
    }

    /** Idempotently requires S256 PKCE and binds the redirect-only probe browser flow. */
    static void harden(ClientModel client, String browserFlowId) {
        if (!"S256".equals(client.getAttribute(PKCE_METHOD_ATTRIBUTE))) client.setAttribute(PKCE_METHOD_ATTRIBUTE, "S256");
        if (!browserFlowId.equals(client.getAuthenticationFlowBindingOverride("browser")))
            client.setAuthenticationFlowBindingOverride("browser", browserFlowId);
    }

    /**
     * An S256 challenge for a verifier that is immediately discarded. Probe sign-ins never redeem a code, so this
     * satisfies the client's PKCE requirement without retaining a verifier for the wizard-generated request.
     */
    public static String throwawayCodeChallenge() {
        byte[] verifier = new byte[32];
        RANDOM.nextBytes(verifier);
        try {
            byte[] encodedVerifier = org.keycloak.common.util.Base64Url.encode(verifier)
                    .getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            return org.keycloak.common.util.Base64Url.encode(
                    java.security.MessageDigest.getInstance("SHA-256").digest(encodedVerifier));
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static boolean valid(ClientModel client, String redirectUri) {
        return CLIENT_ID.equals(client.getClientId()) && "v2".equals(client.getAttribute("idp.setup.probe"))
                && "openid-connect".equals(client.getProtocol()) && client.isEnabled()
                && client.isPublicClient() && client.isStandardFlowEnabled() && !client.isImplicitFlowEnabled()
                && !client.isDirectAccessGrantsEnabled() && !client.isServiceAccountsEnabled() && !client.isFullScopeAllowed()
                && Set.of(redirectUri).equals(client.getRedirectUris()) && Set.of().equals(client.getWebOrigins())
                && client.getProtocolMappersStream().findAny().isEmpty();
    }

    /**
     * The wizard URL used as the (never-exchanged) redirect URI for the test login, e.g.
     * {@code https://host/realms/{realm}/idp-setup}.
     */
    public static String redirectUri(URI baseUri, String realmName) {
        return KeycloakUriBuilder.fromUri(baseUri)
                .path("realms/{realm}/idp-setup")
                .build(realmName).toString();
    }
}
