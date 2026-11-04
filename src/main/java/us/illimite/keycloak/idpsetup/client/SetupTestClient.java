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
package us.illimite.keycloak.idpsetup.client;

import java.net.URI;
import java.util.Set;

import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Creates (idempotently) the dedicated public client the setup wizard's test logins run through. Using a
 * purpose-built client - rather than borrowing {@code account-console} - means the test flow does not depend on
 * the account console being enabled and does not have to work around that client's PKCE requirement: the
 * authorization code is never exchanged, so a plain public standard-flow client is enough. The redirect URI is
 * only ever validated (the probe authenticator redirects back to the wizard before any code is issued), so it
 * is registered as the wizard URL. The client is removed automatically when its realm is deleted.
 */
public final class SetupTestClient {

    public static final String CLIENT_ID = "idp-setup-probe-v2";

    private SetupTestClient() {
    }

    /**
     * @return the dedicated test-login client for the realm, creating it on first use.
     */
    public static ClientModel ensure(KeycloakSession session, RealmModel realm) {
        URI baseUri = session.getContext().getUri().getBaseUri();
        String redirectUri = redirectUri(baseUri, realm.getName());
        ClientModel existing = realm.getClientByClientId(CLIENT_ID);
        if (existing != null) {
            if (!valid(existing, redirectUri)) throw new IllegalStateException("Dedicated setup probe client conflict");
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
        return client;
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
