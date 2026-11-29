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

import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.util.ResolveRelative;
import org.keycloak.urls.UrlType;

/**
 * Ensures the admin panel's URL is a valid redirect URI on the realm's built-in {@code security-admin-console}
 * client, so the panel can reuse that client (and its existing SSO session) to log the administrator in via
 * {@code keycloak-js}. Reusing {@code security-admin-console} means tokens are already accepted by the Admin REST
 * API and no dedicated client has to be provisioned; the only thing missing is the redirect URI, which this adds
 * idempotently. The panel is served from the same origin as Keycloak, so no web-origin/CORS change is needed.
 * <p>
 * The registered redirect URIs are deliberately <b>host-relative</b> (path only, no scheme/host), mirroring how
 * Keycloak core itself registers the admin console's own redirect ({@code /admin/{realm}/console/*}). This is a
 * security requirement: the value must never be derived from the request's {@code Host} header (which, with
 * {@code hostname-strict} disabled, reflects whatever the caller sends). Storing the host would let an
 * unauthenticated caller inject an attacker-controlled origin as a valid redirect URI on the admin console
 * client and exfiltrate admin tokens. A relative URI carries no host and is resolved against the native client's
 * configured root URL at validation time, so it is safe to add even on an unauthenticated shell request; the set is also
 * bounded by the served path and owner-configured native root rather than growing per distinct caller host.
 */
public final class AdminConsoleRedirect {

    /** Keycloak's built-in admin console client. */
    public static final String ADMIN_CONSOLE_CLIENT_ID = "security-admin-console";
    /**
     * Client attribute recording that this extension registered the panel redirects. Once set, an anonymous shell
     * request never re-adds redirects an administrator removed: removing them natively disables the panel.
     */
    public static final String REGISTRATION_ATTRIBUTE = "idp.setup.admin.panel.redirects";
    private static final String REGISTRATION_VERSION = "v1";

    private AdminConsoleRedirect() {
    }

    /** The panel redirects were registered by this extension and later removed in the native console. */
    public static final class RemovedByAdministratorException extends IllegalStateException {
        RemovedByAdministratorException() {
            super("The IdP setup panel redirect was removed from security-admin-console");
        }
    }

    /**
     * Registers the admin panel's redirect URI on the admin console client if not already present. The panel is
     * served at {@code /realms/{realm}/idp-setup/admin}, which keycloak-js uses as its redirect URI; the exact
     * path plus a trailing-{@code /*} wildcard (to cover the params keycloak-js appends on return) are added as
     * host-relative paths. No-op when the client is absent (e.g. a realm with the admin console disabled), in
     * which case a redirect URI must be set manually.
     */
    public static void ensure(KeycloakSession session, RealmModel realm) {
        ClientModel adminConsole = realm.getClientByClientId(ADMIN_CONSOLE_CLIENT_ID);
        if (adminConsole == null) {
            return;
        }
        String path = relativeRedirect(session, adminConsole, realm);
        String[] required = { path, path + "/*" };
        boolean complete = java.util.Arrays.stream(required).allMatch(adminConsole.getRedirectUris()::contains);
        if (REGISTRATION_VERSION.equals(adminConsole.getAttribute(REGISTRATION_ATTRIBUTE))) {
            if (!complete) throw new RemovedByAdministratorException();
            return;
        }
        if (!complete) {
            for (String uri : required) {
                if (!adminConsole.getRedirectUris().contains(uri)) adminConsole.addRedirectUri(uri);
            }
        }
        adminConsole.setAttribute(REGISTRATION_ATTRIBUTE, REGISTRATION_VERSION);
    }

    /**
     * Returns the path which Keycloak's native redirect resolver appends to the client's resolved root URL.
     * An absent or origin-only root needs the complete served path; a matching root path already supplies its
     * prefix. The result always carries no scheme or host, and the realm name remains path-encoded.
     */
    private static String relativeRedirect(KeycloakSession session, ClientModel client, RealmModel realm) {
        String servedPath = KeycloakUriBuilder.fromUri(session.getContext().getUri(UrlType.FRONTEND).getBaseUri())
                .path("realms/{realm}/idp-setup/admin")
                .build(realm.getName()).getRawPath();
        String resolvedRoot = ResolveRelative.resolveRootUrl(session, client.getRootUrl());
        if (resolvedRoot == null || resolvedRoot.isEmpty()) {
            return servedPath;
        }
        URI root;
        try {
            root = URI.create(resolvedRoot);
        } catch (IllegalArgumentException malformed) {
            throw new IllegalArgumentException("Unsupported security-admin-console root URL", malformed);
        }
        if (!("http".equalsIgnoreCase(root.getScheme()) || "https".equalsIgnoreCase(root.getScheme()))
                || root.getHost() == null || root.getRawQuery() != null || root.getRawFragment() != null
                || root.getRawUserInfo() != null) {
            throw new IllegalArgumentException("Unsupported security-admin-console root URL");
        }
        String rootPath = root.getRawPath();
        if (rootPath == null || rootPath.isEmpty()) {
            return servedPath;
        }
        // Native resolution concatenates these strings without normalizing slashes or replacing the root path.
        if (rootPath.endsWith("/") || !servedPath.startsWith(rootPath + "/")) {
            throw new IllegalArgumentException("The security-admin-console root path must match the served admin path without a trailing slash");
        }
        return servedPath.substring(rootPath.length());
    }
}
