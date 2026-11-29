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
package us.illimite.keycloak.idpsetup.controller;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;

import org.keycloak.Config;
import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.headers.SecurityHeadersProvider;
import org.keycloak.models.BrowserSecurityHeaders;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.urls.UrlType;
import org.keycloak.util.JsonSerialization;
import org.keycloak.common.util.Time;
import org.keycloak.common.util.SecretGenerator;

import org.jboss.logging.Logger;

import us.illimite.keycloak.idpsetup.client.AdminConsoleRedirect;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupActivationRequest;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupDraftCorrectionRequest;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupDraftRequest;
import us.illimite.keycloak.idpsetup.representations.SetupExchangeRequest;
import us.illimite.keycloak.idpsetup.representations.SetupExchangeResponse;
import us.illimite.keycloak.idpsetup.rest.SetupAppRealmResourceProvider;
import us.illimite.keycloak.idpsetup.security.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.security.SessionRateBudget;
import us.illimite.keycloak.idpsetup.security.SetupRateLimiter;
import us.illimite.keycloak.idpsetup.security.SetupSession;
import us.illimite.keycloak.idpsetup.security.SetupSessionCookies;
import us.illimite.keycloak.idpsetup.security.SetupSessionService;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupService;
import us.illimite.keycloak.idpsetup.service.SetupLinkProvisioningService;

/**
 * Public, session-scoped endpoints driving the external self-service identity provider setup flow, plus the
 * HTML shell and static assets that bootstrap the setup wizard single-page app.
 * <p>
 * Mounted under {@code /realms/{realm}/idp-setup} (via {@link SetupAppRealmResourceProvider}). A raw setup
 * capability opens an idle-limited session through {@code /exchange}; later JSON requests require its scoped HttpOnly
 * cookie and, for mutations, a session-bound CSRF token. No response exposes the organization id, the realm IdP
 * list, or admin navigation.
 * <p>
 * The wizard is a self-contained single-page app bundled into this extension JAR under {@code /idp-setup-ui/};
 * it is served directly here (no theme / FreeMarker dependency), so the extension needs no core theme type.
 */
public class SetupAppResource {

    private static final Logger logger = Logger.getLogger(SetupAppResource.class);

    /** Classpath root (inside the JAR) holding the built wizard SPA. */
    private static final String UI_RESOURCE_ROOT = "idp-setup-ui";

    /** Classpath root (inside the JAR) holding the built admin panel SPA, served under {@code admin/}. */
    private static final String ADMIN_UI_RESOURCE_ROOT = "idp-setup-admin-ui";

    private final KeycloakSession session;

    public SetupAppResource(KeycloakSession session) {
        this.session = session;
    }

    /**
     * Reserved single-segment value under this resource that serves the admin panel shell instead of a
     * setup-session lookup (see {@link #getContext} and {@link #serveAdminShell}).
     */
    static final String ADMIN_SEGMENT = "admin";
    static final String SESSION_SEGMENT = "session";
    static final String CSRF_HEADER = "X-IDP-Setup-CSRF";
    static final String RECOVERY_HEADER = "X-IDP-Setup-Recover";

    /**
     * Renders the setup wizard HTML shell at {@code /realms/{realm}/idp-setup}. The raw capability arrives only
     * in the URL fragment, so it is never visible to this request or injected into the page.
     */
    @GET
    @Produces(MediaType.TEXT_HTML)
    public Response getSetupApp() throws IOException {
        RealmModel realm = session.getContext().getRealm();

        URI frontendBase = session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
        String serverBaseUrl = frontendBase.toString().replaceFirst("/+$", "");
        String appBaseHref = KeycloakUriBuilder.fromUri(frontendBase)
                .path("realms/{realm}/idp-setup/")
                .build(realm.getName()).toString();

        String nonce = SecretGenerator.getInstance().generateBase64SecureId(16).replace("=", "");
        try (InputStream in = SpaResources.classpath(UI_RESOURCE_ROOT + "/index.html")) {
            if (in == null) {
                return harden(Response.status(Response.Status.NOT_FOUND)
                        .type(MediaType.TEXT_PLAIN)
                        .entity("Setup wizard UI is not bundled in this build.")
                        .build());
            }
            String html = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            String injected = injectBootstrap(html, appBaseHref, serverBaseUrl, realm.getName(), nonce);
            return hardenHtml(Response.ok(injected, MediaType.TEXT_HTML_TYPE).build(), nonce);
        }
    }

    /** Opens a valid invitation or resumes its current browser session. */
    @POST
    @Path("exchange")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response exchange(InputStream input) {
        return handle(() -> {
            requireRateLimit("exchange", DeploymentPolicy.fromEnvironment().exchangeRateLimit());
            SetupExchangeRequest request = readJson(input, 4 * 1024, SetupExchangeRequest.class);
            String ticket = request == null ? null : request.getTicket();
            var link = service().prepareSessionExchange(SetupSessionService.capabilityHash(ticket));
            if (link.getExchangedAt() != null) {
                var cookie = session.getContext().getRequestHeaders().getCookies().get(SetupSessionCookies.name(link.getId()));
                if (cookie == null) throw new IdentityProviderSetupException("setup_session_in_use",
                        "Setup is open in another browser", Response.Status.NOT_FOUND);
                var recovered = sessions().recover(cookie == null ? null : cookie.getValue(), Time::currentTime);
                requireContext(link.getId(), recovered.contextId());
                return Response.ok(new SetupExchangeResponse(recovered.csrfToken(), recovered.expiresAt(), recovered.contextId())).build();
            }
            SetupSessionService.ExchangeResult result = sessions().exchange(
                    ticket, Time.currentTime());
            SetupSession exchanged = sessions().require(result.sessionToken(), Time::currentTime);
            service().recordLinkExchange(exchanged.linkId());
            return Response.ok(new SetupExchangeResponse(result.csrfToken(), result.expiresAt(), result.contextId()))
                    .cookie(sessionCookie(result.contextId(), result.sessionToken(), result.expiresAt()))
                    .build();
        });
    }

    /**
     * Serves static assets (JS/CSS/fonts) for <b>both</b> SPAs. The wizard and the admin panel share this one
     * route because Keycloak registers only a single {@code RealmResourceProvider} per extension JAR (a second
     * one is silently dropped at runtime) and RESTEasy Reactive will not match an additional literal sub-path
     * added to this resource - only the wizard's original {@code assets/{path:.*}} catch-all is honoured. Vite
     * content-hashes every filename, so the two bundles never collide; a file absent from the wizard bundle is
     * looked up in the admin bundle.
     */
    @GET
    @Path("assets/{path:.*}")
    @Produces(MediaType.WILDCARD)
    public Response getAsset(@PathParam("path") String path) throws IOException {
        Response wizard = SpaResources.serveAsset(UI_RESOURCE_ROOT, path);
        if (wizard.getStatus() == Response.Status.NOT_FOUND.getStatusCode()) {
            Response admin = SpaResources.serveAsset(ADMIN_UI_RESOURCE_ROOT, path);
            if (admin.getStatus() != Response.Status.NOT_FOUND.getStatusCode()) {
                return admin;
            }
        }
        return wizard;
    }

    @GET
    @Path("brand-assets/{id}")
    @Produces({"image/png", "image/jpeg"})
    public Response getBrandAsset(@PathParam("id") String id) {
        return handle(() -> {
            try {
                var asset = new us.illimite.keycloak.idpsetup.profile.SetupProfileService(
                        session, session.getContext().getRealm()).publicAsset(id);
                return Response.ok(asset.bytes(), asset.mimeType()).header("X-Content-Type-Options", "nosniff").build();
            } catch (us.illimite.keycloak.idpsetup.profile.SetupProfileService.ProfileNotFoundException error) {
                return Response.status(Response.Status.NOT_FOUND).build();
            }
        });
    }

    /**
     * Serves the admin panel HTML shell (a second, self-contained SPA bundled under {@code /idp-setup-admin-ui/}
     * for administrators to manage setup links), reached at {@code /realms/{realm}/idp-setup/admin}.
     * <p>
     * It is served from the wizard's resource - not its own route - because Keycloak registers only a single
     * {@code RealmResourceProvider} per extension JAR, and RESTEasy Reactive does not match additional sub-paths
     * added to this resource (a sibling literal route is dropped; every single segment is routed through
     * {@code {context}}). So the panel rides on the routes that already work: the shell via the {@code {context}}
     * route with the reserved {@link #ADMIN_SEGMENT} value (see {@link #getContext}), and its assets via the
     * shared {@link #getAsset} catch-all (its {@code <base href>} is the {@code /idp-setup/} root).
     * <p>
     * The shell is unauthenticated static content (like the Admin Console's own files); all privileged actions go
     * through the token-gated admin REST API. Serving it also registers this URL as a redirect URI on the
     * built-in {@code security-admin-console} client so the SPA can log the admin in via {@code keycloak-js}.
     */
    private Response serveAdminShell() throws IOException {
        RealmModel realm = session.getContext().getRealm();
        try {
            AdminConsoleRedirect.ensure(session, realm);
        } catch (AdminConsoleRedirect.RemovedByAdministratorException removed) {
            return harden(Response.status(Response.Status.CONFLICT)
                    .type(MediaType.TEXT_PLAIN_TYPE)
                    .entity("This panel's redirect URI was removed from the native security-admin-console client, which disables the panel for this realm. To enable it again, add the panel URL and its /* pattern back to that client's valid redirect URIs.")
                    .build());
        } catch (IllegalArgumentException unsupported) {
            return harden(Response.status(Response.Status.CONFLICT)
                    .type(MediaType.TEXT_PLAIN_TYPE)
                    .entity("The native security-admin-console root URL must match the served IdP administration path and must not end in a slash. Review that client's root URL in the native console.")
                    .build());
        }

        URI frontendBase = session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
        String serverBaseUrl = frontendBase.toString().replaceFirst("/+$", "");
        String appBaseHref = KeycloakUriBuilder.fromUri(frontendBase)
                .path("realms/{realm}/idp-setup/")
                .build(realm.getName()).toString();

        String nonce = SecretGenerator.getInstance().generateBase64SecureId(16).replace("=", "");
        try (InputStream in = SpaResources.classpath(ADMIN_UI_RESOURCE_ROOT + "/index.html")) {
            if (in == null) {
                return harden(Response.status(Response.Status.NOT_FOUND)
                        .type(MediaType.TEXT_PLAIN)
                        .entity("Admin panel UI is not bundled in this build.")
                        .build());
            }
            String html = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            String injected = injectAdminBootstrap(html, appBaseHref, serverBaseUrl, realm.getName(), nonce);
            return hardenHtml(Response.ok(injected, MediaType.TEXT_HTML_TYPE).build(), nonce);
        }
    }

    // The admin panel shell is served at the reserved single-segment path {@code /idp-setup/admin}, handled here
    // because RESTEasy Reactive routes every single segment through the {context} template (a sibling literal
    // route is not matched). Only the reserved admin and session segments are supported.
    @GET
    @Path("{context}")
    @Produces({ MediaType.APPLICATION_JSON, MediaType.TEXT_HTML })
    public Response getContext(@PathParam("context") String context) throws IOException {
        if (ADMIN_SEGMENT.equals(context)) {
            return serveAdminShell();
        }
        if (SESSION_SEGMENT.equals(context)) {
            return handle(() -> {
                requireSessionRateLimit();
                SetupSession resolved = requireSession();
                return Response.ok(service().getContextForLink(resolved.linkId())).build();
            });
        }
        return handle(() -> {
            throw new SetupSessionService.InvalidCapabilityException();
        });
    }

    /** Same-origin bootstrap for an already exchanged, unexpired browser session. */
    @GET
    @Path("session/bootstrap")
    @Produces(MediaType.APPLICATION_JSON)
    public Response recoverSession(@HeaderParam(RECOVERY_HEADER) String recoverHeader,
            @HeaderParam("Origin") String origin,
            @HeaderParam("Sec-Fetch-Site") String fetchSite) {
        return handle(() -> {
            requireSessionRateLimit();
            if (!"1".equals(recoverHeader)
                    || (fetchSite != null && !"same-origin".equals(fetchSite))
                    || (origin != null && !sameFrontendOrigin(origin))) {
                throw new SetupSessionService.InvalidCapabilityException();
            }
            var selected = selectedCookie();
            SetupSessionService.RecoveryResult recovered = sessions().recover(selected.token(), Time::currentTime);
            requireContext(selected.contextId(), recovered.contextId());
            requireSetupBudget(recovered.contextId());
            return Response.ok(new SetupExchangeResponse(recovered.csrfToken(), recovered.expiresAt(), recovered.contextId())).build();
        });
    }

    @POST
    @Path("session/activity")
    public Response activity(@HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            var selected = selectedCookie();
            var renewed = sessions().activity(selected.token(), csrfToken, Time::currentTime);
            requireContext(selected.contextId(), renewed.linkId());
            requireSetupBudget(renewed.linkId());
            return Response.noContent().cookie(sessionCookie(renewed.linkId(), selected.token(), renewed.expiresAt())).build();
        });
    }

    private NewCookie sessionCookie(String contextId, String token, int expiresAt) {
        return new NewCookie.Builder(SetupSessionCookies.name(contextId)).value(token)
                .path(sessionCookiePath()).httpOnly(true).secure(requireSecureCookie())
                .sameSite(NewCookie.SameSite.LAX).maxAge(Math.max(0, expiresAt - Time.currentTime())).build();
    }

    private boolean sameFrontendOrigin(String origin) {
        try {
            URI candidate = URI.create(origin);
            URI expected = session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
            return candidate.getHost() != null && candidate.getUserInfo() == null
                    && candidate.getRawQuery() == null && candidate.getRawFragment() == null
                    && (candidate.getRawPath() == null || candidate.getRawPath().isEmpty())
                    && expected.getScheme().equalsIgnoreCase(candidate.getScheme())
                    && expected.getHost().equalsIgnoreCase(candidate.getHost())
                    && originPort(expected) == originPort(candidate);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static int originPort(URI origin) {
        return origin.getPort() >= 0 ? origin.getPort() : "https".equalsIgnoreCase(origin.getScheme()) ? 443 : 80;
    }

    @GET
    @Path("session/registration/{providerType}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response registration(@PathParam("providerType") String providerType) {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSession();
            return Response.ok(service().getRegistrationForLink(resolved.linkId(), providerType)).build();
        });
    }

    @POST
    @Path("session/import-metadata")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response importMetadata(InputStream input, @HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSessionCsrf(csrfToken);
            us.illimite.keycloak.idpsetup.representations.MetadataImportRequest request;
            try {
                request = StrictSetupRequest.read(input, 4096,
                        us.illimite.keycloak.idpsetup.representations.MetadataImportRequest.class);
            } catch (StrictSetupRequest.BoundedRequestException invalid) {
                throw new IdentityProviderSetupException("request_too_large", "Request body is too large", Response.Status.REQUEST_ENTITY_TOO_LARGE);
            } catch (IllegalArgumentException invalid) {
                throw new IdentityProviderSetupException("invalid_request", "Request body is not valid JSON", Response.Status.BAD_REQUEST);
            }
            return Response.ok(service().importMetadataForLink(resolved.linkId(), request)).build();
        });
    }

    @POST
    @Path("session/draft")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response createDraft(InputStream input, @HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            IdentityProviderSetupDraftRequest request = readJson(
                    input, 256 * 1024, IdentityProviderSetupDraftRequest.class);
            SetupSession resolved = requireSessionCsrf(csrfToken);
            return Response.ok(service().createDraftForLink(resolved.linkId(),
                    request == null ? new IdentityProviderSetupDraftRequest() : request)).build();
        });
    }

    @GET
    @Path("session/draft")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getDraft() {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSession();
            return Response.ok(service().getDraftById(resolved.linkId())).build();
        });
    }

    @GET
    @Path("session/target-inspection")
    @Produces(MediaType.APPLICATION_JSON)
    public Response targetInspection() {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSession();
            return Response.ok(service().inspectTargetForLink(resolved.linkId())).build();
        });
    }

    @PUT
    @Path("session/draft")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response correctDraft(InputStream input,
            @HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSessionCsrf(csrfToken);
            IdentityProviderSetupDraftCorrectionRequest request;
            try { request = StrictSetupRequest.read(input, 256 * 1024, IdentityProviderSetupDraftCorrectionRequest.class); }
            catch (StrictSetupRequest.BoundedRequestException invalid) {
                throw new IdentityProviderSetupException("request_too_large", "Request body is too large", Response.Status.REQUEST_ENTITY_TOO_LARGE);
            } catch (IllegalArgumentException invalid) {
                throw new IdentityProviderSetupException("invalid_request", "Request body is not valid JSON", Response.Status.BAD_REQUEST);
            }
            return Response.ok(service().correctDraftById(resolved.linkId(), request)).build();
        });
    }

    @POST
    @Path("session/test")
    @Produces(MediaType.APPLICATION_JSON)
    public Response startTest(@HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSessionCsrf(csrfToken);
            return Response.ok(service().startTestForLink(resolved.linkId())).build();
        });
    }

    @POST
    @Path("session/activate")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response activate(InputStream input, @HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            IdentityProviderSetupActivationRequest request = readJson(
                    input, 4 * 1024, IdentityProviderSetupActivationRequest.class);
            SetupSession resolved = requireSessionCsrf(csrfToken);
            return Response.ok(service().activateForLink(resolved.linkId(),
                    request == null ? new IdentityProviderSetupActivationRequest() : request)).build();
        });
    }

    @POST
    @Path("session/provisioning")
    @Produces(MediaType.APPLICATION_JSON)
    public Response provisioning(@HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSessionCsrf(csrfToken);
            return Response.ok(new SetupLinkProvisioningService(session).acceptOffer(resolved.linkId())).build();
        });
    }

    @POST
    @Path("session/cancel")
    public Response cancel(@HeaderParam(CSRF_HEADER) String csrfToken) {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSessionCsrf(csrfToken);
            service().cancelForLink(resolved.linkId());
            return Response.noContent().build();
        });
    }

    /**
     * Returns the latest transient-identifier probe verdict for this link. The wizard polls this after each test
     * login (the login itself is intercepted by the probe-only flow and never creates a user).
     */
    @GET
    @Path("session/probe-result")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getProbeResult() {
        return handle(() -> {
            requireSessionRateLimit();
            SetupSession resolved = requireSession();
            return Response.ok(service().getProbeResultForLink(resolved.linkId())).build();
        });
    }

    private IdentityProviderSetupService service() {
        return new IdentityProviderSetupService(session);
    }

    private <T> T readJson(InputStream input, int maxBytes, Class<T> type) {
        try {
            return BoundedJsonRequestReader.read(input, maxBytes, type);
        } catch (BoundedJsonRequestReader.RequestTooLargeException e) {
            throw new IdentityProviderSetupException(
                    "request_too_large", "Request body is too large", Response.Status.REQUEST_ENTITY_TOO_LARGE);
        } catch (IOException e) {
            throw new IdentityProviderSetupException(
                    "invalid_request", "Request body is not valid JSON", Response.Status.BAD_REQUEST);
        }
    }

    private void requireRateLimit(String category, int limit) {
        String realmId = session.getContext().getRealm().getId();
        if (!new SetupRateLimiter(session, category, limit)
                .tryAcquire(realmId, Time.currentTime())) {
            throw new IdentityProviderSetupException(
                    "rate_limit_exceeded", "Too many requests", Response.Status.TOO_MANY_REQUESTS);
        }
    }

    /** Aggregate ceiling for the source address, checked before any session lookup. */
    private void requireSessionRateLimit() {
        sessionBudget().requireAddress();
    }

    /** Per-setup budget, charged only once a real browser session has been resolved. */
    private void requireSetupBudget(String linkId) {
        sessionBudget().requireSession(linkId);
    }

    SessionRateBudget sessionBudget() {
        DeploymentPolicy policy = DeploymentPolicy.fromEnvironment();
        String realmId = session.getContext().getRealm().getId();
        return new SessionRateBudget(
                (category, limit) -> new SetupRateLimiter(session, category, limit).tryAcquire(realmId, Time.currentTime()),
                (category, limit) -> new SetupRateLimiter(session, category, limit).tryAcquireForSession(realmId, Time.currentTime()),
                policy.sessionAddressRateLimit(), policy.sessionRateLimit());
    }

    private SetupSessionService sessions() {
        return new SetupSessionService(session);
    }

    private SetupSession requireSession() {
        var selected = selectedCookie();
        var resolved = sessions().require(selected.token(), Time::currentTime);
        requireContext(selected.contextId(), resolved.linkId());
        requireSetupBudget(resolved.linkId());
        return resolved;
    }

    private SetupSession requireSessionCsrf(String csrfToken) {
        var selected = selectedCookie();
        var resolved = sessions().requireCsrf(selected.token(), csrfToken, Time::currentTime);
        requireContext(selected.contextId(), resolved.linkId());
        requireSetupBudget(resolved.linkId());
        return resolved;
    }

    private SetupSessionCookies.Selection selectedCookie() {
        var headers = session.getContext().getRequestHeaders();
        return SetupSessionCookies.select(headers.getHeaderString(SetupSessionCookies.CONTEXT_HEADER), headers.getCookies());
    }

    private static void requireContext(String selected, String resolved) {
        if (!resolved.equals(selected)) throw new SetupSessionService.InvalidCapabilityException();
    }

    private String sessionCookiePath() {
        return KeycloakUriBuilder.fromUri(session.getContext().getUri().getBaseUri())
                .path("realms").path(session.getContext().getRealm().getName())
                .path("idp-setup").build().getRawPath();
    }

    private boolean requireSecureCookie() {
        DeploymentPolicy policy = DeploymentPolicy.fromEnvironment();
        String host = session.getContext().getUri().getRequestUri().getHost();
        boolean loopback = "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host) || "::1".equals(host);
        boolean https = "https".equalsIgnoreCase(
                session.getContext().getUri(UrlType.FRONTEND).getBaseUri().getScheme());
        return https || !(policy.developmentMode() && loopback);
    }

    private static Response harden(Response response) {
        return Response.fromResponse(response)
                .header("Cache-Control", "no-store")
                .header("Pragma", "no-cache")
                .header("Referrer-Policy", "no-referrer")
                .header("X-Content-Type-Options", "nosniff")
                .header("X-Frame-Options", "DENY")
                .header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
                .build();
    }

    private Response hardenHtml(Response response, String nonce) {
        session.getProvider(SecurityHeadersProvider.class).options().skipHeaders();
        String csp = "default-src 'none'; script-src 'self' 'nonce-" + nonce
                + "'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; "
                + "frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
        Response.ResponseBuilder hardened = Response.fromResponse(harden(response))
                .header("Content-Security-Policy", csp);
        inheritRealmHeader(hardened, BrowserSecurityHeaders.STRICT_TRANSPORT_SECURITY);
        inheritRealmHeader(hardened, BrowserSecurityHeaders.X_ROBOTS_TAG);
        inheritRealmHeader(hardened, BrowserSecurityHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY);
        return hardened.build();
    }

    private void inheritRealmHeader(Response.ResponseBuilder response, BrowserSecurityHeaders header) {
        String value = session.getContext().getRealm().getBrowserSecurityHeaders()
                .getOrDefault(header.getKey(), header.getDefaultValue());
        if (value != null && !value.isBlank()) {
            response.header(header.getHeaderName(), value);
        }
    }

    private static String correlationId() {
        return SecretGenerator.getInstance().generateBase64SecureId(16).replace("=", "");
    }

    static String publicDescription(IdentityProviderSetupException error) {
        return switch (error.getError()) {
            case "ambiguous_setup_session" -> "More than one setup is open. Reopen the saved URL for the connection you want to resume.";
            case "invalid_setup_session" -> "This setup link or session is unavailable. Completed links cannot be reused. If setup is unfinished, reopen the original invitation or request a new link.";
            case "setup_session_in_use" -> "Setup is open in another browser. Continue there, or reopen this invitation after it becomes inactive.";
            case "retired_domain_policy" ->
                    "This invitation uses retired DNS verification settings. Ask the person who sent it for a new setup link.";
            case "retired_activation_policy" ->
                    "This invitation uses an unsupported activation policy. Ask the person who sent it for a new setup link.";
            case "retired_oidc_authentication" ->
                    "This invitation uses an unsupported OIDC authentication method. Ask the person who sent it for a new setup link.";
            case "untested_risk_acknowledgement_required" ->
                    "Activation without a successful test requires explicit risk acknowledgement";
            case "two_successful_tests_required" ->
                    "Complete two successful sign-in tests as the same user before activating this connection.";
            case "update_test_required" ->
                    "Complete a successful sign-in test through the updated connection before applying it.";
            case "unsafe_first_broker_login_flow" ->
                    "This realm links existing accounts automatically for new connections. Ask a realm owner to require account verification in its first broker login flow.";
            case "invalid_display_name" ->
                    "Use a display name of up to 100 visible characters.";
            case "request_too_large" -> "Request body is too large";
            case "rate_limit_exceeded" -> "Too many requests";
            case "metadata_fetch_failed" -> "The provider document could not be fetched. Check the URL or upload the document.";
            case "metadata_fetch_timeout" -> "The provider did not respond in time. Try again or upload the document.";
            case "metadata_fetch_busy" -> "Document import is busy. Try again shortly.";
            case "metadata_response_too_large", "metadata_too_large", "discovery_too_large" -> "The provider document is too large.";
            case "invalid_saml_metadata" -> "The URL must return valid SAML identity provider metadata.";
            case "invalid_oidc_discovery" -> "The URL must return valid OpenID configuration JSON.";
            case "invalid_url", "invalid_scheme", "prohibited_address", "unresolved_host" -> "The provider URL is not permitted or could not be resolved.";
            case "invalid_request_binding" -> "Choose HTTP Redirect or HTTP POST for SAML requests.";
            case "organization_required" -> "This setup profile requires an organization for domain verification. Choose an organization or a profile without domain requirements.";
            case "maintenance_endpoint_origin_changed" -> "Keep this endpoint's current scheme, host and port. Ask a realm owner to configure a different server in Keycloak.";
            case "invalid_request", "bad_request" -> "The request is invalid";
            case "conflict" -> "The setup operation conflicts with its current state";
            case "gone" -> "The setup link is no longer available";
            default -> "The setup request could not be completed";
        };
    }

    /**
     * Inline mapping of the service's domain exception to an HTTP response (the extension does not register a
     * global JAX-RS exception mapper. These factory-constructed resources intentionally avoid {@code @Provider},
     * which would make Quarkus treat their runtime-supplied constructor arguments as CDI injection points.
     */
    private Response handle(Supplier<Response> action) {
        try {
            return harden(action.get());
        } catch (IdentityProviderSetupException e) {
            if (!(e instanceof IdentityProviderSetupException.ExpiredAfterCleanup)) {
                session.getTransactionManager().setRollbackOnly();
            }
            String correlationId = correlationId();
            logger.warnf("Setup request denied correlationId=%s error=%s", correlationId, e.getError());
            Response.ResponseBuilder response = Response.status(e.getStatus())
                    .type(MediaType.APPLICATION_JSON_TYPE)
                    .entity(new ErrorBody(e.getError(), publicDescription(e), correlationId));
            if (e.getStatus() == Response.Status.TOO_MANY_REQUESTS) {
                response.header("Retry-After", SetupRateLimiter.WINDOW_SECONDS);
            }
            return harden(response.build());
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            String correlationId = correlationId();
            logger.errorf(e, "Unexpected setup request failure correlationId=%s", correlationId);
            return harden(Response.status(Response.Status.INTERNAL_SERVER_ERROR)
                    .type(MediaType.APPLICATION_JSON_TYPE)
                    .entity(new ErrorBody("internal_error", "The request could not be completed", correlationId))
                    .build());
        }
    }

    private String injectBootstrap(
            String html, String appBaseHref, String serverBaseUrl, String realm, String nonce) {
        String config;
        try {
            config = escapeForScript(JsonSerialization.writeValueAsString(new Bootstrap(serverBaseUrl, realm)));
        } catch (IOException e) {
            config = "{}";
        }
        String head = "<base href=\"" + escapeAttr(appBaseHref) + "\">"
                + "<script nonce=\"" + nonce + "\">window.__IDP_SETUP_CONFIG__=" + config + ";</script>";
        int idx = html.indexOf("<head>");
        if (idx >= 0) {
            int insertAt = idx + "<head>".length();
            return html.substring(0, insertAt) + head + html.substring(insertAt);
        }
        // No <head> (unexpected) - prepend so the app can still read its config.
        return head + html;
    }

    private String injectAdminBootstrap(
            String html, String appBaseHref, String serverBaseUrl, String realm, String nonce) {
        String config;
        try {
            // The panel authenticates against the realm it is served from (loginRealm). The master panel runs in
            // multi-realm mode: its security-admin-console token carries the cross-realm {realm}-realm roles, so it
            // can manage every realm and shows a realm switcher.
            boolean multiRealm = Config.getAdminRealm().equals(realm);
            config = escapeForScript(JsonSerialization.writeValueAsString(
                    new AdminBootstrap(serverBaseUrl, realm, AdminConsoleRedirect.ADMIN_CONSOLE_CLIENT_ID, multiRealm)));
        } catch (IOException e) {
            config = "{}";
        }
        String head = "<base href=\"" + escapeAttr(appBaseHref) + "\">"
                + "<script nonce=\"" + nonce + "\">window.__IDP_ADMIN_CONFIG__=" + config + ";</script>";
        int idx = html.indexOf("<head>");
        if (idx >= 0) {
            int insertAt = idx + "<head>".length();
            return html.substring(0, insertAt) + head + html.substring(insertAt);
        }
        return head + html;
    }

    private static String escapeAttr(String value) {
        return value.replace("\"", "%22");
    }

    /**
     * Escapes a JSON string for safe embedding inside an inline {@code <script>} element. JSON encoding alone does
     * not escape {@code <}, so a value containing {@code </script>} (e.g. a crafted realm name) could otherwise
     * break out of the script context. Replacing {@code <}, {@code >} and {@code &} with their {@code \\uXXXX}
     * forms keeps the payload valid JSON while making script-context breakout impossible.
     */
    private static String escapeForScript(String json) {
        return json.replace("<", "\\u003C").replace(">", "\\u003E").replace("&", "\\u0026");
    }

    /** Bootstrap config injected into the wizard shell as {@code window.__IDP_SETUP_CONFIG__}. */
    public static final class Bootstrap {
        public String serverBaseUrl;
        public String realm;

        public Bootstrap() {
        }

        public Bootstrap(String serverBaseUrl, String realm) {
            this.serverBaseUrl = serverBaseUrl;
            this.realm = realm;
        }
    }

    /** Bootstrap config injected into the admin panel shell as {@code window.__IDP_ADMIN_CONFIG__}. */
    public static final class AdminBootstrap {
        public String serverBaseUrl;
        /** Realm the panel authenticates against (the realm it is served from). */
        public String loginRealm;
        public String clientId;
        /** True on the master panel: enables the realm switcher and cross-realm management. */
        public boolean multiRealm;

        public AdminBootstrap() {
        }

        public AdminBootstrap(String serverBaseUrl, String loginRealm, String clientId, boolean multiRealm) {
            this.serverBaseUrl = serverBaseUrl;
            this.loginRealm = loginRealm;
            this.clientId = clientId;
            this.multiRealm = multiRealm;
        }
    }

    /** JSON error body returned to the wizard for a domain failure. */
    public static final class ErrorBody {
        public String error;
        public String errorDescription;
        public String correlationId;

        public ErrorBody() {
        }

        public ErrorBody(String error, String errorDescription) {
            this(error, errorDescription, null);
        }

        public ErrorBody(String error, String errorDescription, String correlationId) {
            this.error = error;
            this.errorDescription = errorDescription;
            this.correlationId = correlationId;
        }
    }
}
