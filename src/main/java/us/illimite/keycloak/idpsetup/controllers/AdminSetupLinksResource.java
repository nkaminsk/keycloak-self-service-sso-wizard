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
package us.illimite.keycloak.idpsetup.controllers;

import java.io.IOException;
import java.io.InputStream;
import java.util.function.Supplier;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;

import org.jboss.logging.Logger;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.AddConnectionOrganizationsRequest;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupLinkRepresentation;
import us.illimite.keycloak.idpsetup.models.api.SetupErrorResponse;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkAccessResponse;
import us.illimite.keycloak.idpsetup.providers.rest.AdminSetupLinksResourceProvider;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.security.SetupLinkAuthorization;
import us.illimite.keycloak.idpsetup.services.invitations.IdentityProviderSetupService;

/**
 * Admin endpoints for managing self-service identity provider setup links.
 * <p>
 * Mounted under {@code /admin/realms/{realm}/idp-setup-links} (via {@link AdminSetupLinksResourceProvider}). All
 * delegated endpoints require the plugin-specific {@code manage-idp-setup-links} role plus organization FGAP;
 * realm-wide operations require platform administration. The opaque token is only ever returned in the response
 * to the creation request.
 */
public class AdminSetupLinksResource {

    private static final Logger logger = Logger.getLogger(AdminSetupLinksResource.class);

    private final KeycloakSession session;
    private final AdminPermissionEvaluator auth;
    private final AdminEventBuilder adminEvent;

    public AdminSetupLinksResource(KeycloakSession session, AdminPermissionEvaluator auth, AdminEventBuilder adminEvent) {
        this.session = session;
        this.auth = auth;
        this.adminEvent = adminEvent.resource(ResourceType.IDENTITY_PROVIDER);
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response create(InputStream input) {
        return handle(() -> {
            CreateIdentityProviderSetupLinkRequest body = readJson(input);
            SetupLinkActor actor = actorForManage();
            IdentityProviderSetupLinkRepresentation created = new IdentityProviderSetupService(session)
                    .createSetupLink(body, actor);

            adminEvent.operation(OperationType.CREATE)
                    .resourcePath(session.getContext().getUri(), created.getId())
                    .representation(sanitize(created))
                    .success();

            return Response.created(session.getContext().getUri().getAbsolutePathBuilder().path(created.getId()).build())
                    .entity(created)
                    .type(MediaType.APPLICATION_JSON_TYPE)
                    .build();
        });
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response list(
            @QueryParam("first") Integer first,
            @QueryParam("max") Integer max,
            @QueryParam("status") String status,
            @QueryParam("organizationId") String organizationId,
            @QueryParam("realmOnly") Boolean realmOnly,
            @QueryParam("connectionId") String connectionId,
            @QueryParam("activeOnly") Boolean activeOnly) {
        return handle(() -> Response.ok(new IdentityProviderSetupService(session)
                .listSetupLinks(actorForManage(), first, max, status, organizationId, realmOnly, connectionId, activeOnly)).build());
    }

    public Response list(Integer first, Integer max, String status, String organizationId, Boolean realmOnly,
            String connectionId) {
        return list(first, max, status, organizationId, realmOnly, connectionId, false);
    }

    public Response list(Integer first, Integer max, String status) {
        return list(first, max, status, null, false, null);
    }

    @GET
    @Path("capabilities")
    @Produces(MediaType.APPLICATION_JSON)
    public Response capabilities() {
        return handle(() -> {
            actorForManage().requirePlatformAdmin();
            return Response.ok(java.util.Map.of("setupProbeClientVersion", "2")).build();
        });
    }

    @GET @Path("access") @Produces(MediaType.APPLICATION_JSON)
    public Response access() {
        return handle(() -> {
            var actor = actorForManage();
            return Response.ok(new SetupLinkAccessResponse(actor.platformAdmin(),
                    SetupLinkAuthorization.permitsRealmWide(DeploymentPolicy.fromEnvironment(), actor),
                    us.illimite.keycloak.idpsetup.security.OrganizationSupport.available(session),
                    us.illimite.keycloak.scim.config.ProvisioningFeature.available(session) && actor.platformAdmin() && actor.userManager()))
                    .build();
        });
    }

    @Path("configuration")
    public SetupConfigurationResource configuration() {
        return new SetupConfigurationResource(session,this::actorForManage,this::handle,adminEvent);
    }

    @Path("workspace")
    public SetupWorkspaceResource workspace() {
        return new SetupWorkspaceResource(session, auth, this::handle, this::actorForManage, adminEvent);
    }

    @GET
    @Path("organizations")
    @Produces(MediaType.APPLICATION_JSON)
    public Response organizations(
            @QueryParam("first") Integer first,
            @QueryParam("max") Integer max,
            @QueryParam("search") String search, @QueryParam("after") String after) {
        return handle(() -> Response.ok(new IdentityProviderSetupService(session)
                .listOrganizations(actorForManage(), search, first, max, after)).build());
    }

    public Response organizations(Integer first, Integer max, String search) {
        return organizations(first, max, search, null);
    }
    public Response organizations(Integer first, Integer max) {
        return organizations(first, max, null);
    }

    @GET
    @Path("connections")
    @Produces(MediaType.APPLICATION_JSON)
    public Response connections(
            @QueryParam("organizationId") String organizationId,
            @QueryParam("realmOnly") Boolean realmOnly,
            @QueryParam("search") String search,
            @QueryParam("first") Integer first,
            @QueryParam("max") Integer max) {
        return handle(() -> Response.ok(new IdentityProviderSetupService(session)
                .listConnections(actorForManage(), organizationId, realmOnly, search, first, max)).build());
    }

    @POST @Path("connections/{id}/organizations")
    @Consumes(MediaType.APPLICATION_JSON) @Produces(MediaType.APPLICATION_JSON)
    public Response addConnectionOrganizations(@PathParam("id") String id, InputStream input) {
        return handle(() -> {
            SetupLinkActor actor = actorForManage();
            AddConnectionOrganizationsRequest request;
            try { request = StrictSetupRequest.read(input, 32 * 1024, AddConnectionOrganizationsRequest.class); }
            catch (StrictSetupRequest.BoundedRequestException e) {
                throw new IdentityProviderSetupException("request_too_large", "Request body is too large", Response.Status.REQUEST_ENTITY_TOO_LARGE);
            } catch (IllegalArgumentException e) {
                throw new IdentityProviderSetupException("invalid_request", "Invalid organization association request", Response.Status.BAD_REQUEST);
            }
            var updated = new IdentityProviderSetupService(session).addConnectionOrganizations(id, request.organizationIds(), actor);
            adminEvent.operation(OperationType.UPDATE).resourcePath(session.getContext().getUri()).success();
            return Response.ok(updated).build();
        });
    }

    @POST @Path("connections/{id}/provisioning/disable")
    public Response disableProvisioning(@PathParam("id") String id, @QueryParam("provisioningConnectionId") String expectedConnectionId) {
        return handle(() -> {
            SetupLinkActor actor = actorForManage();
            var progress = new IdentityProviderSetupService(session).disableConnectionProvisioning(id, expectedConnectionId, actor, adminEvent);
            adminEvent.operation(OperationType.UPDATE).resourcePath(session.getContext().getUri()).success();
            return progress.isEmpty() ? Response.noContent().build() : Response.accepted(progress.get())
                    .type(jakarta.ws.rs.core.MediaType.APPLICATION_JSON_TYPE).build();
        });
    }

    @GET
    @Path("targets")
    @Produces(MediaType.APPLICATION_JSON)
    public Response targets(
            @QueryParam("search") String search, @QueryParam("after") String after,
            @QueryParam("organizationId") String organizationId,
            @QueryParam("first") Integer first,
            @QueryParam("max") Integer max) {
        return handle(() -> Response.ok(new IdentityProviderSetupService(session)
                .listTargets(actorForManage(), organizationId, search, first, max, after)).build());
    }

    @DELETE
    @Path("{id}")
    public Response revoke(@PathParam("id") String id) {
        return handle(() -> {
            new IdentityProviderSetupService(session).revokeSetupLink(id, actorForManage());
            adminEvent.operation(OperationType.DELETE)
                    .resourcePath(session.getContext().getUri())
                    .success();
            return Response.noContent().build();
        });
    }

    @GET @Path("targets/{id}") @Produces(MediaType.APPLICATION_JSON)
    public Response target(@PathParam("id") String id, @QueryParam("organizationId") String organizationId) {
        return handle(() -> Response.ok(new IdentityProviderSetupService(session)
                .target(actorForManage(), organizationId, id)).build());
    }

    @GET
    @Path("targets/{id}/inspection")
    @Produces(MediaType.APPLICATION_JSON)
    public Response inspectTarget(@PathParam("id") String id, @QueryParam("organizationId") String organizationId) {
        return handle(() -> Response.ok(new IdentityProviderSetupService(session)
                .inspectTarget(id, organizationId, actorForManage())).build());
    }

    private SetupLinkActor actorForManage() {
        return new SetupLinkAuthorization(auth, session.getContext().getRealm()).actorForManage();
    }

    @Path("profiles")
    public SetupProfilesResource profiles() {
        return new SetupProfilesResource(session, this::actorForManage, this::handle, adminEvent);
    }

    @Path("integrations")
    public SetupIntegrationsResource realmIntegrations() {
        return new SetupIntegrationsResource(session, this::actorForManage, this::handle);
    }

    @Path("organizations/{organizationId}/integrations")
    public SetupIntegrationsResource integrations(@PathParam("organizationId") String organizationId) {
        return new SetupIntegrationsResource(session, this::actorForManage, this::handle, organizationId);
    }

    @POST
    @Path("brand-assets")
    @Consumes({"image/png", "image/jpeg", MediaType.APPLICATION_OCTET_STREAM})
    @Produces(MediaType.APPLICATION_JSON)
    public Response uploadBrandAsset(InputStream input) {
        return profiles().upload(input);
    }

    private Response handle(Supplier<Response> action) {
        try {
            return noStore(action.get());
        } catch (SetupLinkActor.AccessDeniedException e) {
            session.getTransactionManager().setRollbackOnly();
            String correlationId = correlationId();
            return noStore(Response.status(Response.Status.FORBIDDEN)
                    .type(MediaType.APPLICATION_JSON_TYPE)
                    .entity(new SetupErrorResponse("forbidden", "Setup-link administration access denied", correlationId))
                    .build());
        } catch (IdentityProviderSetupException e) {
            session.getTransactionManager().setRollbackOnly();
            String correlationId = correlationId();
            return adminFailure(e,correlationId);
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            String correlationId = correlationId();
            logger.errorf(e, "Unexpected setup admin failure correlationId=%s", correlationId);
            return noStore(Response.status(Response.Status.INTERNAL_SERVER_ERROR)
                    .type(MediaType.APPLICATION_JSON_TYPE)
                    .entity(new SetupErrorResponse("internal_error", "The request could not be completed", correlationId))
                    .build());
        }
    }

    static Response adminFailure(IdentityProviderSetupException error,String correlationId) {
        String description=java.util.Set.of("rate_limit_exceeded","organization_required","unsafe_first_broker_login_flow")
                .contains(error.getError())
            ?SetupAppResource.publicDescription(error):"The setup-link request could not be completed";
        var response=Response.status(error.getStatus()).type(MediaType.APPLICATION_JSON_TYPE)
            .entity(new SetupErrorResponse(error.getError(),description,correlationId));
        if(error.getStatus()==Response.Status.TOO_MANY_REQUESTS)response.header("Retry-After",60);
        return noStore(response.build());
    }
    private static Response noStore(Response response) {
        return Response.fromResponse(response)
                .header("Cache-Control", "no-store")
                .header("Pragma", "no-cache")
                .header("Referrer-Policy", "no-referrer")
                .header("X-Content-Type-Options", "nosniff")
                .build();
    }

    private static CreateIdentityProviderSetupLinkRequest readJson(InputStream input) {
        try {
            CreateIdentityProviderSetupLinkRequest request = BoundedJsonRequestReader.read(
                    input, 32 * 1024, CreateIdentityProviderSetupLinkRequest.class);
            return request == null ? new CreateIdentityProviderSetupLinkRequest() : request;
        } catch (BoundedJsonRequestReader.RequestTooLargeException e) {
            throw new IdentityProviderSetupException(
                    "request_too_large", "Request body is too large", Response.Status.REQUEST_ENTITY_TOO_LARGE);
        } catch (IOException e) {
            throw new IdentityProviderSetupException(
                    "invalid_request", "Request body is not valid JSON", Response.Status.BAD_REQUEST);
        }
    }

    private static String correlationId() {
        return SecretGenerator.getInstance().generateBase64SecureId(16).replace("=", "");
    }

    /**
     * Never echo the raw token/URL back into the admin event log.
     */
    private static IdentityProviderSetupLinkRepresentation sanitize(IdentityProviderSetupLinkRepresentation rep) {
        IdentityProviderSetupLinkRepresentation copy = new IdentityProviderSetupLinkRepresentation();
        copy.setId(rep.getId());
        copy.setPurpose(rep.getPurpose());
        copy.setRequireTwoSuccessfulTests(rep.isRequireTwoSuccessfulTests());
        copy.setTargetIdentityProviderAlias(rep.getTargetIdentityProviderAlias());
        copy.setOrganizationId(rep.getOrganizationId());
        copy.setOrganizationIds(rep.getOrganizationIds());
        copy.setOrganizationDisplayName(rep.getOrganizationDisplayName());
        copy.setAllowedProviderTypes(rep.getAllowedProviderTypes());
        copy.setStatus(rep.getStatus());
        copy.setCreatedAt(rep.getCreatedAt());
        copy.setExpiresAt(rep.getExpiresAt());
        return copy;
    }
}
