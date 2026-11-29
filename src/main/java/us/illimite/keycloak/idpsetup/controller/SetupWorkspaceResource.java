package us.illimite.keycloak.idpsetup.controller;

import java.util.function.Function;
import java.util.function.Supplier;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.AdminEventBuilder;

import us.illimite.keycloak.idpsetup.repository.WorkspaceRepository;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.workspace.WorkspaceAccess;
import us.illimite.keycloak.idpsetup.workspace.WorkspaceRequest;

/** Owner workspace reads share the admin boundary's authentication, error handling, and no-store headers. */
@Produces(MediaType.APPLICATION_JSON)
public final class SetupWorkspaceResource {
    private final KeycloakSession session;
    private final AdminPermissionEvaluator permissions;
    private final Function<Supplier<Response>, Response> responses;
    private final Supplier<SetupLinkActor> actors;
    private final AdminEventBuilder events;

    public SetupWorkspaceResource(KeycloakSession session, AdminPermissionEvaluator permissions,
            Function<Supplier<Response>, Response> responses) {
        this(session,permissions,responses,null,null);
    }
    public SetupWorkspaceResource(KeycloakSession session, AdminPermissionEvaluator permissions,
            Function<Supplier<Response>, Response> responses, Supplier<SetupLinkActor> actors, AdminEventBuilder events) {
        this.session = session; this.permissions = permissions; this.responses = responses;
        this.actors = actors; this.events = events;
    }

    @GET @Path("access")
    public Response access() {
        return responses.apply(() -> Response.ok(new Access(instanceAdmin())).build());
    }
    public record Access(boolean instanceAdmin) {}

    @Path("profiles")
    public SetupProfilesResource profiles() {
        return new SetupProfilesResource(session, actors, responses, events, true, this::instanceAdmin);
    }

    private boolean instanceAdmin() {
        try { return new WorkspaceAccess(session,permissions).scope().realmIds() == null; }
        catch (SetupLinkActor.AccessDeniedException denied) { return false; }
    }

    @GET @Path("realms")
    public Response realms(@QueryParam("search") String search, @QueryParam("first") Integer first, @QueryParam("max") Integer max) {
        return responses.apply(() -> {
            var scope = new WorkspaceAccess(session, permissions).scope();
            var page = WorkspaceRequest.page(first, max);
            return Response.ok(store().realms(scope, WorkspaceRequest.search(search), page.first(), page.max())).build();
        });
    }

    @GET @Path("organizations")
    public Response organizations(@QueryParam("realmId") String realmId, @QueryParam("search") String search,
            @QueryParam("first") Integer first, @QueryParam("max") Integer max) {
        return responses.apply(() -> {
            var scope = new WorkspaceAccess(session, permissions).scope();
            var page = WorkspaceRequest.page(first, max);
            return Response.ok(store().organizations(scope, WorkspaceRequest.id(realmId, 36), WorkspaceRequest.search(search), page.first(), page.max())).build();
        });
    }

    @GET @Path("links")
    public Response links(@QueryParam("realmId") String realmId, @QueryParam("organizationId") String organizationId,
            @QueryParam("realmOnly") Boolean realmOnly, @QueryParam("status") String status,
            @QueryParam("first") Integer first, @QueryParam("max") Integer max) {
        return responses.apply(() -> {
            var scope = new WorkspaceAccess(session, permissions).scope();
            var page = WorkspaceRequest.page(first, max);
            WorkspaceRequest.linkScope(organizationId, Boolean.TRUE.equals(realmOnly));
            return Response.ok(store().links(scope, WorkspaceRequest.id(realmId, 36), WorkspaceRequest.id(organizationId, 255),
                    Boolean.TRUE.equals(realmOnly), WorkspaceRequest.status(status), page.first(), page.max(), Time.currentTime())).build();
        });
    }

    @GET @Path("connections")
    public Response connections(@QueryParam("realmId") String realmId, @QueryParam("organizationId") String organizationId,
            @QueryParam("realmOnly") Boolean realmOnly, @QueryParam("search") String search,
            @QueryParam("first") Integer first, @QueryParam("max") Integer max) {
        return responses.apply(() -> {
            var scope = new WorkspaceAccess(session, permissions).scope();
            var page = WorkspaceRequest.page(first, max);
            WorkspaceRequest.linkScope(organizationId, Boolean.TRUE.equals(realmOnly));
            return Response.ok(store().connections(scope, WorkspaceRequest.id(realmId, 36), WorkspaceRequest.id(organizationId, 255),
                    Boolean.TRUE.equals(realmOnly), WorkspaceRequest.search(search), page.first(), page.max())).build();
        });
    }

    @GET @Path("activity")
    public Response activity(@QueryParam("realmId") String realmId, @QueryParam("organizationId") String organizationId,
            @QueryParam("outcome") String outcome, @QueryParam("setupLinkId") String setupLinkId,
            @QueryParam("first") Integer first, @QueryParam("max") Integer max) {
        return responses.apply(() -> {
            var scope = new WorkspaceAccess(session, permissions).scope();
            var page = WorkspaceRequest.page(first, max);
            return Response.ok(store().activity(scope, WorkspaceRequest.id(realmId, 36), WorkspaceRequest.id(organizationId, 255),
                    WorkspaceRequest.outcome(outcome), WorkspaceRequest.id(setupLinkId, 36), page.first(), page.max())).build();
        });
    }

    @GET @Path("activity/{id}")
    public Response activityDetail(@PathParam("id") String id) {
        return responses.apply(() -> {
            var scope = new WorkspaceAccess(session, permissions).scope();
            var event = store().activityDetail(scope, WorkspaceRequest.id(id, 36));
            if (event == null) throw new IdentityProviderSetupException("activity_not_found", "Activity not found", Response.Status.NOT_FOUND);
            return Response.ok(event).build();
        });
    }

    private WorkspaceRepository store() { return new WorkspaceRepository(session); }
}
