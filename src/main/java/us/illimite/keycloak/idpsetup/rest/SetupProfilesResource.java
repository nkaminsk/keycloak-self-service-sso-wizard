package us.illimite.keycloak.idpsetup.rest;

import java.io.InputStream;
import java.util.*;
import java.util.function.*;
import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import us.illimite.keycloak.idpsetup.profile.*;
import us.illimite.keycloak.idpsetup.representations.SetupProfileSettings;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

/** Owner configuration and delegated, non-widening profile previews. Every operation reauthorizes. */
@Produces(MediaType.APPLICATION_JSON)
public final class SetupProfilesResource {
    private final KeycloakSession session;
    private final Supplier<SetupLinkActor> actors;
    private final Function<Supplier<Response>, Response> responses;
    private final AdminEventBuilder events;
    private boolean instanceManagement;
    private BooleanSupplier instanceAdmin = () -> false;
    public SetupProfilesResource(KeycloakSession session, Supplier<SetupLinkActor> actors,
            Function<Supplier<Response>, Response> responses, AdminEventBuilder events) {
        this.session = session; this.actors = actors; this.responses = responses; this.events = events;
    }
    public SetupProfilesResource(KeycloakSession session, Supplier<SetupLinkActor> actors,
            Function<Supplier<Response>, Response> responses, AdminEventBuilder events,
            boolean instanceManagement, BooleanSupplier instanceAdmin) {
        this(session,actors,responses,events);
        this.instanceManagement = instanceManagement;
        this.instanceAdmin = Objects.requireNonNull(instanceAdmin);
    }
    @GET public Response list(@QueryParam("organizationId") String organization,
            @QueryParam("includeDisabled") @DefaultValue("false") boolean disabled,
            @QueryParam("search") String search, @QueryParam("after") String after,
            @QueryParam("first") @DefaultValue("0") int first, @QueryParam("max") @DefaultValue("50") int max) {
        return run(() -> {
            var actor = actors.get();
            return Response.ok(service().list(actor, organization, disabled, first, max, search, after)).build();
        });
    }
    @POST @Consumes(MediaType.APPLICATION_JSON) public Response create(InputStream input) {
        return run(() -> {
            var actor = actors.get(); actor.requirePlatformAdmin();
            var request = StrictSetupRequest.read(input, 70 * 1024, Create.class);
            var view = service().create(actor, request.name(), policy(request.policy()));
            audit(view.id(), OperationType.CREATE);
            return Response.status(Response.Status.CREATED).entity(view).build();
        });
    }
    @GET @Path("{id}") public Response get(@PathParam("id") String id) {
        return run(() -> {
            var actor = actors.get(); actor.requirePlatformAdmin();
            return Response.ok(service().getOwner(actor, id)).build();
        });
    }
    @PUT @Path("{id}") @Consumes(MediaType.APPLICATION_JSON) public Response update(@PathParam("id") String id, InputStream input) {
        return run(() -> {
            var actor = actors.get(); actor.requirePlatformAdmin();
            var request = StrictSetupRequest.read(input, 70 * 1024, Update.class);
            if (request.enabled() == null) throw new IllegalArgumentException();
            var view = service().update(actor, id, request.expectedVersion(), request.name(), request.enabled(), policy(request.policy()));
            audit(id, OperationType.UPDATE);
            return Response.ok(view).build();
        });
    }
    @POST @Path("{id}/preview") @Consumes(MediaType.APPLICATION_JSON) public Response preview(@PathParam("id") String id, InputStream input) {
        return run(() -> {
            var actor = actors.get();
            var request = StrictSetupRequest.read(input, 32 * 1024, Preview.class);
            var scopes = us.illimite.keycloak.idpsetup.security.OrganizationScopes.requested(
                    request.organizationId(), request.organizationIds());
            if (request.organizationIds() != null && request.purpose() != null
                    && request.purpose() != us.illimite.keycloak.idpsetup.representations.SetupLinkPurpose.CREATE)
                throw new IllegalArgumentException("organizationIds is only supported for CREATE preview");
            var effective = service().resolveOrganizations(actor, scopes, id, request.revision(),
                    request.protocols(), request.ttlSeconds(), request.requireTwoSuccessfulTests(), request.purpose());
            if (request.purpose() == us.illimite.keycloak.idpsetup.representations.SetupLinkPurpose.ROTATE_CREDENTIALS)
                throw new IllegalArgumentException();
            return Response.ok(effective).build();
        });
    }
    @POST @Path("preview") @Consumes(MediaType.APPLICATION_JSON) public Response previewDefault(InputStream input) {
        return preview(null,input);
    }
    @GET @Path("settings") public Response settings() {
        return run(() -> {
            var actor = actors.get(); actor.requirePlatformAdmin();
            return Response.ok(service().settings(actor)).build();
        });
    }
    @PUT @Path("settings") @Consumes(MediaType.APPLICATION_JSON) public Response settings(InputStream input) {
        return run(() -> {
            var actor = actors.get(); actor.requirePlatformAdmin();
            var request = StrictSetupRequest.read(input, 16384, SettingsWrite.class);
            service().setSettings(actor, request.completionOrigins(), request.defaultProfileId(), request.defaultProfileRevision(),
                    request.supportUrl() != null, optionalUrl(request.supportUrl()),
                    request.returnUrl() != null, optionalUrl(request.returnUrl()), request.approvedMappingFields());
            audit("settings", OperationType.UPDATE);
            return Response.noContent().build();
        });
    }
    @POST @Path("assets") @Consumes(MediaType.APPLICATION_OCTET_STREAM)
    public Response upload(InputStream input) {
        return run(() -> {
            var actor = actors.get(); actor.requirePlatformAdmin();
            var result = service().uploadAsset(actor, StrictSetupRequest.bytes(input, SetupBrandingPolicy.MAX_BYTES));
            audit("assets/" + result.id(), OperationType.CREATE);
            return Response.status(Response.Status.CREATED).entity(result).build();
        });
    }
    @PUT @Path("settings/mapping-fields") @Consumes(MediaType.APPLICATION_JSON)
    public Response mappingFields(InputStream input) {
        return run(() -> {
            var actor = actors.get(); actor.requirePlatformAdmin();
            var request = StrictSetupRequest.read(input, 8192, MappingFieldsWrite.class);
            service().setMappingFields(actor, request.approvedMappingFields());
            audit("settings/mapping-fields", OperationType.UPDATE);
            return Response.noContent().build();
        });
    }
    private Response run(Supplier<Response> action) {
        return responses.apply(() -> {
            try {
                if (instanceManagement && !instanceAdmin.getAsBoolean())
                    throw new SetupLinkActor.AccessDeniedException("Instance profile administration denied");
                return action.get();
            }
            catch (SetupProfileService.ProfileNotFoundException error) { throw failure("profile_not_found", Response.Status.NOT_FOUND); }
            catch (SetupProfileService.StaleProfileException error) { throw failure("stale_profile", Response.Status.PRECONDITION_FAILED); }
            catch (StrictSetupRequest.BoundedRequestException error) { throw failure("request_too_large", Response.Status.REQUEST_ENTITY_TOO_LARGE); }
            catch (RealmMappingFields.RequiredFieldUnavailable error) {
                throw new IdentityProviderSetupException("required_mapping_unavailable", error.getMessage(), Response.Status.BAD_REQUEST);
            }
            catch (IllegalArgumentException error) { throw failure("invalid_profile_request", Response.Status.BAD_REQUEST); }
        });
    }
    private SetupProfileService service() {
        var realm = instanceManagement ? session.realms().getRealmByName(Config.getAdminRealm()) : session.getContext().getRealm();
        if (realm == null) throw new SetupLinkActor.AccessDeniedException("Instance profile administration denied");
        return new SetupProfileService(session, realm, instanceManagement, instanceAdmin);
    }
    private void audit(String id, OperationType operation) {
        events.clone(session).resource(ResourceType.REALM).operation(operation)
                .resourcePath("idp-setup-links", instanceManagement ? "workspace/profiles" : "profiles", id).success();
    }
    private static String policy(JsonNode value) {
        if (value == null || !value.isObject()) throw new IllegalArgumentException();
        return value.toString();
    }
    private static String optionalUrl(JsonNode value) {
        if (value == null || value.isNull()) return null;
        if (!value.isTextual()) throw new IllegalArgumentException();
        return value.textValue();
    }
    private static IdentityProviderSetupException failure(String code, Response.Status status) {
        return new IdentityProviderSetupException(code, "The profile request could not be completed", status);
    }
    public record Create(String name, JsonNode policy) {}
    public record Update(String name, JsonNode policy, Long expectedVersion, Boolean enabled) {}
    public record SettingsWrite(Set<String> completionOrigins, String defaultProfileId, Integer defaultProfileRevision,
            JsonNode supportUrl, JsonNode returnUrl, Set<String> approvedMappingFields) {}
    public record MappingFieldsWrite(Set<String> approvedMappingFields) {}
    public record Preview(String organizationId, java.util.List<String> organizationIds, Integer revision, Set<SetupPolicy.Protocol> protocols,
            Integer ttlSeconds, Boolean requireTwoSuccessfulTests,
            us.illimite.keycloak.idpsetup.representations.SetupLinkPurpose purpose) {}
}
