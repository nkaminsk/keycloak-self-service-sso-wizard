package us.illimite.keycloak.scim.controllers;

import java.io.InputStream;
import java.util.function.*;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.errors.ScimApiException;
import us.illimite.keycloak.scim.models.ManagementScope;

/** Shared, scoped HTTP surface. Authority is acquired before request body is read. */
@Produces(MediaType.APPLICATION_JSON)
public class ProvisioningScopedResource {
    public record Bound(ManagementScope current) {}
    @FunctionalInterface public interface Authorizer { Bound authorize(); }
    private final KeycloakSession session;
    private final Authorizer authorize;
    private final org.keycloak.services.resources.admin.AdminEventBuilder events;
    private final Function<Supplier<Response>,Response> responses;
    public ProvisioningScopedResource(KeycloakSession session,Authorizer authorize,Function<Supplier<Response>,Response> responses,org.keycloak.services.resources.admin.AdminEventBuilder events) {
        this.session=session;this.authorize=authorize;this.responses=responses;this.events=events;
    }
    @GET @Path("connections") public Response list(@QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("50") int max) {
        return run(false,b->Response.ok(ops().list(b.current(),first,max)).build());
    }
    @POST @Path("connections") @Consumes(MediaType.APPLICATION_JSON)
    public Response create(InputStream input) {
        return run(true,b->Response.status(201).entity(ops().create(b.current(),input)).build());
    }
    @GET @Path("connections/{id}") public Response get(@PathParam("id") String id) {
        return run(false,b->Response.ok(ops().get(b.current(),id)).build());
    }
    @POST @Path("connections/{id}/activate") @Consumes(MediaType.APPLICATION_JSON)
    public Response activate(@PathParam("id") String id,InputStream input) {
        return run(true,b->Response.ok(ops().activate(b.current(),id,input)).build());
    }
    @POST @Path("connections/{id}/disable") @Consumes(MediaType.APPLICATION_JSON)
    public Response disable(@PathParam("id") String id,InputStream input) {
        return run(true,b->Response.ok(ops().disable(b.current(),id,input)).build());
    }
    @GET @Path("connections/{id}/credentials") public Response credentials(@PathParam("id") String id) {
        return run(false,b->Response.ok(ops().credentialList(b.current(),id)).build());
    }
    @POST @Path("connections/{id}/credentials") @Consumes(MediaType.APPLICATION_JSON)
    public Response issue(@PathParam("id") String id,InputStream input) {
        return run(true,b->Response.status(201).entity(ops().issue(b.current(),id,input)).build());
    }
    @POST @Path("connections/{id}/credentials/{credentialId}/rotate") @Consumes(MediaType.APPLICATION_JSON)
    public Response rotate(@PathParam("id") String id,@PathParam("credentialId") String credentialId,
            InputStream input) {
        return run(true,b->Response.status(201).entity(ops().rotate(b.current(),id,credentialId,input)).build());
    }
    @DELETE @Path("connections/{id}/credentials/{credentialId}")
    public Response revoke(@PathParam("id") String id,@PathParam("credentialId") String credentialId) {
        return run(true,b->{ops().revoke(b.current(),id,credentialId);return Response.noContent().build();});
    }
    private ProvisioningManagementOperations ops(){return new ProvisioningManagementOperations(session,events);}
    private Response run(boolean mutation,Function<Bound,Response> operation) {
        return responses.apply(()->{
            try {return operation.apply(authorize.authorize());}
            catch(ManagementException error){rollback(mutation);throw failure(error.code(),status(error.code()));}
            catch(ProvisioningException error){rollback(mutation);throw failure(safe(error.getMessage()),status(error.getMessage()));}
            catch(StrictSetupRequest.BoundedRequestException error){rollback(mutation);throw failure("request_too_large",Response.Status.REQUEST_ENTITY_TOO_LARGE);}
            catch(IllegalArgumentException error){rollback(mutation);throw failure("invalid_request",Response.Status.BAD_REQUEST);}
        });
    }
    private void rollback(boolean mutation){if(mutation)session.getTransactionManager().setRollbackOnly();}
    private static String safe(String code){return code!=null&&code.matches("[a-z_]{1,64}")?code:"request_failed";}
    private static Response.Status status(String code){return switch(code){
        case "access_denied","feature_disabled"->Response.Status.FORBIDDEN;
        case "not_found"->Response.Status.NOT_FOUND;
        case "version_conflict"->Response.Status.PRECONDITION_FAILED;
        case "invalid_request","invalid_expiry","invalid_client","invalid_credential","invalid_identity","users_required_for_groups"->Response.Status.BAD_REQUEST;
        case "request_too_large"->Response.Status.REQUEST_ENTITY_TOO_LARGE;
        default->Response.Status.CONFLICT;
    };}
    private static ScimApiException failure(String code,Response.Status status){
        return new ScimApiException(code,"The provisioning request could not be completed",status.getStatusCode());
    }
}
