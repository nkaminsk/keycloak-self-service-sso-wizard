package us.illimite.keycloak.idpsetup.controllers;

import java.util.function.*;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.services.integrations.SetupIntegrationService;

/** Current-realm owner history with optional organization-scoped endpoints. No delegated issuer access. */
@Produces(MediaType.APPLICATION_JSON)
public final class SetupIntegrationsResource {
    private final KeycloakSession session;
    private final Supplier<SetupLinkActor> actors;
    private final Function<Supplier<Response>,Response> responses;
    private final String organizationId;
    private final boolean realmHistory;
    public SetupIntegrationsResource(KeycloakSession session,Supplier<SetupLinkActor> actors,
            Function<Supplier<Response>,Response> responses) {
        this.session=session;this.actors=actors;this.responses=responses;this.organizationId=null;this.realmHistory=true;
    }
    public SetupIntegrationsResource(KeycloakSession session,Supplier<SetupLinkActor> actors,
            Function<Supplier<Response>,Response> responses,String organizationId) {
        this.session=session;this.actors=actors;this.responses=responses;this.organizationId=organizationId;this.realmHistory=false;
    }
    @GET @Path("events") public Response events(@QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("50") int max) {
        return run(()->Response.ok(service().events(actors.get(),first,max)).build());
    }
    @GET @Path("deliveries") public Response deliveries(@QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("50") int max) {
        return run(()->Response.ok(service().deliveries(actors.get(),first,max)).build());
    }
    @GET @Path("outbox") public Response outbox() {
        return run(()->Response.ok(service().outbox(actors.get())).build());
    }
    private SetupIntegrationService service(){return realmHistory?new SetupIntegrationService(session):new SetupIntegrationService(session,organizationId);}
    private Response run(Supplier<Response> work){return responses.apply(()->{
        try{return work.get();}
        catch(IllegalArgumentException invalid){throw failure("invalid_integration_request",Response.Status.BAD_REQUEST);}
    });}
    private static IdentityProviderSetupException failure(String code,Response.Status status){return new IdentityProviderSetupException(code,"The integration request could not be completed",status);}
}
