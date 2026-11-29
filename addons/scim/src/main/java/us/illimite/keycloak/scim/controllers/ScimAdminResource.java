package us.illimite.keycloak.scim.controllers;

import java.util.*;
import java.util.function.Supplier;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.keycloak.common.util.Time;
import org.keycloak.models.*;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;

import us.illimite.keycloak.scim.config.ProvisioningPolicy;
import us.illimite.keycloak.scim.errors.ScimApiException;
import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.api.ScimError;
import us.illimite.keycloak.scim.repositories.management.ScimOwnerCatalogue;
import us.illimite.keycloak.scim.security.ScimOwnerAuthorization;
import us.illimite.keycloak.scim.security.ScimRateLimiter;

/** Native-authenticated independent owner management and eligible discovery. */
@Produces(MediaType.APPLICATION_JSON)
public final class ScimAdminResource {
 private final KeycloakSession session;private final AdminPermissionEvaluator auth;private final AdminEventBuilder events;
 public ScimAdminResource(KeycloakSession session,AdminPermissionEvaluator auth,AdminEventBuilder events){this.session=session;this.auth=auth;this.events=events;}
 private void owner(){ScimOwnerAuthorization.require(auth);if(!new ScimRateLimiter(session,"owner",ProvisioningPolicy.forSession(session).ownerRateLimit()).tryAcquire(session.getContext().getRealm().getId(),Time.currentTime()))throw new ScimApiException("rate_limit_exceeded","Too many requests",Response.Status.TOO_MANY_REQUESTS.getStatusCode());}
 @GET @Path("access") public Response access(){return handle(()->{owner();return Response.ok(Map.of("organizationsAvailable",organizations()!=null)).build();});}
 @GET @Path("organizations") public Response organizations(@QueryParam("first") @DefaultValue("0") int first,
         @QueryParam("max") @DefaultValue("100") int max, @QueryParam("search") String search) {
  return handle(() -> {
   owner(); page(first,max);
   return Response.ok(organizations()==null ? List.of() : catalogue().organizations(search, first, max)).build();
  });
 }
 @GET @Path("organizations/{organizationId}/providers") public Response providers(@PathParam("organizationId") String org,
         @QueryParam("first") @DefaultValue("0") int first, @QueryParam("max") @DefaultValue("100") int max,
         @QueryParam("search") String search) {
  return handle(() -> {
   owner(); requireOrganization(org); page(first,max);
   return Response.ok(catalogue().providers(org, search, first, max)).build();
  });
 }
 @GET @Path("realm/providers") public Response realmProviders(@QueryParam("first") @DefaultValue("0") int first,
         @QueryParam("max") @DefaultValue("100") int max, @QueryParam("search") String search) {
  return handle(() -> {
   owner(); page(first,max);
   return Response.ok(catalogue().providers(null, search, first, max)).build();
  });
 }
 private ScimOwnerCatalogue catalogue() {
  return new ScimOwnerCatalogue(session);
 }
 /** Realm-wide connections (no organization), managed with the same native owner authority. */
 @Path("realm") public ProvisioningScopedResource realmScoped(){
  return new ProvisioningScopedResource(session,()->{owner();return new ProvisioningScopedResource.Bound(ManagementScope.realmOwner(session.getContext().getRealm().getId()));},this::handle,events);
 }
 @Path("organizations/{organizationId}") public ProvisioningScopedResource scoped(@PathParam("organizationId") String org){
  return new ProvisioningScopedResource(session,()->{owner();var current=requireOrganization(org);return new ProvisioningScopedResource.Bound(ManagementScope.owner(session.getContext().getRealm().getId(),current.getId(),true));},this::handle,events);
 }
 private OrganizationProvider organizations(){
  if(!org.keycloak.common.Profile.isFeatureEnabled(org.keycloak.common.Profile.Feature.ORGANIZATION)||!session.getContext().getRealm().isOrganizationsEnabled())return null;
  var provider=session.getProvider(OrganizationProvider.class);return provider!=null&&provider.isEnabled()?provider:null;
 }
 private OrganizationModel requireOrganization(String id){var provider=organizations();var org=id==null||provider==null?null:provider.getById(id);if(org==null||!org.isEnabled())throw new ScimApiException("not_found","Organization unavailable",Response.Status.NOT_FOUND.getStatusCode());return org;}
 private static void page(int first,int max){if(first<0||max<1||max>100)throw new ScimApiException("invalid_request","Invalid page",Response.Status.BAD_REQUEST.getStatusCode());}
 Response handle(Supplier<Response> action){try{return secure(action.get());}catch(ScimApiException e){session.getTransactionManager().setRollbackOnly();return failure(e,UUID.randomUUID().toString());}catch(RuntimeException e){session.getTransactionManager().setRollbackOnly();String id=UUID.randomUUID().toString();org.jboss.logging.Logger.getLogger(getClass()).errorf(e,"SCIM owner request failed correlationId=%s",id);return failure(new ScimApiException("internal_error","Request failed",Response.Status.INTERNAL_SERVER_ERROR.getStatusCode()),id);}}
 public static Response failure(ScimApiException error,String correlationId){var response=Response.status(error.getStatus()).entity(new ScimError(error.getError(),description(error.getError()),correlationId)).type(MediaType.APPLICATION_JSON_TYPE);if(error.getStatus()==Response.Status.TOO_MANY_REQUESTS.getStatusCode())response.header("Retry-After","60");return secure(response.build());}
 private static String description(String code){return switch(code){case "rate_limit_exceeded"->"Too many requests";case "users_required_for_groups"->"Users must be allowed because group members must be users owned by this connection";case "provisioning_connection_limit"->"Retained connection limit reached; disabled metadata keeps its slot until retention cleanup";case "provisioning_active_credential_limit"->"Active credential limit reached; revoke or rotate a credential";case "provisioning_total_credential_limit"->"Retained credential limit reached; existing credentials remain valid";case "provisioning_recovery_required"->"Native ownership requires recovery; safely disable or reconcile the connection";default->"The provisioning request could not be completed";};}
 static Response secure(Response response){return Response.fromResponse(response).header("Cache-Control","no-store").header("Pragma","no-cache").header("Referrer-Policy","no-referrer").header("X-Content-Type-Options","nosniff").build();}

}
