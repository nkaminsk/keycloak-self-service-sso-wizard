package us.illimite.keycloak.scim.controllers;

import java.util.*;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.KeycloakSession;
import org.keycloak.scim.resource.ResourceTypeRepresentation;
import org.keycloak.scim.resource.user.User;
import org.keycloak.scim.resource.group.Group;
import org.keycloak.scim.protocol.response.ListResponse;

import us.illimite.keycloak.scim.actions.OrgScimAuthentication;
import us.illimite.keycloak.scim.providers.scim.ScopedScimDiscovery;
import us.illimite.keycloak.scim.providers.scim.ScopedScimProvider;
import us.illimite.keycloak.scim.repositories.directory.KeycloakScopedScimBackend;

/** Mount exactly at /realms/{realm}/scim-provisioning/connections/{connectionId}/scim/v2. */
public final class OrgScimResource {
    private final KeycloakSession session;private final String connectionId;
    public OrgScimResource(KeycloakSession session,String connectionId){this.session=session;this.connectionId=connectionId;}
    @Path("Users") public ScopedScimHttpResource<User> users(){return resources(User.class,"Users");}
    @Path("Groups") public ScopedScimHttpResource<Group> groups(){return resources(Group.class,"Groups");}
    private <R extends ResourceTypeRepresentation> ScopedScimHttpResource<R> resources(Class<R> type,String name){var auth=OrgScimAuthentication.authenticate(session,connectionId,false);var backend=new KeycloakScopedScimBackend(session,auth.scope(),auth.store(),auth.lifecycle(),auth.nativeAccess());try{backend.authorize(type==User.class?"USER":"GROUP",false);}catch(org.keycloak.scim.protocol.ForbiddenException denied){throw new WebApplicationException(ScopedScimHttpResource.error(403,null,"Forbidden"));}return new ScopedScimHttpResource<>(session,new ScopedScimProvider<>(session,type,backend),auth.events(),OrgScimAuthentication.audience(session,connectionId)+"/"+name);}
    @GET @Path("ServiceProviderConfig") @Produces("application/scim+json") public Response config(){OrgScimAuthentication.authenticate(session,connectionId,true);return ScopedScimHttpResource.headers(Response.ok(ScopedScimDiscovery.config()).build());}
    @GET @Path("ResourceTypes") @Produces("application/scim+json") public Response types(){var auth=OrgScimAuthentication.authenticate(session,connectionId,true);return listing(ScopedScimDiscovery.types(auth.connection().usersAllowed(),auth.connection().groupsAllowed()));}
    @GET @Path("ResourceTypes/{id}") @Produces("application/scim+json") public Response type(@PathParam("id")String id){var auth=OrgScimAuthentication.authenticate(session,connectionId,true);return one(ScopedScimDiscovery.types(auth.connection().usersAllowed(),auth.connection().groupsAllowed()),id);}
    @GET @Path("Schemas") @Produces("application/scim+json") public Response schemas(){var auth=OrgScimAuthentication.authenticate(session,connectionId,true);return listing(ScopedScimDiscovery.schemas(auth.connection().usersAllowed(),auth.connection().groupsAllowed()));}
    @GET @Path("Schemas/{id}") @Produces("application/scim+json") public Response schema(@PathParam("id")String id){var auth=OrgScimAuthentication.authenticate(session,connectionId,true);return one(ScopedScimDiscovery.schemas(auth.connection().usersAllowed(),auth.connection().groupsAllowed()),id);}
    private static <R extends ResourceTypeRepresentation> Response listing(List<R> resources){var list=new ListResponse<R>();list.setResources(resources);list.setTotalResults(resources.size());list.setStartIndex(1);list.setItemsPerPage(resources.size());return ScopedScimHttpResource.headers(Response.ok(list).build());}
    private static <R extends ResourceTypeRepresentation> Response one(List<R> resources,String id){return resources.stream().filter(r->r.getId().equals(id)).findFirst().map(r->ScopedScimHttpResource.headers(Response.ok(r).build())).orElseGet(()->ScopedScimHttpResource.error(404,null,"Resource not found"));}
}
