package us.illimite.keycloak.scim.controllers;

import java.io.*;
import java.util.function.Supplier;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.KeycloakSession;
import org.keycloak.scim.services.ScimResourceTypeResource;
import org.keycloak.scim.resource.ResourceTypeRepresentation;
import org.keycloak.scim.protocol.request.*;
import org.keycloak.scim.protocol.response.*;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.scim.providers.events.ScopedScimAdminEvents;
import us.illimite.keycloak.scim.providers.scim.ScopedScimProvider;
import us.illimite.keycloak.scim.repositories.directory.ScopedScimBackend;

/** Native SCIM HTTP implementation plus bounded input, conditional writes, and stable scoped metadata. */
public final class ScopedScimHttpResource<R extends ResourceTypeRepresentation> extends ScimResourceTypeResource<R> {
    public static final int MAX_BODY_BYTES=1024*1024;
    private static final ObjectReader REPLACEMENT = JsonSerialization.mapper.readerFor(JsonNode.class)
            .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY);
    private final KeycloakSession session;private final ScopedScimProvider<R> provider;private final String collection;
    public ScopedScimHttpResource(KeycloakSession session,ScopedScimProvider<R> provider,AdminEventBuilder events,String collection){super(session,provider,events);this.session=session;this.provider=provider;this.collection=collection;
        if(events instanceof ScopedScimAdminEvents scoped)scoped.userWriteComplete(()->provider.writeStatus()!=ScopedScimBackend.WriteStatus.MORE_MEMBERSHIPS);}
    @Override @POST @Consumes({"application/scim+json","application/json"}) @Produces("application/scim+json")
    public Response create(InputStream body){
        var response=invoke(()->finish(super.create(bounded(body))));
        // The native error mapper collapses all model conflicts into a uniqueness error.
        if(response.getStatus()==409 && provider.defaultGroupConflict()){
            var detail=new ErrorResponse("A realm default group grants roles. Ask the realm administrator to review its role mappings or remove it from the default groups before retrying.",409);
            return Response.fromResponse(response).type("application/scim+json").entity(detail).build();
        }
        return response;
    }
    @Override @GET @Path("{id}") @Produces("application/scim+json")
    public Response get(@PathParam("id")String id,@QueryParam("attributes")String attributes,@QueryParam("excludedAttributes")String excluded){return invoke(()->finish(super.get(id,attributes,excluded)));}
    @Override @PUT @Path("{id}") @Consumes({"application/scim+json","application/json"}) @Produces("application/scim+json")
    public Response update(@PathParam("id") String id, InputStream body) {
        return invoke(() -> {
            Response failure = precondition(id);
            if (failure != null) return failure;
            try {
                JsonNode payload = REPLACEMENT.readValue(bounded(body));
                if (!(payload instanceof ObjectNode replacement))
                    return error(400, "invalidSyntax", "Expected a resource object");
                if (replacement.hasNonNull("id") && !id.equals(replacement.get("id").textValue()))
                    return error(400, "invalidValue", "Resource ID differs from request path");
                // The native update requires the server-assigned ID in its input representation.
                replacement.put("id", id);
                return finish(super.update(id, new ByteArrayInputStream(JsonSerialization.writeValueAsBytes(replacement))));
            } catch (IOException invalid) {
                return error(400, "invalidSyntax", "Invalid resource representation");
            }
        });
    }
    @Override @Produces("application/scim+json")
    public Response patch(@PathParam("id")String id,PatchRequest request){return invoke(()->{Response failure=precondition(id);if(failure!=null)return failure;if(request==null||request.getOperations()==null||request.getSchemas()==null)return error(400,"invalidSyntax","Missing PATCH operations");try{if(JsonSerialization.writeValueAsBytes(request).length>MAX_BODY_BYTES)return error(413,"tooMany","Request exceeds 1 MiB");}catch(IOException e){return error(400,"invalidSyntax","Invalid PATCH");}return finish(super.patch(id,request));});}
    @Override @DELETE @Path("{id}") @Produces("application/scim+json")
    public Response delete(@PathParam("id")String id){return invoke(()->{Response failure=precondition(id);return failure!=null?failure:super.delete(id);});}
    @Override @Produces("application/scim+json")
    public Response search(SearchRequest request){return invoke(()->{if(request==null)return error(400,"invalidSyntax","Missing search request");if(request.getSortBy()!=null||request.getSortOrder()!=null)return error(400,"invalidValue","Sorting is not supported");return finish(super.search(request));});}
    // Any JAX-RS annotation on the typed overrides suppresses inherited route annotations. Only these
    // bounded stream entry points bind POST .search/PATCH; native DTO/parser semantics are retained.
    @PATCH @Path("{id}") @Consumes({"application/scim+json","application/json"}) @Produces("application/scim+json")
    public Response patchPayload(@PathParam("id")String id,InputStream body){return invoke(()->{try{return patch(id,JsonSerialization.readValue(bounded(body),PatchRequest.class));}catch(IOException malformed){return error(400,"invalidSyntax","Invalid PATCH");}});}
    @POST @Path(".search") @Consumes({"application/scim+json","application/json"}) @Produces("application/scim+json")
    public Response searchPayload(InputStream body){return invoke(()->{try{return search(JsonSerialization.readValue(bounded(body),SearchRequest.class));}catch(IOException malformed){return error(400,"invalidSyntax","Invalid search request");}});}
    private Response precondition(String id){String expected=session.getContext().getRequestHeaders().getHeaderString("If-Match");if(expected==null)return null;R current=provider.get(id);if(current==null)return error(404,null,"Resource not found");if(!expected.equals("*")&&!expected.equals(current.getMeta().getVersion()))return error(412,null,"Resource version changed");return null;}
    private Response finish(Response response){
        if(response.getStatus()>=400)return response;
        Object entity=response.getEntity();String version=null,location=null;
        if(entity instanceof ResourceTypeRepresentation r){decorate(r);version=r.getMeta().getVersion();location=r.getMeta().getLocation();}
        else if(entity instanceof ListResponse<?> list)for(Object item:list.getResources())if(item instanceof ResourceTypeRepresentation r)decorate(r);
        var builder=Response.fromResponse(response).type("application/scim+json");if(version!=null)builder.header("ETag",version);if(response.getStatus()==201&&location!=null)builder.header("Location",location);return builder.build();
    }
    private void decorate(ResourceTypeRepresentation r){if(r.getId()==null)return;String version=provider.consumeRenderedVersion(r);if(version!=null)r.getMeta().setVersion(version);r.getMeta().setLocation(collection+"/"+r.getId());}
    private Response invoke(Supplier<Response> work){try{
        var response=headers(work.get());
        // Native error messages may contain submitted identifiers. These fixed details are safe for the directory client.
        if(provider.writeStatus()==ScopedScimBackend.WriteStatus.REALM_OWNERSHIP_CONFLICT && response.getStatus()==409)
            return Response.fromResponse(response).entity(new ErrorResponse("Ask a realm administrator to reconcile independent credentials, broker links, or memberships before retrying this account's offboarding.",409)).build();
        if(provider.writeStatus()==ScopedScimBackend.WriteStatus.MORE_MEMBERSHIPS)
            return Response.status(503).type("application/scim+json").header("Retry-After","1").header("Cache-Control","no-store").header("X-Content-Type-Options","nosniff")
                    .entity(new ErrorResponse("Group membership cleanup is in progress. Retry this request to continue offboarding.",503)).build();
        return response;
    }catch(WebApplicationException e){session.getTransactionManager().setRollbackOnly();return headers(e.getResponse());}catch(org.keycloak.scim.protocol.ForbiddenException e){session.getTransactionManager().setRollbackOnly();return error(403,null,"Forbidden");}}
    static InputStream bounded(InputStream input){try{byte[] bytes=input.readNBytes(MAX_BODY_BYTES+1);if(bytes.length>MAX_BODY_BYTES)throw new WebApplicationException(error(413,"tooMany","Request exceeds 1 MiB"));return new ByteArrayInputStream(bytes);}catch(IOException e){throw new WebApplicationException(error(400,"invalidSyntax","Could not read request"));}}
    public static Response headers(Response response){var builder=Response.fromResponse(response).header("Cache-Control","no-store").header("X-Content-Type-Options","nosniff");
        if(response.getEntity() instanceof ErrorResponse original){String detail="tooMany".equals(original.getScimType())?"SCIM request exceeds the supported limit":switch(response.getStatus()){case 401->"Unauthorized";case 403->"Forbidden";case 404->"Resource not found";case 412->"Resource version changed";default->"SCIM request rejected";};var safe=new ErrorResponse(detail,response.getStatus());safe.setScimType(original.getScimType());builder.entity(safe);}
        return builder.build();}
    public static Response error(int status,String type,String detail){var error=new ErrorResponse(detail,status);error.setScimType(type);return headers(Response.status(status).type("application/scim+json").entity(error).build());}
}
