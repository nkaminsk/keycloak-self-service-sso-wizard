package us.illimite.keycloak.scim.controllers;

import static org.junit.Assert.*;

import org.keycloak.scim.protocol.response.ListResponse;
import org.keycloak.scim.resource.spi.ScimResourceTypeProvider;
import org.junit.*;
import java.util.*;
import java.util.stream.Stream;
import java.net.URI;
import java.io.*;
import java.lang.reflect.Proxy;
import jakarta.ws.rs.core.*;
import org.keycloak.models.*;
import org.keycloak.common.ClientConnection;
import org.keycloak.urls.*;
import org.keycloak.scim.resource.user.User;
import org.keycloak.scim.resource.group.Group;
import org.keycloak.scim.resource.Scim;
import org.keycloak.scim.resource.spi.SearchOptions;
import org.keycloak.scim.protocol.request.*;
import org.keycloak.scim.protocol.response.*;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.scim.providers.events.ScopedScimAdminEvents;
import us.illimite.keycloak.scim.providers.scim.ScopedScimDiscovery;
import us.illimite.keycloak.scim.providers.scim.ScopedScimProvider;
import us.illimite.keycloak.scim.repositories.directory.ScimProjection;
import us.illimite.keycloak.scim.repositories.directory.ScopedScimBackend;

/** Runs native HTTP methods and native payload/PATCH machinery against a scoped transaction fixture. */
public class ScopedScimHttpContractTest {
    static jakarta.ws.rs.ext.RuntimeDelegate previousRuntime;
    @BeforeClass public static void responseRuntime(){previousRuntime=jakarta.ws.rs.ext.RuntimeDelegate.getInstance();jakarta.ws.rs.ext.RuntimeDelegate.setInstance(new org.jboss.resteasy.reactive.common.jaxrs.RuntimeDelegateImpl(){@Override public Response.ResponseBuilder createResponseBuilder(){return new TestResponseBuilder();}});}
    @AfterClass public static void restoreRuntime(){jakarta.ws.rs.ext.RuntimeDelegate.setInstance(previousRuntime);}
    static class TestResponseBuilder extends org.jboss.resteasy.reactive.common.jaxrs.AbstractResponseBuilder {public Response.ResponseBuilder location(URI uri){return header("Location",uri);}public Response.ResponseBuilder contentLocation(URI uri){return header("Content-Location",uri);}protected org.jboss.resteasy.reactive.common.jaxrs.AbstractResponseBuilder doClone(){return new TestResponseBuilder();}}
    Map<String,String> headers=new HashMap<>();KeycloakSession session;Memory backend;ScopedScimHttpResource<User> resource;boolean rollback;
    @Before public void setup(){
        var realm=proxy(RealmModel.class,(name,args)->switch(name){case "getId"->"realm";case "getName"->"r";case "getEventsListenersStream"->Stream.empty();default->null;});
        var requestHeaders=proxy(HttpHeaders.class,(name,args)->name.equals("getHeaderString")?headers.get(args[0]):null);
        var connection=proxy(ClientConnection.class,(name,args)->name.equals("getRemoteAddr")?"127.0.0.1":null);
        var uri=proxy(UriInfo.class,(name,args)->switch(name){case "getAbsolutePath","getRequestUri"->URI.create("https://host/realms/r/scim-provisioning/connections/c/scim/v2/Users");case "getBaseUri"->URI.create("https://host/");case "getPath"->"realms/r/scim-provisioning/connections/c/scim/v2/Users";default->null;});
        var hostname=proxy(HostnameProvider.class,(name,args)->URI.create("https://host/"));
        var tx=proxy(KeycloakTransactionManager.class,(name,args)->{if(name.equals("setRollbackOnly"))rollback=true;return null;});
        var theme=proxy(ThemeManager.class,(name,args)->{throw new IOException("No theme fixture");});
        KeycloakUriInfo[] nativeUri=new KeycloakUriInfo[1];
        var context=proxy(KeycloakContext.class,(name,args)->switch(name){case "getRealm"->realm;case "getConnection"->connection;case "getRequestHeaders"->requestHeaders;case "getUri"->nativeUri[0];default->null;});
        session=proxy(KeycloakSession.class,(name,args)->switch(name){case "getKeycloakSessionFactory"->proxy(KeycloakSessionFactory.class,(n,a)->n.equals("getProviderFactoriesStream")?Stream.empty():null);case "getContext"->context;case "getTransactionManager"->tx;case "getProvider"->args[0]==HostnameProvider.class?hostname:null;case "theme"->theme;default->null;});
        nativeUri[0]=new KeycloakUriInfo(session,UrlType.FRONTEND,uri);backend=new Memory();resource=new ScopedScimHttpResource<>(session,new ScopedScimProvider<>(session,User.class,backend),new ScopedScimAdminEvents(session,"c","static-bearer",null,null),"https://host/realms/r/scim-provisioning/connections/c/scim/v2/Users");
    }
    public static ByteArrayInputStream json(String value){return new ByteArrayInputStream(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));}
    @Test public void nativeCreateAcceptsNameAndPrimaryEmail() throws Exception {
        String payload="{\"userName\":\"alice\",\"name\":{\"givenName\":\"Alice\",\"familyName\":\"Fixture\"},\"emails\":[{\"value\":\"alice@example.com\",\"primary\":true}]}";
        var provider=new ScopedScimProvider<>(session,User.class,backend);
        provider.create(JsonSerialization.readValue(payload,User.class));
        var response=resource.create(json(payload));assertEquals(201,response.getStatus());
        var user=(User)response.getEntity();assertEquals("Alice",user.getName().getGivenName());
        assertEquals("alice@example.com",user.getEmails().get(0).getValue());
        assertEquals(400,resource.create(json("{\"userName\":\"bob\",\"name\":{\"givenName\":\"Bob\",\"formatted\":\"Unrelated supplied value\"}}")).getStatus());
    }
    @Test public void opaqueExternalIdRetainsTrailingSpacesThroughNativeParsingAndStaging() throws Exception {
        String payload="{\"userName\":\"alice\",\"externalId\":\"Northstar \"}";
        assertEquals("Northstar ",JsonSerialization.readValue(payload,User.class).getExternalId());
        var created=resource.create(json(payload));
        assertEquals(201,created.getStatus());
        assertEquals("Northstar ",((User)created.getEntity()).getExternalId());
    }
    @Test public void nativeCreateReadPutPatchDeleteAndEtags() throws Exception {
        var created=resource.create(json("{\"userName\":\"alice\",\"externalId\":\"A\",\"active\":true}"));assertEquals(201,created.getStatus());String initialTag=created.getHeaderString("ETag");assertTrue(initialTag.startsWith("W/\"0-"));assertTrue(created.getHeaderString("Location").endsWith("/u"));assertEquals("no-store",created.getHeaderString("Cache-Control"));
        var read=resource.get("u",null,"externalId");assertEquals(200,read.getStatus());assertNull(((User)read.getEntity()).getExternalId());
        headers.put("If-Match","W/\"9\"");assertEquals(412,resource.update("u",json("{\"id\":\"u\",\"userName\":\"new\"}")).getStatus());assertEquals(0,backend.model.version());
        headers.put("If-Match",initialTag);assertEquals(200,resource.update("u",json("{\"id\":\"u\",\"userName\":\"new\"}")).getStatus());headers.clear();
        var patch=JsonSerialization.mapper.readValue("{\"schemas\":[\""+Scim.PATCH_OP_CORE_SCHEMA+"\"],\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":false}]}",PatchRequest.class);
        var patched=resource.patch("u",patch);assertEquals(200,patched.getStatus());assertEquals(Boolean.FALSE,((User)patched.getEntity()).getActive());assertTrue(patched.getHeaderString("ETag").startsWith("W/\"2-"));
        assertEquals(204,resource.delete("u").getStatus());assertEquals(404,resource.get("u",null,null).getStatus());
    }
    @Test public void userReplacementUsesPathIdAndChecksVersions() {
        var created = resource.create(json("{\"userName\":\"alice\"}"));
        headers.put("If-Match", created.getHeaderString("ETag"));
        assertEquals(400, resource.update("u", json("{\"id\":\"other\",\"userName\":\"wrong\"}")).getStatus());
        assertEquals(0, backend.model.version());
        var replaced = resource.update("u", json("{\"userName\":\"updated\"}"));
        assertEquals(200, replaced.getStatus());
        assertEquals("u", ((User) replaced.getEntity()).getId());
        assertEquals("updated", ((User) replaced.getEntity()).getUserName());
        assertNotEquals(created.getHeaderString("ETag"), replaced.getHeaderString("ETag"));
        assertEquals(412, resource.update("u", json("{\"userName\":\"stale\"}")).getStatus());
        assertEquals(1, backend.model.version());
    }

    @Test public void groupReplacementUsesPathIdAndRejectsMalformedBodies() {
        var groups = new ScopedScimHttpResource<>(session, new ScopedScimProvider<>(session, Group.class, backend),
                new ScopedScimAdminEvents(session, "c", "static-bearer", null, null), "https://host/Groups");
        assertEquals(201, groups.create(json("{\"displayName\":\"staff\"}")).getStatus());
        for (String invalid : List.of("[]", "{", "{\"displayName\":\"first\"} {}", "{\"id\":123,\"displayName\":\"wrong\"}"))
            assertEquals(400, groups.update("u", json(invalid)).getStatus());
        assertEquals(413, groups.update("u", new ByteArrayInputStream(new byte[ScopedScimHttpResource.MAX_BODY_BYTES + 1])).getStatus());
        var replaced = groups.update("u", json("{\"displayName\":\"engineering\"}"));
        assertEquals(200, replaced.getStatus());
        assertEquals("engineering", ((Group) replaced.getEntity()).getDisplayName());
        assertEquals("u", ((Group) replaced.getEntity()).getId());
    }

    @Test public void nativeSearchCountsBeforePagingAndSortIsExplicitlyUnsupported(){resource.create(json("{\"userName\":\"alice\"}"));var response=resource.getAll(null,null,null,null,null,999,0);assertEquals(200,response.getStatus());var list=(ListResponse<?>)response.getEntity();assertEquals(Integer.valueOf(1),list.getTotalResults());assertTrue(list.getResources().isEmpty());assertEquals(400,resource.getAll(null,null,null,"userName",null,1,100).getStatus());}
    @Test public void invalidPayloadUnknownAttributesAndForeignIdsFailClosed(){assertEquals(400,resource.create(json("{" )).getStatus());assertEquals(400,resource.create(json("{\"userName\":\"alice\",\"password\":\"secret\"}")).getStatus());assertNull(backend.model);assertTrue(rollback);assertEquals(404,resource.get("foreign",null,null).getStatus());}
    @Test public void oversizedBodiesAndPatchOperationsAreBounded() throws Exception {assertEquals(413,resource.create(new ByteArrayInputStream(new byte[ScopedScimHttpResource.MAX_BODY_BYTES+1])).getStatus());resource.create(json("{\"userName\":\"alice\"}"));var operation=new PatchRequest.PatchOperation();operation.setOp("replace");operation.setPath("active");operation.setValue(JsonSerialization.mapper.readTree("false"));var patch=new PatchRequest();patch.setSchemas(Set.of(Scim.PATCH_OP_CORE_SCHEMA));patch.setOperations(Collections.nCopies(101,operation));var response=resource.patch("u",patch);assertEquals(400,response.getStatus());assertEquals("tooMany",((ErrorResponse)response.getEntity()).getScimType());}
    @Test public void discoveryMatchesFrozenFeaturesAndHonestCapabilities(){assertEquals(1,ScopedScimDiscovery.types(true,false).size());assertEquals("User",ScopedScimDiscovery.types(true,false).get(0).getId());assertTrue(ScopedScimDiscovery.config().getPatch().getSupported());assertFalse(ScopedScimDiscovery.config().getSort().getSupported());assertFalse(ScopedScimDiscovery.config().getBulk().getSupported());assertFalse(ScopedScimDiscovery.config().getChangePassword().getSupported());assertEquals(2,ScopedScimDiscovery.schemas(true,true).size());}
    @Test public void errorEnvelopeNeverEchoesSubmittedIdentifiers(){var response=resource.get("alice@example.com",null,null);assertEquals(404,response.getStatus());assertFalse(((ErrorResponse)response.getEntity()).getDetail().contains("alice@example.com"));assertEquals("nosniff",response.getHeaderString("X-Content-Type-Options"));}
    @Test public void groupsUseNativeCrudPatchAndOrganizationResourceType() throws Exception {
        var provider=new ScopedScimProvider<Group>(session,Group.class,backend);
        assertEquals(org.keycloak.events.admin.ResourceType.ORGANIZATION_GROUP,provider.getAdminEventResourceType());
        var groups=new ScopedScimHttpResource<>(session,provider,new ScopedScimAdminEvents(session,"c","static-bearer",null,null),"https://host/Groups");
        assertEquals(201,groups.create(json("{\"displayName\":\"staff\",\"members\":[{\"value\":\"owned-user\"}]}")).getStatus());
        assertEquals(1,((Group)groups.get("u",null,null).getEntity()).getMembers().size());
        var patch=JsonSerialization.mapper.readValue("{\"schemas\":[\""+Scim.PATCH_OP_CORE_SCHEMA+"\"],\"Operations\":[{\"op\":\"remove\",\"path\":\"members[value eq \\\"owned-user\\\"]\"}]}",PatchRequest.class);
        assertEquals(200,groups.patch("u",patch).getStatus());assertTrue(((Group)groups.get("u",null,null).getEntity()).getMembers().isEmpty());assertEquals(204,groups.delete("u").getStatus());
    }
    @Test public void realmWideGroupsAuditAsRealmGroups(){
        backend.realmWide=true;
        assertEquals(org.keycloak.events.admin.ResourceType.GROUP,new ScopedScimProvider<Group>(session,Group.class,backend).getAdminEventResourceType());
        assertEquals(org.keycloak.events.admin.ResourceType.USER,new ScopedScimProvider<User>(session,User.class,backend).getAdminEventResourceType());
    }
    @Test public void pathlessAndExplicitGroupReplacementReconcileTheSameMembers() throws Exception {
        var groups=new ScopedScimHttpResource<>(session,new ScopedScimProvider<>(session,Group.class,backend),
                new ScopedScimAdminEvents(session,"c","static-bearer",null,null),"https://host/Groups");
        for (boolean explicit : List.of(false,true)) {
            for (var desired : List.of(List.<String>of(),List.of("c","d"),List.of("b","c"))) {
                assertEquals(201,groups.create(json("{\"displayName\":\"staff\",\"members\":[{\"value\":\"a\"},{\"value\":\"b\"}]}")).getStatus());
                var members=desired.stream().map(id->Map.of("value",id)).toList();
                var op=explicit?Map.of("op","replace","path","members","value",members)
                        :Map.of("op","replace","value",Map.of("members",members,"displayName","updated"));
                assertEquals(200,groups.patch("u",patch(op)).getStatus());
                var read=(Group)groups.get("u",null,null).getEntity();
                assertEquals(new HashSet<>(desired),read.getMembers().stream().map(member->member.getValue()).collect(java.util.stream.Collectors.toSet()));
                assertEquals(explicit?"staff":"updated",read.getDisplayName());
            }
        }
    }
    @Test public void removingAStaleEmailPreservesTheCurrentAddress() throws Exception {
        assertEquals(201,resource.create(json("{\"userName\":\"alice\",\"emails\":[{\"value\":\"new@example.com\"}]}")).getStatus());
        assertEquals(200,resource.patch("u",patch(Map.of("op","remove","path","emails[value eq \"old@example.com\"]"))).getStatus());
        var read=(User)resource.get("u",null,null).getEntity();
        assertEquals("new@example.com",read.getEmails().get(0).getValue());
        assertEquals(200,resource.patch("u",patch(Map.of("op","remove","path","emails[value eq \"NEW@example.com\"]"))).getStatus());
        read=(User)resource.get("u",null,null).getEntity();
        assertTrue(read.getEmails()==null||read.getEmails().isEmpty());
    }
    private static PatchRequest patch(Map<?,?> operation) {
        return JsonSerialization.mapper.convertValue(Map.of("schemas",List.of(Scim.PATCH_OP_CORE_SCHEMA),
                "Operations",List.of(operation)),PatchRequest.class);
    }
    @Test public void patchAndSearchBodiesAreBoundedBeforeNativeDeserialization(){assertEquals(413,resource.patchPayload("u",new ByteArrayInputStream(new byte[ScopedScimHttpResource.MAX_BODY_BYTES+1])).getStatus());assertEquals(413,resource.searchPayload(new ByteArrayInputStream(new byte[ScopedScimHttpResource.MAX_BODY_BYTES+1])).getStatus());assertEquals(400,resource.patchPayload("u",json("{")).getStatus());assertNull(backend.model);}
    static class Memory implements ScopedScimBackend {
        ScimProjection model;
        boolean realmWide;
        @Override public boolean realmWide(){return realmWide;}
        public void authorize(String kind,boolean write){}
        public ScimProjection get(String kind,String id){return model!=null&&model.getId().equals(id)?model:null;}
        public Page query(String kind,SearchOptions options,ScimResourceTypeProvider<?> provider){return new Page(model==null || ScopedScimBackend.offset(options)>0 || ScopedScimBackend.limit(options)==0?List.of():List.of(model), model==null?0:1);}
        public ScimProjection create(String kind,ScimProjection value){model=new ScimProjection("u");model.copyValues(value);model.put("projection_id","u");return model;}
        public ScimProjection update(String kind,ScimProjection value){value.setVersion(value.version() + 1);return model=value;}
        public void delete(String kind,ScimProjection value){model=null;}
    }
    interface Call {Object call(String name,Object[] args)throws Exception;}
    static <T>T proxy(Class<T> type,Call call){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},(p,m,a)->{Object value=call.call(m.getName(),a);if(value!=null)return value;if(m.getReturnType()==boolean.class)return false;if(m.getReturnType()==int.class)return 0;if(m.getReturnType()==long.class)return 0L;return null;}));}

    @Test public void httpDecorationDoesNotRehydrateSearchResults(){
        final int[] reads={0};
        var memory=new Memory(){@Override public ScimProjection get(String kind,String id){reads[0]++;return super.get(kind,id);}};
        var model=new ScimProjection("u");model.put("displayName","Good");model.put("members",List.of());memory.create("GROUP",model);
        var p=new ScopedScimProvider<>(session,Group.class,memory);
        var resource=new ScopedScimHttpResource<>(session,p,new ScopedScimAdminEvents(session,"c","static-bearer",null,null),"https://host/Groups");
        var response=resource.getAll(null,null,null,null,null,1,1);assertEquals(200,response.getStatus());
        var list=(ListResponse<?>)response.getEntity();assertEquals(Integer.valueOf(1),list.getTotalResults());
        assertEquals(memory.model.etag(),((Group)list.getResources().get(0)).getMeta().getVersion());
        assertEquals("Response metadata must use the already validated projection",0,reads[0]);
    }

    public KeycloakSession session() {
        return session;
    }
}
