package us.illimite.keycloak.scim.provisioning.scim;

import java.util.*;
import org.junit.*;
import static org.junit.Assert.*;
import org.keycloak.models.*;
import org.keycloak.models.jpa.entities.GroupEntity;
import org.keycloak.scim.resource.group.Group;
import org.keycloak.scim.resource.spi.*;
import org.keycloak.scim.protocol.ForbiddenException;
import org.keycloak.scim.protocol.response.*;
import us.illimite.keycloak.scim.provisioning.*;

/** Real scoped SQL/native filter with instrumented native membership/lock boundaries. */
public class ScopedScimGroupWorkTest {
    final ScopedScimJpaQueryTest db=new ScopedScimJpaQueryTest();
    final Map<String,Set<String>> memberships=new LinkedHashMap<>();
    final Set<String> privileged=new HashSet<>(),drifted=new HashSet<>();
    int memberChecks,groupReads;
    ScopedScimProvider<Group> provider;
    KeycloakScopedScimBackend backend;
    @BeforeClass public static void database() throws Exception {ScopedScimJpaQueryTest.database();}
    @AfterClass public static void close(){ScopedScimJpaQueryTest.close();}
    @Before public void setup(){
        db.setup();
        var original=db.session;
        var groups=ScopedScimJpaQueryTest.proxy(GroupProvider.class,(name,args)->{
            if(!name.equals("getGroupById"))return null;
            var group=db.em.find(GroupEntity.class,args[1]);
            return group==null?null:ScopedScimJpaQueryTest.proxy(GroupModel.class,(n,a)->n.equals("getName")?group.getName():null);
        });
        db.session=ScopedScimJpaQueryTest.proxy(KeycloakSession.class,(name,args)->{
            if(name.equals("groups"))return groups;
            if(name.equals("getProvider"))return original.getProvider((Class)args[0]);
            if(name.equals("getContext"))return original.getContext();
            if(name.equals("users"))return original.users();
            if(name.equals("getKeycloakSessionFactory"))return original.getKeycloakSessionFactory();
            return null;
        });
        var access=ScopedScimJpaQueryTest.proxy(ProvisioningNativeAccess.class,(name,args)->{
            if(name.equals("groupMembers")){groupReads++;return memberships.get(args[1]);}
            if(name.equals("bindingPresent"))return true;
            if(name.equals("lockUser")){memberChecks++;var user=db.users.get(args[1]);return new ProvisioningNativeAccess.UserState(user.isEnabled(),true,privileged.contains(args[1]),false,drifted.contains(args[1])?Set.of():Set.of("org"),Set.of());}
            return null;
        });
        var store=new JpaProvisioningStore(db.em);
        backend=new KeycloakScopedScimBackend(db.session,db.scope,store,new ProvisioningService(store,access),access);
        provider=new ScopedScimProvider<>(db.session,Group.class,backend);
    }
    @After public void cleanup(){db.cleanup();}
    void group(String id,String name,Set<String> members){
        var nativeGroup=new GroupEntity();nativeGroup.setId("native-"+id);nativeGroup.setName(name);nativeGroup.setRealm("realm");db.em.persist(nativeGroup);
        var row=new ProvisionedResourceEntity();row.id=id;row.realmId="realm";row.connectionId="connection";row.kind="GROUP";row.nativeId=nativeGroup.getId();row.externalId=id;row.externalIdHash=id;row.active=true;row.connectorCreated=true;db.em.persist(row);
        memberships.put(nativeGroup.getId(),members);db.em.flush();
    }
    Set<String> users(int count){Set<String> ids=new LinkedHashSet<>();for(int i=0;i<count;i++){String id="member-"+i;db.row(id,id,true,true,"connection",id);ids.add("native-"+id);}return ids;}
    SearchOptions options(String filter,int start,int count){return SearchOptions.builder().withFilter(filter).withStartIndex(start).withCount(count).build();}
    @Test public void denseGraphSmallAndZeroPagesFailBeforeAnyMemberLocks(){
        var members=users(100);for(int i=0;i<101;i++)group("g"+i,"Dense "+i,members);
        for(int count:List.of(0,1)){
            var query=options(null,1,count);
            assertThrows(ScimPatchException.class,()->provider.getAll(query).toList());
            assertThrows(ScimPatchException.class,()->provider.count(query,0));
            assertEquals("Over-budget graph must fail before user lifecycle checks",0,memberChecks);
        }
        var atLimit=options("id ne \"g100\"",1,1);assertEquals(1,provider.getAll(atLimit).count());assertEquals(Long.valueOf(100),provider.count(atLimit,1));assertEquals(100,memberChecks);
        var http=new ScopedScimHttpContractTest();http.setup();
        var resource=new ScopedScimHttpResource<>(http.session,provider,new ScopedScimAdminEvents(http.session,"c","static-bearer",null,null),"https://host/Groups");
        var response=resource.getAll(null,null,null,null,null,1,1);assertEquals(400,response.getStatus());
        assertEquals("tooMany",((ErrorResponse)response.getEntity()).getScimType());assertEquals("no-store",response.getHeaderString("Cache-Control"));
        assertEquals("Rejected HTTP search must not add member checks",100,memberChecks);
    }
    @Test public void distinctMemberBudgetFailsBeforeLocksEvenWithFewGroups(){
        var all=new ArrayList<>(users(1001));group("g0","First",new LinkedHashSet<>(all.subList(0,501)));group("g1","Second",new LinkedHashSet<>(all.subList(501,1001)));
        assertThrows(ScimPatchException.class,()->provider.count(options(null,1,0),0));assertEquals(0,memberChecks);
        var narrowed=options("id eq \"g0\"",1,1);assertEquals(1,provider.getAll(narrowed).count());assertEquals(Long.valueOf(1),provider.count(narrowed,1));assertEquals(501,memberChecks);
    }
    @Test public void sharedMembersAreValidatedOnceAndFilteredPagingHasExactCount(){
        var members=users(40);for(int i=0;i<8;i++)group("g"+i,"Selected "+i,members);group("other","Other",Set.of("native-foreign"));
        var query=options("displayName sw \"Selected\"",3,1);
        var result=provider.getAll(query).toList();assertEquals(List.of("g2"),result.stream().map(Group::getId).toList());
        assertEquals(40,result.get(0).getMembers().size());assertEquals(Long.valueOf(8),provider.count(query,1));
        assertEquals("Repeated group edges must reuse validated member state",40,memberChecks);
        memberChecks=0;var countOnly=options("displayName sw \"Selected\"",999,0);assertEquals(0,provider.getAll(countOnly).count());assertEquals(Long.valueOf(8),provider.count(countOnly,0));assertEquals(40,memberChecks);
    }
    @Test public void foreignInactiveAndPrivilegedOffPageMembersRemainFailClosed(){
        group("g0","Good",Set.of("native-a"));group("g1","Unsafe",Set.of("native-foreign"));
        assertThrows(ForbiddenException.class,()->provider.getAll(options(null,1,1)).toList());
        memberships.put("native-g1",Set.of("native-b"));assertThrows(ForbiddenException.class,()->provider.count(options(null,1,0),0));
        memberships.put("native-g1",Set.of("native-a"));privileged.add("native-a");assertEquals(Long.valueOf(0),provider.count(options(null,1,0),0));
        privileged.clear();drifted.add("native-a");assertEquals(Long.valueOf(0),provider.count(options(null,1,0),0));
    }
    @Test public void memberValidationDoesNotSurviveAnotherRead(){
        group("g0","Good",Set.of("native-a"));assertNotNull(backend.get("GROUP","g0"));
        db.users.get("native-a").setEnabled(false);db.em.flush();assertThrows(ForbiddenException.class,()->backend.get("GROUP","g0"));
        assertThrows(ForbiddenException.class,()->provider.count(options(null,1,0),0));
    }
    @Test public void cachedCountIsInvalidatedEvenWhenPatchFails(){
        group("g0","Good",Set.of("native-a"));var query=options(null,1,0);assertEquals(Long.valueOf(1),provider.count(query,0));
        var group=new Group();group.setId("g0");assertThrows(ModelValidationException.class,()->provider.patch(group,null));
        memberships.put("native-g0",Set.of("native-foreign"));assertThrows(ForbiddenException.class,()->provider.count(query,0));
        assertThrows(ForbiddenException.class,()->backend.get("GROUP","g0"));
    }
    @Test public void httpDecorationDoesNotRehydrateSearchResults(){
        var http=new ScopedScimHttpContractTest();http.setup();
        final int[] reads={0};
        var memory=new ScopedScimHttpContractTest.Memory(){@Override public ScimProjection get(String kind,String id){reads[0]++;return super.get(kind,id);}};
        var model=new ScimProjection("u");model.put("displayName","Good");model.put("members",List.of());memory.create("GROUP",model);
        var p=new ScopedScimProvider<>(http.session,Group.class,memory);
        var resource=new ScopedScimHttpResource<>(http.session,p,new ScopedScimAdminEvents(http.session,"c","static-bearer",null,null),"https://host/Groups");
        var response=resource.getAll(null,null,null,null,null,1,1);assertEquals(200,response.getStatus());
        var list=(ListResponse<?>)response.getEntity();assertEquals(Integer.valueOf(1),list.getTotalResults());
        assertEquals(memory.model.etag(),((Group)list.getResources().get(0)).getMeta().getVersion());
        assertEquals("Response metadata must use the already validated projection",0,reads[0]);
    }
}
