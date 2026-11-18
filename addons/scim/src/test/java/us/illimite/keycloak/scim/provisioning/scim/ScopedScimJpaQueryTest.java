package us.illimite.keycloak.scim.provisioning.scim;
import org.junit.*;
import static org.junit.Assert.*;
import java.util.*;
import java.util.jar.JarFile;
import java.io.File;
import java.lang.reflect.Proxy;
import jakarta.persistence.*;
import org.hibernate.cfg.Configuration;
import org.hibernate.SessionFactory;
import org.keycloak.models.*;
import org.keycloak.models.jpa.entities.UserEntity;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.scim.resource.user.User;
import org.keycloak.scim.resource.spi.SearchOptions;
import us.illimite.keycloak.scim.provisioning.*;
/** Real native parser/evaluator + Hibernate SQL; native user state is represented by a small fixture. */
public class ScopedScimJpaQueryTest {
    static SessionFactory factory;
    KeycloakSession session;String authorization;String httpMethod="GET";EntityManager em;ScopedScimProvider<User> provider;ProvisioningScope scope=new ProvisioningScope("realm","org","connection");
    Map<String,UserEntity> users=new HashMap<>();
    @BeforeClass public static void database() throws Exception {
        ScopedScimHttpContractTest.responseRuntime();
        var config=new Configuration().setProperty("hibernate.connection.driver_class","org.h2.Driver").setProperty("hibernate.connection.url","jdbc:h2:mem:scim;DB_CLOSE_DELAY=-1;NON_KEYWORDS=VALUE").setProperty("hibernate.hbm2ddl.auto","create-drop").setProperty("hibernate.query.startup_check","false");
        try(var jar=new JarFile(new File(UserEntity.class.getProtectionDomain().getCodeSource().getLocation().toURI()))){for(var entry:Collections.list(jar.entries()))if(entry.getName().endsWith(".class")){var type=Class.forName(entry.getName().replace('/','.').replace(".class",""),false,UserEntity.class.getClassLoader());if(type.isAnnotationPresent(Entity.class))config.addAnnotatedClass(type);}}
        config.addAnnotatedClass(ProvisionedResourceEntity.class).addAnnotatedClass(ProvisioningConnectionEntity.class).addAnnotatedClass(ProvisioningCredentialEntity.class);factory=config.buildSessionFactory();
    }
    @AfterClass public static void close(){if(factory!=null)factory.close();ScopedScimHttpContractTest.restoreRuntime();}
    @Before public void setup(){
        em=factory.createEntityManager();em.getTransaction().begin();
        var nativeOrg=new org.keycloak.models.jpa.entities.OrganizationEntity();nativeOrg.setId("org");nativeOrg.setRealmId("realm");nativeOrg.setName("Organization");nativeOrg.setEnabled(true);em.persist(nativeOrg);
        var connection=new ProvisioningConnectionEntity();connection.organizationId="org";connection.id="connection";connection.realmId="realm";connection.state="ACTIVE";connection.clientBindingHash="hash";em.persist(connection);
        var realm=proxy(RealmModel.class,(n,a)->switch(n){case "getId"->"realm";case "getEventsListenersStream"->java.util.stream.Stream.empty();default->null;});
        var context=proxy(KeycloakContext.class,(name,args)->switch(name){case "getRealm"->realm;case "getConnection"->proxy(org.keycloak.common.ClientConnection.class,(n,a)->n.equals("getRemoteAddr")?"127.0.0.1":null);case "getRequestHeaders"->proxy(jakarta.ws.rs.core.HttpHeaders.class,(n,a)->n.equals("getHeaderString")&&"Authorization".equals(a[0])?authorization:null);
            case "getHttpRequest"->proxy(org.keycloak.http.HttpRequest.class,(n,a)->n.equals("getHttpMethod")?httpMethod:null);default->null;});
        var org=proxy(OrganizationModel.class,(n,a)->switch(n){case "getId"->"org";case "isEnabled"->true;default->null;});
        var organizations=proxy(org.keycloak.organization.OrganizationProvider.class,(n,a)->switch(n){case "getById"->org;case "isEnabled"->true;case "getOrganizationGroup"->proxy(GroupModel.class,(n2,a2)->"getId".equals(n2)?"root":null);default->null;});
        var nativeUsers=proxy(UserProvider.class,(name,args)->{if(!name.equals("getUserById"))return null;UserEntity entity=users.get(args[1]);if(entity==null)return null;return proxy(UserModel.class,(n,a)->switch(n){case "getId"->entity.getId();case "getUsername"->entity.getUsername();case "getEmail"->entity.getEmail();case "getFirstName"->entity.getFirstName();case "getLastName"->entity.getLastName();default->null;});});
        var jpa=proxy(JpaConnectionProvider.class,(n,a)->n.equals("getEntityManager")?em:null);
        session=proxy(KeycloakSession.class,(name,args)->switch(name){case "getContext"->context;case "getProvider"->args[0]==org.keycloak.organization.OrganizationProvider.class?organizations:jpa;case "users"->nativeUsers;case "getKeycloakSessionFactory"->proxy(KeycloakSessionFactory.class,(n,a)->n.equals("getProviderFactoriesStream")?java.util.stream.Stream.empty():n.equals("getProviderFactory")?new us.illimite.keycloak.scim.maintenance.ScimMaintenanceFactory():null);default->null;});
        var access=proxy(ProvisioningNativeAccess.class,(name,args)->{if(name.equals("bindingPresent"))return true;if(name.equals("lockUser")){var user=users.get(args[1]);return new ProvisioningNativeAccess.UserState(user.isEnabled(),true,false,false,Set.of("org"),Set.of());}return null;});
        var store=new JpaProvisioningStore(em);var backend=new KeycloakScopedScimBackend(session,scope,store,new ProvisioningService(store,access),access);provider=new ScopedScimProvider<>(session,User.class,backend);
        row("a","Exact",true,true,"connection","alice");row("b","exact",false,true,"connection","bob");row("c","admin-disabled",true,false,"connection","charlie");row("foreign","foreign",true,true,"other","alice-foreign");em.flush();
    }
    @After public void cleanup(){em.getTransaction().rollback();em.close();}
    void row(String id,String external,boolean active,boolean enabled,String connection,String username){var nativeUser=new UserEntity();nativeUser.setId("native-"+id);nativeUser.setRealmId("realm");nativeUser.setUsername(username);nativeUser.setEnabled(enabled);em.persist(nativeUser);users.put(nativeUser.getId(),nativeUser);var row=new ProvisionedResourceEntity();row.id=id;row.realmId="realm";row.connectionId=connection;row.kind="USER";row.nativeId=nativeUser.getId();row.externalId=external;row.externalIdHash=id;row.active=active;row.connectorCreated=true;row.membershipOwned=true;em.persist(row);}
    List<String> ids(String filter){var options=SearchOptions.builder().withFilter(filter).withCount(100).withStartIndex(1).build();return provider.getAll(options).map(User::getId).toList();}
    @Test public void repeatedUserPostCannotDeactivateAnExistingUser() {
        var connection=new ProvisioningConnectionEntity();
        connection.id="create-only";connection.realmId="realm";connection.organizationId="org";
        connection.clientBindingHash="create-only-hash";connection.state="ACTIVE";connection.scopes="post:users";
        em.persist(connection);
        var user=new UserEntity();user.setId("native-post");user.setUsername("sasha");user.setEnabled(true);
        users.put(user.getId(),user);
        var access=proxy(ProvisioningNativeAccess.class,(name,args)->switch(name){
            case "bindingPresent"->true;
            case "create"->user.getId();
            case "userProfile"->new ProvisioningService.UserProfile(user.getUsername(),null,null,null);
            case "lockUser"->new ProvisioningNativeAccess.UserState(true,true,false,false,Set.of("org"),Set.of());
            default->null;
        });
        var store=new JpaProvisioningStore(em);
        var backend=new KeycloakScopedScimBackend(session,ProvisioningScope.of(connection),store,new ProvisioningService(store,access),access);
        var http=new ScopedScimHttpContractTest();http.setup();
        var resource=new ScopedScimHttpResource<>(http.session,new ScopedScimProvider<>(http.session,User.class,backend),
                new ScopedScimAdminEvents(http.session,connection.id,"static-bearer",null,null),"https://host/Users");
        httpMethod="POST";
        String activeUser="{\"userName\":\"sasha\",\"externalId\":\"directory-id\"}";
        var first=resource.create(ScopedScimHttpContractTest.json(activeUser));
        assertEquals(201,first.getStatus());
        var retry=resource.create(ScopedScimHttpContractTest.json(activeUser));
        assertEquals(201,retry.getStatus());
        assertEquals(first.getHeaderString("ETag"),retry.getHeaderString("ETag"));
        var changed=resource.create(ScopedScimHttpContractTest.json("{\"userName\":\"sasha\",\"externalId\":\"directory-id\",\"active\":false}"));
        assertEquals(409,changed.getStatus());
        String id=((User)first.getEntity()).getId();
        assertTrue(em.find(ProvisionedResourceEntity.class,id).active);
        assertEquals(0,em.find(ProvisionedResourceEntity.class,id).version);
    }
    @Test public void nativeFilterUsesBindingActiveAndIndependentAdminDisable(){assertEquals(List.of("b","c"),ids("active eq false"));assertEquals(List.of("a"),ids("active eq true"));}
    @Test public void exactExternalIdAndProjectedIdNeverUseNativeGlobalFields(){assertEquals(List.of("a"),ids("externalId eq \"Exact\""));assertEquals(List.of("b"),ids("externalId eq \"exact\""));assertTrue(ids("id eq \"native-a\"").isEmpty());assertEquals(List.of("a"),ids("id eq \"a\""));assertEquals(List.of("a"),ids("urn:ietf:params:scim:schemas:core:2.0:User:externalId eq \"Exact\""));}
    @Test public void orNotUnknownAndSqlInjectionCannotEscapeConnection(){assertEquals(List.of("a","b","c"),ids("userName sw \"alice\" or not (id eq \"foreign\")"));assertTrue(ids("externalId eq \"' OR 1=1 --\"").isEmpty());assertTrue(ids("not (unknown eq \"x\")").isEmpty());assertTrue(ids("groups.value eq \"foreign\"").isEmpty());}
    @Test public void zeroCountAndPastLastPageReturnFullFilteredCount(){var options=SearchOptions.builder().withFilter("active eq false").withCount(0).withStartIndex(900).build();assertEquals(0,provider.getAll(options).count());assertEquals(Long.valueOf(2),provider.count(options,0));}
    @Test public void nativeFilterRejectsMalformedAndOversizedExpressions(){assertThrows(RuntimeException.class,()->ids("active eq"));assertThrows(RuntimeException.class,()->ids("id eq \""+"x".repeat(2100)+"\""));}
    @Test public void candidateLimitFailsWithoutPartialCount(){for(int i=0;i<998;i++)row("extra-"+i,"source-"+i,true,true,"connection","load-"+i);em.flush();assertThrows(org.keycloak.scim.resource.spi.ScimPatchException.class,()->ids(null));assertEquals(List.of("a"),ids("id eq \"a\""));}
    @Test public void teardownReadsScopedNativeMembershipsAndDistinguishesAbsence() {
        var access=new KeycloakProvisioningNativeAccess(session);
        var realmScope=ProvisioningScope.realmWide("realm","connection");
        assertFalse(access.teardownUserPresent(scope,"absent",false,true));
        assertTrue(access.teardownUserPresent(scope,"native-a",false,true));
        assertTrue(access.teardownUserPresent(realmScope,"native-a",false,true));

        assertEquals("membership_conflict",assertThrows(ProvisioningException.class,
                ()->access.teardownUserPresent(scope,"native-a",true,true)).getMessage());
        var rootMember=new org.keycloak.models.jpa.entities.UserGroupMembershipEntity();
        rootMember.setGroupId("root");rootMember.setUser(users.get("native-a"));em.persist(rootMember);em.flush();
        assertTrue(access.teardownUserPresent(scope,"native-a",true,true));

        var group=new org.keycloak.models.jpa.entities.GroupEntity();
        group.setId("foreign-group");group.setName("Foreign");group.setRealm("realm");group.setType(GroupModel.Type.ORGANIZATION.intValue());
        group.setOrganization(em.find(org.keycloak.models.jpa.entities.OrganizationEntity.class,"org"));
        em.persist(group);
        var member=new org.keycloak.models.jpa.entities.UserGroupMembershipEntity();
        member.setGroupId(group.getId());member.setUser(users.get("native-a"));em.persist(member);em.flush();
        assertEquals("membership_conflict",assertThrows(ProvisioningException.class,
                ()->access.teardownUserPresent(scope,"native-a",false,true)).getMessage());
        assertTrue(access.teardownUserPresent(realmScope,"native-a",false,true));
        group.setOrganization(null);group.setType(GroupModel.Type.REALM.intValue());em.flush();
        assertTrue(access.teardownUserPresent(scope,"native-a",false,true));
        assertEquals("membership_conflict",assertThrows(ProvisioningException.class,
                ()->access.teardownUserPresent(realmScope,"native-a",false,true)).getMessage());
    }
    @Test public void staticBearerGateRechecksRevocationConnectionAndDraftDiscovery(){
        var store=new JpaProvisioningStore(em);var access=new KeycloakProvisioningNativeAccess(session);var credentials=new ProvisioningCredentialService(store,access,java.time.Clock.systemUTC());
        var secret=credentials.issue(scope,java.time.Instant.now().getEpochSecond()+3600);authorization="Bearer "+secret.secret();
        assertEquals(scope,OrgScimAuthentication.authenticate(session,"connection",false,()->{}).scope());
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.authenticate(session,"foreign",false,()->{})).getResponse().getStatus());
        var row=store.lockConnection(scope);row.state="DRAFT";em.flush();assertEquals(scope,OrgScimAuthentication.authenticate(session,"connection",true,()->{}).scope());
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.authenticate(session,"connection",false,()->{})).getResponse().getStatus());
        row.state="ACTIVE";em.flush();credentials.revoke(scope,secret.id());
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.authenticate(session,"connection",true,()->{})).getResponse().getStatus());
        var next=credentials.issue(scope,java.time.Instant.now().getEpochSecond()+3600);authorization="Bearer "+next.secret();row.state="DISABLED";em.flush();
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.authenticate(session,"connection",true,()->{})).getResponse().getStatus());
    }
    interface Call {Object call(String name,Object[] args);}
    static <T>T proxy(Class<T> type,Call call){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},(p,m,a)->{Object value=call.call(m.getName(),a);if(value!=null)return value;if(m.getReturnType()==boolean.class)return false;if(m.getReturnType()==int.class)return 0;if(m.getReturnType()==long.class)return 0L;return null;}));}
}
