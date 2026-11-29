package us.illimite.keycloak.scim.repositories.directory;

import static org.junit.Assert.*;

import org.junit.*;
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

import us.illimite.keycloak.scim.actions.OrgScimAuthenticationTest;
import us.illimite.keycloak.scim.controllers.ScopedScimHttpContractTest;
import us.illimite.keycloak.scim.controllers.ScopedScimHttpResource;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningUserProfile;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.providers.events.ScopedScimAdminEvents;
import us.illimite.keycloak.scim.providers.scim.ScopedScimProvider;
import us.illimite.keycloak.scim.repositories.provisioning.JpaProvisioningStore;
import us.illimite.keycloak.scim.repositories.provisioning.KeycloakProvisioningNativeAccess;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningNativeAccess;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;
import us.illimite.keycloak.scim.services.ProvisioningService;

/** Real native parser/evaluator + Hibernate SQL; native user state is represented by a small fixture. */
public class ScopedScimJpaQueryTest {
    static SessionFactory factory;
    boolean localTables=true;
    KeycloakSession session;String authorization;String httpMethod="GET";EntityManager em;ScopedScimProvider<User> provider;ProvisioningScope scope=new ProvisioningScope("realm","org","connection");
    Map<String,UserEntity> users=new HashMap<>();
    @BeforeClass public static void database() throws Exception {
        ScopedScimHttpContractTest.responseRuntime();
        var config=new Configuration().setProperty("hibernate.connection.driver_class","org.h2.Driver").setProperty("hibernate.connection.url","jdbc:h2:mem:scim;DB_CLOSE_DELAY=-1;NON_KEYWORDS=VALUE").setProperty("hibernate.hbm2ddl.auto","create-drop").setProperty("hibernate.query.startup_check","false").setProperty("hibernate.generate_statistics","true");
        try(var jar=new JarFile(new File(UserEntity.class.getProtectionDomain().getCodeSource().getLocation().toURI()))){for(var entry:Collections.list(jar.entries()))if(entry.getName().endsWith(".class")){var type=Class.forName(entry.getName().replace('/','.').replace(".class",""),false,UserEntity.class.getClassLoader());if(type.isAnnotationPresent(Entity.class))config.addAnnotatedClass(type);}}
        config.addAnnotatedClass(ProvisionedResourceEntity.class).addAnnotatedClass(ProvisioningConnectionEntity.class).addAnnotatedClass(ProvisioningCredentialEntity.class);factory=config.buildSessionFactory();
    }
    @AfterClass public static void close(){if(factory!=null)factory.close();ScopedScimHttpContractTest.restoreRuntime();}
    @Before public void setup(){
        em=factory.createEntityManager();em.getTransaction().begin();
        var nativeOrg=new org.keycloak.models.jpa.entities.OrganizationEntity();nativeOrg.setId("org");nativeOrg.setRealmId("realm");nativeOrg.setName("Organization");nativeOrg.setEnabled(true);nativeOrg.setGroupId("root");em.persist(nativeOrg);
        var root=new org.keycloak.models.jpa.entities.GroupEntity();root.setId("root");root.setRealm("realm");root.setParentId(" ");root.setName("Organization");root.setType(GroupModel.Type.ORGANIZATION.intValue());root.setOrganization(nativeOrg);em.persist(root);
        var connection=new ProvisioningConnectionEntity();connection.organizationId="org";connection.id="connection";connection.realmId="realm";connection.state="ACTIVE";connection.clientBindingHash="hash";em.persist(connection);
        var realm=proxy(RealmModel.class,(n,a)->switch(n){case "getId"->"realm";case "getComponentsStream"->java.util.stream.Stream.empty();case "getEventsListenersStream"->java.util.stream.Stream.empty();default->null;});
        var context=proxy(KeycloakContext.class,(name,args)->switch(name){case "getRealm"->realm;case "getPermissions"->localTables?new org.keycloak.services.DefaultPermissions(null,null):null;case "getConnection"->proxy(org.keycloak.common.ClientConnection.class,(n,a)->n.equals("getRemoteAddr")?"127.0.0.1":null);case "getRequestHeaders"->proxy(jakarta.ws.rs.core.HttpHeaders.class,(n,a)->n.equals("getHeaderString")&&"Authorization".equals(a[0])?authorization:null);
            case "getHttpRequest"->proxy(org.keycloak.http.HttpRequest.class,(n,a)->n.equals("getHttpMethod")?httpMethod:null);default->null;});
        var org=proxy(OrganizationModel.class,(n,a)->switch(n){case "getId"->"org";case "isEnabled"->true;default->null;});
        var organizations=proxy(org.keycloak.organization.OrganizationProvider.class,(n,a)->switch(n){case "getById"->org;case "isEnabled"->true;case "getOrganizationGroup"->proxy(GroupModel.class,(n2,a2)->"getId".equals(n2)?"root":null);default->null;});
        var nativeUsers=proxy(UserProvider.class,(name,args)->{if(!name.equals("getUserById"))return null;UserEntity entity=users.get(args[1]);if(entity==null)return null;return proxy(UserModel.class,(n,a)->switch(n){case "getId"->entity.getId();case "getUsername"->entity.getUsername();case "getEmail"->entity.getEmail();case "getFirstName"->entity.getFirstName();case "getLastName"->entity.getLastName();default->null;});});
        var jpa=proxy(JpaConnectionProvider.class,(n,a)->n.equals("getEntityManager")?em:null);
        session=proxy(KeycloakSession.class,(name,args)->switch(name){case "getContext"->context;case "getProvider"->args[0]==org.keycloak.organization.OrganizationProvider.class?organizations:jpa;case "users"->nativeUsers;case "getKeycloakSessionFactory"->proxy(KeycloakSessionFactory.class,(n,a)->n.equals("getProviderFactoriesStream")?java.util.stream.Stream.empty():n.equals("getProviderFactory")?(a[0]==org.keycloak.organization.OrganizationProvider.class?new org.keycloak.organization.jpa.JpaOrganizationProviderFactory():new us.illimite.keycloak.scim.providers.events.ScimMaintenanceFactory()):null);default->null;});
        var access=proxy(ProvisioningNativeAccess.class,(name,args)->{if(name.equals("bindingPresent"))return true;if(name.equals("lockUser")||name.equals("lockBoundUser")){var user=users.get(args[1]);return new ProvisioningNativeAccess.UserState(user.isEnabled(),true,false,false,Set.of("org"),Set.of());}return null;});
        var store=new JpaProvisioningStore(em);var backend=new KeycloakScopedScimBackend(session,scope,store,new ProvisioningService(store,access),access);provider=new ScopedScimProvider<>(session,User.class,backend);
        row("a","Exact",true,true,"connection","alice");row("b","exact",false,true,"connection","bob");row("c","admin-disabled",true,false,"connection","charlie");row("foreign","foreign",true,true,"other","alice-foreign");em.flush();
    }
    @After public void cleanup(){em.getTransaction().rollback();em.close();}
    void row(String id,String external,boolean active,boolean enabled,String connection,String username){var nativeUser=new UserEntity();nativeUser.setId("native-"+id);nativeUser.setRealmId("realm");nativeUser.setUsername(username);nativeUser.setEnabled(enabled);em.persist(nativeUser);var membership=new org.keycloak.models.jpa.entities.UserGroupMembershipEntity();membership.setUser(nativeUser);membership.setGroupId("root");em.persist(membership);users.put(nativeUser.getId(),nativeUser);var row=new ProvisionedResourceEntity();row.id=id;row.realmId="realm";row.connectionId=connection;row.kind="USER";row.nativeId=nativeUser.getId();row.externalId=external;row.externalIdHash=id;row.active=active;row.connectorCreated=true;row.membershipOwned=true;em.persist(row);}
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
            case "userProfile"->new ProvisioningUserProfile(user.getUsername(),null,null,null);
            case "lockUser","lockBoundUser"->new ProvisioningNativeAccess.UserState(true,true,false,false,Set.of("org"),Set.of());
            default->null;
        });
        var store=new JpaProvisioningStore(em);
        var backend=new KeycloakScopedScimBackend(session,connection.scope(),store,new ProvisioningService(store,access),access);
        var http=new ScopedScimHttpContractTest();http.setup();
        var resource=new ScopedScimHttpResource<>(http.session(),new ScopedScimProvider<>(http.session(),User.class,backend),
                new ScopedScimAdminEvents(http.session(),connection.id,"static-bearer",null,null),"https://host/Users");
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
    @Test public void largeFilteredUserPagesCountOnlyVisibleResourcesWithoutLoadingTheDirectory() {
        for(int i=0;i<1200;i++) {
            String id=String.format("employee-%04d",i);
            row(id,id,true,true,"connection",id);
        }
        users.get("native-employee-0000").setServiceAccountClientLink("client");
        users.get("native-employee-0600").setFederationLink("federation");
        em.createQuery("delete from UserGroupMembershipEntity m where m.user.id='native-employee-1199'").executeUpdate();
        em.flush();em.clear();
        var stats=factory.getStatistics(); stats.clear();
        var filter="userName sw \"employee-\"";
        var first=SearchOptions.builder().withFilter(filter).withCount(1).withStartIndex(1).build();
        assertEquals(List.of("employee-0001"),provider.getAll(first).map(User::getId).toList());
        assertEquals(Long.valueOf(1197),provider.count(first,1));
        long firstCost=stats.getPrepareStatementCount();
        stats.clear();
        var deep=SearchOptions.builder().withFilter(filter).withCount(4).withStartIndex(1195).build();
        assertEquals(List.of("employee-1196","employee-1197","employee-1198"),provider.getAll(deep).map(User::getId).toList());
        assertEquals(Long.valueOf(1197),provider.count(deep,3));
        assertTrue("Bounded SQL statements: "+stats.getPrepareStatementCount(),stats.getPrepareStatementCount()<=firstCost+1 && firstCost<25);
        assertEquals("No directory entity hydration",0,stats.getEntityLoadCount());
        var countOnly=SearchOptions.builder().withFilter(filter).withCount(0).withStartIndex(2000).build();
        assertEquals(0,provider.getAll(countOnly).count());assertEquals(Long.valueOf(1197),provider.count(countOnly,0));
    }
    private org.keycloak.models.jpa.entities.GroupEntity group(String id,String parent) {
        var group=new org.keycloak.models.jpa.entities.GroupEntity(); group.setId(id); group.setName(id); group.setRealm("realm");
        group.setOrganization(em.find(org.keycloak.models.jpa.entities.OrganizationEntity.class,"org"));
        group.setType(GroupModel.Type.ORGANIZATION.intValue());group.setParentId(parent);em.persist(group);
        var row=new ProvisionedResourceEntity();row.id="scim-"+id;row.kind="GROUP";row.nativeId=id;
        row.realmId="realm";row.connectionId="connection";row.externalId=id;row.externalIdHash=id;row.connectorCreated=true;em.persist(row);
        return group;
    }
    private void join(String username,String groupId) {
        var membership=new org.keycloak.models.jpa.entities.UserGroupMembershipEntity();
        membership.setUser(users.get("native-"+username));membership.setGroupId(groupId);em.persist(membership);
    }
    private ScopedScimProvider<org.keycloak.scim.resource.group.Group> groups() {
        var nativeAccess=proxy(ProvisioningNativeAccess.class,(name,args)->"bindingPresent".equals(name)?true:null);
        var store=new JpaProvisioningStore(em);
        var backend=new KeycloakScopedScimBackend(session,scope,store,new ProvisioningService(store,nativeAccess),nativeAccess);
        return new ScopedScimProvider<>(session,org.keycloak.scim.resource.group.Group.class,backend);
    }

    @Test public void nativeSqlRejectsMatchingOversizedGroupBeforePagingButAllowsNarrowFilters() {
        group("empty","root"); group("oversized","root");
        for(int i=0;i<=1000;i++) {
            String id="large-group-member-"+i;
            var user=new UserEntity();user.setId("native-"+id);user.setRealmId("realm");user.setUsername(id);
            em.persist(user);users.put(user.getId(),user);join(id,"oversized");
        }
        em.flush();em.clear();
        var provider=groups();
        for(int count:List.of(0,1)) {
            var all=SearchOptions.builder().withCount(count).withStartIndex(1).build();
            assertEquals("invalid_members",assertThrows(ModelValidationException.class,()->provider.count(all,0)).getMessage());
        }
        var empty=SearchOptions.builder().withFilter("id eq \"scim-empty\"").withCount(1).build();
        assertEquals(1,provider.getAll(empty).count());assertEquals(Long.valueOf(1),provider.count(empty,1));
    }

    @Test public void groupPagesKeepEmptyGroupsAndSharedMembersAcrossPageBoundaries() {
        for(String id:List.of("01-empty","02-pair","03-empty","04-single"))group(id,"root");
        row("d","shared-team-member",true,true,"connection","dora");
        join("a","02-pair");join("d","02-pair");join("a","04-single");
        em.flush();em.clear();
        var groups=groups();
        var first=SearchOptions.builder().withCount(2).withStartIndex(1).build();
        var second=SearchOptions.builder().withCount(2).withStartIndex(3).build();
        var stats=factory.getStatistics();stats.clear();
        var firstPage=groups.getAll(first).toList();
        assertEquals(List.of("scim-01-empty","scim-02-pair"),firstPage.stream().map(g->g.getId()).toList());
        assertTrue(firstPage.get(0).getMembers().isEmpty());
        assertEquals(List.of("a","d"),firstPage.get(1).getMembers().stream().map(m->m.getValue()).toList());
        assertEquals(Long.valueOf(4),groups.count(first,2));
        var secondPage=groups.getAll(second).toList();
        assertEquals(List.of("scim-03-empty","scim-04-single"),secondPage.stream().map(g->g.getId()).toList());
        assertTrue(secondPage.get(0).getMembers().isEmpty());
        assertEquals(List.of("a"),secondPage.get(1).getMembers().stream().map(m->m.getValue()).toList());
        assertEquals(Long.valueOf(4),groups.count(second,2));
        for(var type:List.of(ProvisionedResourceEntity.class,UserEntity.class,org.keycloak.models.jpa.entities.GroupEntity.class))
            assertEquals("No directory hydration for "+type.getSimpleName(),0,stats.getEntityStatistics(type.getName()).getLoadCount());
    }

    @Test public void nativeSqlValidatesGroupsAndMembersIncludingInheritedRoles() {
        var parent=group("ancestor","root"); var child=group("child","ancestor"); var team=group("team","root"); group("empty","root");
        var protectedUser="privileged";row(protectedUser,"subject",true,true,"connection",protectedUser);
        join(protectedUser,child.getId());join(protectedUser,team.getId());join("a",team.getId());
        var role=new org.keycloak.models.jpa.entities.GroupRoleMappingEntity(); role.setGroup(parent);role.setRoleId("reader");em.persist(role);
        var groups=groups();
        var query=SearchOptions.builder().withCount(100).build();
        assertEquals(List.of("scim-empty"),groups.getAll(query).map(g->g.getId()).toList());
        assertEquals(Long.valueOf(1),groups.count(query,1));
        assertTrue(ids("userName eq \"privileged\"").isEmpty());
        em.remove(role);em.flush();
        var byName=SearchOptions.builder().withFilter("displayName eq \"team\"").withCount(1).build();
        var page=groups.getAll(byName).toList();assertEquals(1,page.size());
        assertEquals(List.of("a","privileged"),page.get(0).getMembers().stream().map(m->m.getValue()).toList());
        join("foreign","team");
        var all=SearchOptions.builder().withCount(0).build();
        assertThrows(org.keycloak.scim.protocol.ForbiddenException.class,()->groups.count(all,0));
    }

    @Test public void groupSummarySurvivesAnEmptySliceAndRejectsAnInvalidMemberBeyondThePage() {
        group("one","root");
        var groups=groups();
        var past=SearchOptions.builder().withCount(1).withStartIndex(2).build();
        assertEquals(0,groups.getAll(past).count());
        assertEquals(Long.valueOf(1),groups.count(past,0));
        var countOnly=SearchOptions.builder().withCount(0).build();
        assertEquals(0,groups.getAll(countOnly).count());
        assertEquals(Long.valueOf(1),groups.count(countOnly,0));
        join("foreign","one");
        assertThrows(org.keycloak.scim.protocol.ForbiddenException.class,
                ()->groups.count(SearchOptions.builder().withCount(0).build(),0));
    }

    @Test public void modelBasedSearchHandlesReplacementOrganizationFactoryWithBuiltinId() {
        var replacement=new org.keycloak.organization.jpa.JpaOrganizationProviderFactory() {};
        assertEquals("jpa",replacement.getId());
        var factories=proxy(KeycloakSessionFactory.class,(name,args)->name.equals("getProviderFactory")?replacement:null);
        assertFalse(ScopedDirectoryQuery.usesNativeOrganizationStorage(factories));
        assertTrue(ScopedDirectoryQuery.usesNativeOrganizationStorage(session.getKeycloakSessionFactory()));
    }

    @Test public void recursiveGroupQueriesUseOnlyVerifiedHibernateTranslators() {
        assertTrue(ScopedDirectoryQuery.supportsRecursiveGroups(org.hibernate.dialect.PostgreSQLDialect.class));
        assertTrue(ScopedDirectoryQuery.supportsRecursiveGroups(org.hibernate.dialect.H2Dialect.class));
        assertFalse(ScopedDirectoryQuery.supportsRecursiveGroups(org.hibernate.dialect.MySQLDialect.class));
        assertFalse(ScopedDirectoryQuery.supportsRecursiveGroups(org.hibernate.dialect.MariaDBDialect.class));
        assertFalse(ScopedDirectoryQuery.supportsRecursiveGroups(org.hibernate.dialect.SQLServerDialect.class));
    }

    @Test public void deepNativeGroupHierarchyIncludesOnlyRoleFreeBranches() {
        String parent="root";
        var top=group("level-1",parent);parent=top.getId();
        for(int i=2;i<=12;i++)parent=group("level-"+i,parent).getId();
        join("a",parent);
        assertEquals(List.of("a"),ids("id eq \"a\""));
        var role=new org.keycloak.models.jpa.entities.GroupRoleMappingEntity(); role.setGroup(top);role.setRoleId("reader");em.persist(role);em.flush();
        assertTrue(ids("id eq \"a\"").isEmpty());
    }
    @Test public void teardownReadsScopedNativeMembershipsAndDistinguishesAbsence() {
        var access=new KeycloakProvisioningNativeAccess(session);
        em.createQuery("delete from UserGroupMembershipEntity m where m.user.id='native-a'").executeUpdate();
        em.clear();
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
        assertEquals(scope,OrgScimAuthenticationTest.authenticateFixture(session,"connection",false).scope());
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthenticationTest.authenticateFixture(session,"foreign",false)).getResponse().getStatus());
        var row=store.lockConnection(scope);row.state="DRAFT";em.flush();assertEquals(scope,OrgScimAuthenticationTest.authenticateFixture(session,"connection",true).scope());
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthenticationTest.authenticateFixture(session,"connection",false)).getResponse().getStatus());
        row.state="ACTIVE";em.flush();credentials.revoke(scope,secret.id());
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthenticationTest.authenticateFixture(session,"connection",true)).getResponse().getStatus());
        var next=credentials.issue(scope,java.time.Instant.now().getEpochSecond()+3600);authorization="Bearer "+next.secret();row.state="DISABLED";em.flush();
        assertEquals(401,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthenticationTest.authenticateFixture(session,"connection",true)).getResponse().getStatus());
    }
    interface Call {Object call(String name,Object[] args);}
    static <T>T proxy(Class<T> type,Call call){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},(p,m,a)->{Object value=call.call(m.getName(),a);if(value!=null)return value;if(m.getReturnType()==boolean.class)return false;if(m.getReturnType()==int.class)return 0;if(m.getReturnType()==long.class)return 0L;return null;}));}
}
