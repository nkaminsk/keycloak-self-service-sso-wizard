package us.illimite.keycloak.scim.repositories.provisioning;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.*;
import java.util.function.Consumer;
import java.util.stream.Stream;
import jakarta.persistence.EntityManager;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.*;
import org.keycloak.models.jpa.entities.UserEntity;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.services.resources.admin.AdminEventBuilder;

import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.repositories.management.JpaManagementStore;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;
import us.illimite.keycloak.scim.services.ProvisioningConnectionManager;
import us.illimite.keycloak.scim.services.ProvisioningCoreTest;

/** Realm-wide connections: no organization, unaffiliated provider binding, per-realm quota and realm groups. */
public class RealmWideScopeTest {
    @jakarta.persistence.Entity(name="RealmEntity") @jakarta.persistence.Table(name="TEST_REALM")
    public static class RealmRow { @jakarta.persistence.Id public String id; }

    @Test public void realmWideOwnershipRequiresTheRealmAndAProviderWithoutOrganizations() {
        database(em->{
            var provider=new ProvisioningOwnershipTest.Provider();provider.internalId="provider";provider.realmId="realm";em.persist(provider);em.flush();
            var row=new ProvisioningConnectionEntity();row.realmId="realm";row.organizationId=null;row.targetProviderId="provider";
            assertTrue(ProvisioningOwnership.lockOrganization(em,ProvisioningScope.realmWide("realm","connection")));
            assertTrue(ProvisioningOwnership.bindingPresent(em,row));
            var link=new ProvisioningOwnershipTest.Link();link.identityProviderId="provider";
            link.organization=em.find(ProvisioningAdmissionTest.OrganizationRow.class,"org");em.persist(link);em.flush();
            assertFalse("a realm-wide connection whose provider joins an organization needs recovery",ProvisioningOwnership.bindingPresent(em,row));
            assertFalse(ProvisioningOwnership.lockOrganization(em,ProvisioningScope.realmWide("missing","connection")));
        });
    }

    @Test public void realmWideConnectionsShareOnePerRealmQuota() {
        database(em->{
            var manager=new ProvisioningConnectionManager(new JpaManagementStore(em));
            var realm=ManagementScope.realmOwner("realm");
            for(int i=0;i<10;i++)manager.create(realm,null,null,false,true,false);
            assertEquals("provisioning_connection_limit",assertThrows(ManagementException.class,
                    ()->manager.create(realm,null,null,false,true,false)).code());
            assertNotNull("organization quotas are separate",manager.create(ManagementScope.owner("realm","org",true),"org",null,false,true,false));
            assertEquals("not_found",assertThrows(ManagementException.class,
                    ()->manager.create(ManagementScope.realmOwner("missing"),null,null,false,true,false)).code());
        });
    }

    @Test public void realmWideAndOrganizationConnectionsNeverSeeEachOther() {
        database(em->{
            for(String[] row:new String[][]{{"realm-connection",null},{"org-connection","org"}}){
                var connection=new ProvisioningConnectionEntity();connection.id=row[0];connection.realmId="realm";connection.organizationId=row[1];
                connection.state="ACTIVE";connection.clientBindingHash="binding-"+row[0];em.persist(connection);
            }
            em.flush();
            var store=new JpaProvisioningStore(em);
            var realm=ProvisioningScope.realmWide("realm","realm-connection");
            var organization=new ProvisioningScope("realm","org","org-connection");
            assertNotNull(store.lockConnection(realm));
            assertNotNull(store.lockConnection(organization));
            assertNull(store.lockConnection(ProvisioningScope.realmWide("realm","org-connection")));
            assertNull(store.lockConnection(new ProvisioningScope("realm","org","realm-connection")));
            var owners=new JpaManagementStore(em);
            assertEquals(List.of("realm-connection"),owners.list(ManagementScope.realmOwner("realm"),0,10).stream().map(c->c.id).toList());
            assertEquals(List.of("org-connection"),owners.list(ManagementScope.owner("realm","org",true),0,10).stream().map(c->c.id).toList());
            assertNull(owners.find(ManagementScope.realmOwner("realm"),"org-connection",false));
            assertNull(owners.find(ManagementScope.owner("realm","org",true),"realm-connection",false));

            var credentials=new ProvisioningCredentialService(store,ProvisioningCoreTest.nativeFixture(),
                    java.time.Clock.fixed(java.time.Instant.ofEpochSecond(1000),java.time.ZoneOffset.UTC));
            var realmToken=credentials.issue(realm,2000);var organizationToken=credentials.issue(organization,2000);
            assertEquals(realm,credentials.authenticate("realm",realmToken.secret()));
            assertEquals(organization,credentials.authenticate("realm",organizationToken.secret()));
            assertEquals(1,owners.credentials(ManagementScope.realmOwner("realm"),"realm-connection").size());
            assertTrue("credentials are reached only through their own connection",
                    owners.credentials(ManagementScope.realmOwner("realm"),"org-connection").isEmpty());
        });
    }

    @Test public void realmWideMembershipNeverResolvesAnOrganization() {
        var f=new Fixture();
        f.access().requireOrganization(f.scope);
        f.access().addMember(f.scope,"user");
        f.access().removeMember(f.scope,"user");
        assertEquals(0,f.organizationLookups);
        assertEquals(0,f.adminEvents);
        assertThrows(ProvisioningException.class,()->f.access().requireOrganization(ProvisioningScope.realmWide("other","connection")));
    }

    @Test public void realmWideGroupNameClashIsAConflict() {
        var f=new Fixture();
        f.topLevel.add(f.group("existing","staff",GroupModel.Type.REALM,null,false));
        assertEquals("group_name_conflict",assertThrows(ProvisioningException.class,()->f.access().createGroup(f.scope,"staff")).getMessage());
        assertNull(f.createdGroup);
        assertNotNull(f.access().createGroup(f.scope,"engineering"));
        assertEquals("engineering",f.createdGroup);
        f.groups.put("owned",f.group("owned","engineering",GroupModel.Type.REALM,null,false));
        assertEquals("group_name_conflict",assertThrows(ProvisioningException.class,()->f.access().renameGroup(f.scope,"owned","staff")).getMessage());
    }

    @Test public void realmWideOwnedGroupsAreTopLevelRealmGroupsWithoutRoles() {
        var f=new Fixture();
        f.groups.put("plain",f.group("plain","staff",GroupModel.Type.REALM,null,false));
        f.groups.put("nested",f.group("nested","child",GroupModel.Type.REALM,"plain",false));
        f.groups.put("roles",f.group("roles","admins",GroupModel.Type.REALM,null,true));
        f.groups.put("org",f.group("org","acme",GroupModel.Type.ORGANIZATION,null,false));
        f.access().requireOwnedOrganizationGroup(f.scope,"plain");
        for(String id:List.of("nested","roles","org","missing"))
            assertThrows(id,ProvisioningException.class,()->f.access().requireOwnedOrganizationGroup(f.scope,id));
    }

    @Test public void realmWideRoleBearingGroupMakesTheAccountPrivileged() {
        var f=new Fixture();
        f.userGroups.add(f.group("plain","staff",GroupModel.Type.REALM,null,false));
        var state=f.access().lockUser(f.scope,"user");
        assertFalse(state.privileged());assertFalse(state.managedMembership());
        assertEquals(Set.of("plain"),state.organizationGroupIds());
        assertTrue(state.organizationIds().isEmpty());
        f.userGroups.add(f.group("roles","admins",GroupModel.Type.REALM,null,true));
        assertTrue(f.access().lockUser(f.scope,"user").privileged());
    }

    @Test public void lockedAccountStateReflectsNativeDisableEvenWithAnEnabledCachedModel() {
        var f=new Fixture();
        assertTrue(f.access().lockUser(f.scope,"user").enabled());
        f.nativeEnabled=false;
        assertFalse(f.access().lockUser(f.scope,"user").enabled());
    }

    /** Keycloak joins every new account to the realm's default groups; role-free ones are nobody's ownership claim. */
    @Test public void roleFreeDefaultGroupsAreNotForeignOwnership() {
        var f=new Fixture();
        var everyone=f.group("everyone","everyone",GroupModel.Type.REALM,null,false);
        f.defaultGroups.add(everyone);f.userGroups.add(everyone);
        var state=f.access().lockUser(f.scope,"user");
        assertTrue(state.organizationGroupIds().isEmpty());assertFalse(state.privileged());
        var staff=f.group("staff","staff",GroupModel.Type.REALM,null,true);
        f.defaultGroups.add(staff);f.userGroups.add(staff);
        assertTrue("a default group that carries roles is still authority",f.access().lockUser(f.scope,"user").privileged());
    }

    @Test public void organizationAccountsInRoleFreeDefaultGroupsStayManageable() {
        var f=new Fixture();f.organizationMode=true;
        var organization=new ProvisioningScope("realm","org","connection");
        var everyone=f.group("everyone","everyone",GroupModel.Type.REALM,null,false);
        f.defaultGroups.add(everyone);f.userGroups.add(everyone);
        assertFalse(f.access().lockUser(organization,"user").privileged());
        assertTrue(f.access().exclusivelyOwnedIdentity(organization,"user",null,null));
        f.userGroups.add(f.group("other","other",GroupModel.Type.REALM,null,false));
        assertTrue("other realm groups remain outside provisioning",f.access().lockUser(organization,"user").privileged());
        assertFalse(f.access().exclusivelyOwnedIdentity(organization,"user",null,null));
    }

    @Test public void realmWideBrokerLinkRequiresAProviderWithoutOrganizations() {
        var f=new Fixture();
        f.provider.setOrganizationIds(Set.of("org"));
        assertEquals("provider_scope_conflict",assertThrows(ProvisioningException.class,
                ()->f.access().linkBrokerSubject(f.scope,"user","provider","subject-1")).getMessage());
        assertFalse(f.linked);
        f.provider.setOrganizationIds(Set.of());
        f.access().linkBrokerSubject(f.scope,"user","provider","subject-1");
        assertTrue(f.linked);
        assertTrue(f.access().exclusivelyOwnedIdentity(f.scope,"user","provider",null));
    }

    @Test public void organizationDirectoryChecksDirectAndInheritedAuthorityForAccountManagement() {
        var f=new Fixture();f.organizationMode=true;
        var scope=new ProvisioningScope("realm","org","connection");
        f.accountRoles.add(f.defaultRole);
        var department=f.group("department","department",GroupModel.Type.ORGANIZATION,"root",false);
        f.directoryGroups.add(department);
        assertFalse(f.access().lockUser(scope,"user").privileged());
        assertEquals(Set.of("department"),f.access().lockUser(scope,"user").organizationGroupIds());

        f.directoryGroups.set(0,f.group("department","department",GroupModel.Type.ORGANIZATION,"root",true));
        assertTrue("directory group carries a role",f.access().lockUser(scope,"user").privileged());
        f.groups.put("division",f.group("division","division",GroupModel.Type.ORGANIZATION,"root",true));
        f.directoryGroups.set(0,f.group("department","department",GroupModel.Type.ORGANIZATION,"division",false));
        assertTrue("directory group inherits a role",f.access().lockUser(scope,"user").privileged());
    }

    @Test public void membershipInRoleBearingOrganizationRootMakesTheAccountPrivileged() {
        var f=new Fixture();f.organizationMode=true;
        var scope=new ProvisioningScope("realm","org","connection");
        f.groups.put("root",f.group("root","root",GroupModel.Type.ORGANIZATION,null,true));
        assertTrue(f.access().lockUser(scope,"user").privileged());
    }

    @Test public void organizationGroupVisibleOnTheUserAlsoCountsTowardAuthority() {
        var f=new Fixture();f.organizationMode=true;
        var scope=new ProvisioningScope("realm","org","connection");
        f.userGroups.add(f.group("department","department",GroupModel.Type.ORGANIZATION,"root",true));
        assertTrue(f.access().lockUser(scope,"user").privileged());
        assertTrue(f.access().lockUser(f.scope,"user").privileged());
    }

    static void database(Consumer<EntityManager> work) {
        var registry=new StandardServiceRegistryBuilder().applySettings(Map.of("hibernate.connection.driver_class","org.h2.Driver",
                "hibernate.connection.url","jdbc:h2:mem:realmwide"+System.nanoTime(),"hibernate.hbm2ddl.auto","create-drop")).build();
        try(var factory=new MetadataSources(registry).addAnnotatedClass(RealmRow.class).addAnnotatedClass(ProvisioningAdmissionTest.OrganizationRow.class)
                .addAnnotatedClass(ProvisioningOwnershipTest.Client.class).addAnnotatedClass(ProvisioningOwnershipTest.Provider.class)
                .addAnnotatedClass(ProvisioningOwnershipTest.Link.class).addAnnotatedClass(ProvisioningConnectionEntity.class)
                .addAnnotatedClass(ProvisioningCredentialEntity.class).addAnnotatedClass(ProvisionedResourceEntity.class)
                .buildMetadata().buildSessionFactory();var em=factory.createEntityManager()) {
            em.getTransaction().begin();
            var realm=new RealmRow();realm.id="realm";em.persist(realm);
            var org=new ProvisioningAdmissionTest.OrganizationRow();org.id="org";org.realmId="realm";em.persist(org);
            em.flush();work.accept(em);em.getTransaction().commit();
        } finally {StandardServiceRegistryBuilder.destroy(registry);}
    }

    private static final class Fixture {
        final ProvisioningScope scope=ProvisioningScope.realmWide("realm","connection");
        int organizationLookups,adminEvents;
        String createdGroup;
        boolean linked;
        final List<GroupModel> userGroups=new ArrayList<>();
        final List<GroupModel> defaultGroups=new ArrayList<>();
        final List<GroupModel> directoryGroups=new ArrayList<>();
        final List<RoleModel> accountRoles=new ArrayList<>();
        final RoleModel defaultRole=proxy(RoleModel.class,(method,args)->"getId".equals(method)?"default-role":null);
        boolean organizationMode;
        final List<GroupModel> topLevel=new ArrayList<>();
        final Map<String,GroupModel> groups=new HashMap<>();
        final IdentityProviderModel provider=new IdentityProviderModel();
        final RealmModel realm=proxy(RealmModel.class,(name,args)->switch(name){
            case "getId"->"realm";case "getDefaultGroupsStream"->defaultGroups.stream();case "getDefaultRole"->defaultRole;default->null;
        });
        final OrganizationModel organization=proxy(OrganizationModel.class,(name,args)->switch(name){case "getId"->"org";case "isEnabled"->true;default->null;});
        final Permissions permissions=proxy(Permissions.class,(name,args)->false);
        final UserModel user=proxy(UserModel.class,(name,args)->switch(name){
            case "getId"->"user";case "getUsername"->"alice";case "isEnabled"->true;
            case "getRoleMappingsStream"->accountRoles.stream();case "getGroupsStream"->userGroups.stream();
            case "credentialManager"->proxy(SubjectCredentialManager.class,(n,a)->"getStoredCredentialsStream".equals(n)?Stream.empty():null);
            default->null;
        });
        final KeycloakContext context=proxy(KeycloakContext.class,(name,args)->switch(name){
            case "getRealm"->realm;case "getPermissions"->permissions;default->null;
        });
        final OrganizationProvider organizations=proxy(OrganizationProvider.class,(name,args)->{
            if(organizationMode)return switch(name){
                case "isEnabled"->true;case "getById"->organization;case "getByMember"->Stream.of(organization);
                case "getOrganizationGroup"->groups.get("root");
                case "getOrganizationGroupsByMember"->directoryGroups.stream();default->null;
            };
            if(!"isEnabled".equals(name))organizationLookups++;
            return null;
        });
        final UserProvider users=proxy(UserProvider.class,(name,args)->switch(name){
            case "getUserById"->user;
            case "getFederatedIdentitiesStream"->linked?Stream.of(new FederatedIdentityModel("acme","subject-1","alice")):Stream.empty();
            case "addFederatedIdentity"->{linked=true;yield null;}
            default->null;
        });
        final GroupProvider groupProvider=proxy(GroupProvider.class,(name,args)->switch(name){
            case "getTopLevelGroupsStream"->topLevel.stream().filter(group->group.getName().equals(args[1]));
            case "getGroupById"->groups.get((String)args[1]);
            case "createGroup"->{createdGroup=(String)args[args.length-1];yield group("created",createdGroup,GroupModel.Type.REALM,null,false);}
            default->null;
        });
        final IdentityProviderStorageProvider providers=proxy(IdentityProviderStorageProvider.class,(name,args)->"getById".equals(name)?provider:null);
        boolean nativeEnabled=true;
        final EntityManager em=proxy(EntityManager.class,(name,args)->{
            if(!"find".equals(name))return null;
            var row=new UserEntity();row.setId("user");row.setRealmId("realm");row.setEnabled(nativeEnabled);return row;
        });
        final JpaConnectionProvider jpa=proxy(JpaConnectionProvider.class,(name,args)->"getEntityManager".equals(name)?em:null);
        final KeycloakSession session=proxy(KeycloakSession.class,(name,args)->switch(name){
            case "getContext"->context;
            case "getKeycloakSessionFactory"->proxy(KeycloakSessionFactory.class,(n,a)->null);
            case "getProvider"->{Class<?> type=(Class<?>)args[0];yield type==OrganizationProvider.class?organizations:type==JpaConnectionProvider.class?jpa:null;}
            case "users"->users;case "groups"->groupProvider;case "identityProviders"->providers;
            default->null;
        });
        Fixture(){
            provider.setInternalId("provider");provider.setAlias("acme");provider.setEnabled(true);provider.setOrganizationIds(Set.of());
            groups.put("root",group("root","root",GroupModel.Type.ORGANIZATION,null,false));
        }
        KeycloakProvisioningNativeAccess access(){return new KeycloakProvisioningNativeAccess(session,new Events(this));}
        GroupModel group(String id,String name,GroupModel.Type type,String parentId,boolean roles){
            return proxy(GroupModel.class,(method,args)->switch(method){
                case "getId"->id;case "getName"->name;case "getType"->type;case "getParentId"->parentId;
                case "getParent"->parentId==null?null:groups.get(parentId);
                case "getRoleMappingsStream"->roles?Stream.of(proxy(RoleModel.class,(n,a)->null)):Stream.empty();
                case "getSubGroupsStream"->Stream.empty();
                default->null;
            });
        }
    }

    private interface Handler {Object apply(String method,Object[] arguments);}
    @SuppressWarnings("unchecked") private static <T> T proxy(Class<T> type,Handler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(self,method,args)->{
            if(method.getDeclaringClass()==Object.class)return switch(method.getName()){
                case "equals"->self==args[0];case "hashCode"->System.identityHashCode(self);default->type.getSimpleName();
            };
            Object result=handler.apply(method.getName(),args==null?new Object[0]:args);
            if(result==null&&method.getReturnType()==boolean.class)return false;
            return result;
        });
    }
    private static final class Events extends AdminEventBuilder {
        final Fixture fixture;
        Events(Fixture fixture){super(null,null,null,"",emptyEvent());this.fixture=fixture;}
        private static AdminEvent emptyEvent(){var event=new AdminEvent();event.setAuthDetails(new org.keycloak.events.admin.AuthDetails());return event;}
        @Override protected AdminEventBuilder updateStore(KeycloakSession session){return this;}
        @Override protected AdminEventBuilder addListeners(KeycloakSession session){return this;}
        @Override public AdminEventBuilder clone(KeycloakSession session){return this;}
        @Override public AdminEventBuilder operation(org.keycloak.events.admin.OperationType operation){return this;}
        @Override public AdminEventBuilder resource(org.keycloak.events.admin.ResourceType resource){return this;}
        @Override public AdminEventBuilder resourcePath(String... path){return this;}
        @Override public void success(){fixture.adminEvents++;}
    }
}
