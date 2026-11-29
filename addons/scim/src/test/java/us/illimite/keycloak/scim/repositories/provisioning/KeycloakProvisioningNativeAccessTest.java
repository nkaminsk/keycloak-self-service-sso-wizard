package us.illimite.keycloak.scim.repositories.provisioning;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import jakarta.persistence.EntityManager;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.*;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.userprofile.*;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningUserProfile;

/** Exercises the adapter boundary with a native provider that can change membership type between calls. */
@SuppressWarnings("unchecked")
public class KeycloakProvisioningNativeAccessTest {
    private static final ProvisioningScope SCOPE=new ProvisioningScope("realm","org","connection");

    @Test public void managedConversionDuringDetachNeverInvokesNativeDeletePath() {
        var state=new State();
        state.managedChecks.set(0);
        var access=state.access();
        access.removeMember(SCOPE,"user");
        assertTrue(state.managed);
        assertFalse(state.deletedUser);
        assertFalse(state.member);
        assertEquals(1,state.leaveEvents);
        assertNull(state.contextOrganization);
        assertEquals(1,state.adminEvents);
    }

    @Test public void profileUpdateKeepsWritableCustomAttributesWhileClearingSupportedEmail() {
        var state=new State();
        state.attributes.put(UserModel.EMAIL,List.of("old@example.com"));
        state.attributes.put("locale",List.of("fr"));
        state.attributes.put("custom",List.of("kept"));
        state.access().update("user",new ProvisioningUserProfile("alice",null,"Alice",null));
        assertFalse(state.attributes.containsKey(UserModel.EMAIL));
        assertEquals(List.of("fr"),state.attributes.get("locale"));
        assertEquals(List.of("kept"),state.attributes.get("custom"));
    }

    @Test public void readonlyUserVisibilityUsesCurrentProviderPermissionsAndMembershipWithoutRowLocks() {
        var state=new State();
        var access=state.access();
        var visible=access.readLocalUser(SCOPE,"user",false);
        assertFalse(visible.enabled());assertTrue(visible.local());
        visible.requireReadable(SCOPE,true);
        state.privileged=true;
        var protectedUser=access.readLocalUser(SCOPE,"user",true);
        assertEquals("user_not_manageable",assertThrows(ProvisioningException.class,
                ()->protectedUser.requireReadable(SCOPE,true)).getMessage());
        state.privileged=false;state.member=false;
        var drifted=access.readLocalUser(SCOPE,"user",true);
        assertEquals("membership_drift",assertThrows(ProvisioningException.class,
                ()->drifted.requireReadable(SCOPE,true)).getMessage());
        drifted.requireReadable(SCOPE,false);
        assertEquals(0,state.jpaReads);
    }

    @Test public void groupAuthorityInAnotherOrganizationHidesScopedAndRealmWideUsers() {
        var state=new State();
        state.secondOrganization=true;
        var access=state.access();
        for(var scope:List.of(SCOPE,ProvisioningScope.realmWide("realm","connection"))) {
            state.foreignRole=false;
            assertFalse(access.readLocalUser(scope,"user",true).privileged());
            state.foreignRole=true;
            assertTrue(access.readLocalUser(scope,"user",true).privileged());
        }
    }

    @Test public void knownManagedMemberIsRejectedWithoutDetaching() {
        var state=new State();state.managed=true;
        assertThrows(ProvisioningException.class,()->state.access().removeMember(SCOPE,"user"));
        assertTrue(state.member);
        assertFalse(state.deletedUser);
        assertEquals(0,state.leaveEvents);
    }

    @Test public void detachPreservesExistingOrganizationContextAndForeignSubgroup() {
        var state=new State();state.contextOrganization=state.org;state.foreignSubgroup=true;
        state.access().removeMember(SCOPE,"user");
        assertSame(state.org,state.contextOrganization);
        assertTrue(state.foreignSubgroup);
        assertFalse(state.member);
    }

    private static final class State {
        final Map<String,List<String>> attributes=new HashMap<>();
        final AtomicInteger managedChecks=new AtomicInteger();
        boolean member=true,deletedUser,managed,foreignSubgroup,privileged,secondOrganization,foreignRole;
        int leaveEvents,adminEvents,jpaReads;
        OrganizationModel contextOrganization;
        final RealmModel realm=proxy(RealmModel.class,(name,args)->switch(name){case "getId"->"realm";case "getDefaultGroupsStream"->java.util.stream.Stream.empty();default->null;});
        final OrganizationModel org=proxy(OrganizationModel.class,(name,args)->switch(name){case "getId"->"org";case "isEnabled"->true;default->null;});
        final OrganizationModel other=proxy(OrganizationModel.class,(name,args)->"getId".equals(name)?"other":null);
        final GroupModel otherTeam=proxy(GroupModel.class,(name,args)->switch(name){
            case "getId"->"document-coordinators";
            case "getRoleMappingsStream"->foreignRole?java.util.stream.Stream.of(proxy(RoleModel.class,(n,a)->"offline_access")):java.util.stream.Stream.empty();
            default->null;
        });
        final GroupModel root=proxy(GroupModel.class,(name,args)->switch(name){case "getId"->"root";case "getRoleMappingsStream"->java.util.stream.Stream.empty();default->null;});
        final UserModel user=proxy(UserModel.class,(name,args)->switch(name){
            case "getId"->"user";
            case "isServiceAccount"->false;
            case "getRoleMappingsStream","getGroupsStream"->java.util.stream.Stream.empty();
            case "isMemberOf"->member&&args[0]==root;
            case "leaveGroup"->{member=false;yield null;}
            case "getAttributeStream"->attributes.getOrDefault(args[0],List.of()).stream();
            case "setAttribute"->{attributes.put((String)args[0],List.copyOf((List<String>)args[1]));yield null;}
            case "removeAttribute"->{attributes.remove(args[0]);yield null;}
            default->null;
        });
        final KeycloakContext context=proxy(KeycloakContext.class,(name,args)->switch(name){
            case "getRealm"->realm;
            case "getPermissions"->proxy(Permissions.class,(n,a)->"isAdminUser".equals(n)&&privileged);
            case "getOrganization"->contextOrganization;
            case "setOrganization"->{contextOrganization=(OrganizationModel)args[0];yield null;}
            default->null;
        });
        final OrganizationProvider organizations=proxy(OrganizationProvider.class,(name,args)->switch(name){
            case "isEnabled"->true;
            case "getById"->org;
            case "getByMember"->secondOrganization?java.util.stream.Stream.of(org,other):member?java.util.stream.Stream.of(org):java.util.stream.Stream.empty();
            case "getOrganizationGroupsByMember"->args[0]==other?java.util.stream.Stream.of(otherTeam):java.util.stream.Stream.empty();
            case "getOrganizationGroup"->root;
            case "isManagedMember"->{boolean wasManaged=managed;if(managedChecks.incrementAndGet()==1)managed=true;yield wasManaged;}
            case "removeMember"->{if(managed)deletedUser=true;member=false;foreignSubgroup=false;yield true;}
            default->null;
        });
        final UserProvider users=proxy(UserProvider.class,(name,args)->switch(name){case "getUserById"->user;default->null;});
        final UserProfileProvider profiles=proxy(UserProfileProvider.class,(name,args)->switch(name){
            case "create"->{
                Map<String,List<String>> submitted=(Map<String,List<String>>)args[1];
                yield proxy(UserProfile.class,(method,profileArgs)->switch(method){
                    case "update"->{
                        if((boolean)profileArgs[0])attributes.keySet().removeIf(key->!submitted.containsKey(key));
                        submitted.forEach((key,values)->{if(values.isEmpty())attributes.remove(key);else attributes.put(key,values);});
                        yield null;
                    }
                    default->null;
                });
            }
            default->null;
        });
        final KeycloakSessionFactory factory=proxy(KeycloakSessionFactory.class,(name,args)->switch(name){case "publish"->{leaveEvents++;yield null;}default->null;});
        final JpaConnectionProvider jpa=proxy(JpaConnectionProvider.class,(name,args)->switch(name){
            case "getEntityManager"->proxy(EntityManager.class,(n,a)->{
                jpaReads++;return "find".equals(n)&&member?new org.keycloak.models.jpa.entities.UserGroupMembershipEntity():null;
            });default->null;
        });
        final KeycloakSession session=proxy(KeycloakSession.class,(name,args)->switch(name){
            case "getContext"->context;
            case "getProvider"->{Class<?> type=(Class<?>)args[0];yield type==OrganizationProvider.class?organizations:type==JpaConnectionProvider.class?jpa:type==UserProfileProvider.class?profiles:null;}
            case "users"->users;
            case "getKeycloakSessionFactory"->factory;
            default->null;
        });
        KeycloakProvisioningNativeAccess access(){return new KeycloakProvisioningNativeAccess(session,new Events(this));}
    }

    private interface Handler {Object apply(String method,Object[] arguments);}
    @SuppressWarnings("unchecked") private static <T> T proxy(Class<T> type,Handler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(self,method,args)->{
            if(method.getDeclaringClass()==Object.class)return switch(method.getName()){
                case "equals"->self==args[0];case "hashCode"->System.identityHashCode(self);default->type.getSimpleName();
            };
            return handler.apply(method.getName(),args==null?new Object[0]:args);
        });
    }
    private static final class Events extends AdminEventBuilder {
        final State state;
        Events(State state){super(null,null,null,"",emptyEvent());this.state=state;}
        private static AdminEvent emptyEvent(){var event=new AdminEvent();event.setAuthDetails(new org.keycloak.events.admin.AuthDetails());return event;}
        @Override protected AdminEventBuilder updateStore(KeycloakSession session){return this;}
        @Override protected AdminEventBuilder addListeners(KeycloakSession session){return this;}
        @Override public AdminEventBuilder clone(KeycloakSession session){return this;}
        @Override public AdminEventBuilder operation(org.keycloak.events.admin.OperationType operation){return this;}
        @Override public AdminEventBuilder resource(org.keycloak.events.admin.ResourceType resource){return this;}
        @Override public AdminEventBuilder resourcePath(String... path){return this;}
        @Override public void success(){state.adminEvents++;}
    }
}
