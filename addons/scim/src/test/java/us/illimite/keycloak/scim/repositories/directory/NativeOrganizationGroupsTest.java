package us.illimite.keycloak.scim.repositories.directory;

import static org.junit.Assert.*;

import org.junit.Test;
import java.util.*;
import java.util.stream.Stream;
import java.lang.reflect.Proxy;
import jakarta.persistence.EntityManager;
import org.keycloak.models.*;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.admin.*;
import org.keycloak.services.resources.admin.AdminEventBuilder;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.repositories.provisioning.KeycloakProvisioningNativeAccess;

/** Pins native ORGANIZATION APIs and event type; forbids role grants and global user deletion. */
public class NativeOrganizationGroupsTest {
    static final ProvisioningScope SCOPE=new ProvisioningScope("realm","org","connection");
    @Test public void joinAndLeaveEmitOrganizationGroupEvents(){var state=new State();var access=state.access();access.joinGroup(SCOPE,"user","group");assertTrue(state.member);access.leaveGroup(SCOPE,"user","group");assertFalse(state.member);assertEquals(List.of(ResourceType.ORGANIZATION_GROUP_MEMBERSHIP,ResourceType.ORGANIZATION_GROUP_MEMBERSHIP),state.events.types);assertEquals(List.of(OperationType.CREATE,OperationType.DELETE),state.events.operations);}
    @Test public void creationUsesOrganizationProviderAndRecreateRefusesOccupiedId(){var state=new State();assertEquals("group",state.access().createGroup(SCOPE,"staff"));assertEquals(1,state.created);assertThrows(ProvisioningException.class,()->state.access().recreateGroup(SCOPE,"group","staff"));state.exists=false;state.access().recreateGroup(SCOPE,"group","staff");assertEquals("group",state.recreatedId);}
    @Test public void deleteRejectsChildrenMembersRolesAndForeignOrganization(){var state=new State();state.children=true;assertThrows(ProvisioningException.class,()->state.access().removeGroup(SCOPE,"group"));state.children=false;state.member=true;assertThrows(ProvisioningException.class,()->state.access().removeGroup(SCOPE,"group"));state.member=false;state.role=true;assertThrows(ProvisioningException.class,()->state.access().removeGroup(SCOPE,"group"));state.role=false;state.foreign=true;assertThrows(ProvisioningException.class,()->state.access().removeGroup(SCOPE,"group"));state.foreign=false;state.access().removeGroup(SCOPE,"group");assertTrue(state.removed);}
    @Test public void ancestorApplicationRolesAndCyclicHierarchyAreRejectedBeforeJoining() {
        var state=new State();
        state.parent=p(GroupModel.class,(n,a)->switch(n){case "getId"->"parent";case "getRoleMappingsStream"->Stream.of(p(RoleModel.class,(x,y)->null));default->null;});
        assertThrows(ProvisioningException.class,()->state.access().joinGroup(SCOPE,"user","group"));
        assertFalse(state.member);
        state.parent=state.group;
        assertThrows(ProvisioningException.class,()->state.access().joinGroup(SCOPE,"user","group"));
        assertFalse(state.member);
    }
    static class State {
        boolean member,children,role,foreign,removed,exists=true;int created;String recreatedId;
        final RealmModel realm=p(RealmModel.class,(n,a)->n.equals("getId")?"realm":null);
        final OrganizationModel org=p(OrganizationModel.class,(n,a)->switch(n){case "getId"->"org";case "isEnabled"->true;default->null;});
        final GroupModel root=p(GroupModel.class,(n,a)->switch(n){case "getId"->"root";case "getRoleMappingsStream"->Stream.empty();default->null;});
        GroupModel parent=root;
        final GroupModel group=p(GroupModel.class,(n,a)->switch(n){case "getId"->"group";case "getParent"->parent;case "getType"->GroupModel.Type.ORGANIZATION;case "getOrganization"->foreign?p(OrganizationModel.class,(x,y)->"foreign"):org;case "getRoleMappingsStream"->role?Stream.of(p(RoleModel.class,(x,y)->null)):Stream.empty();case "getSubGroupsStream"->children?Stream.of(root):Stream.empty();default->null;});
        final UserModel user=p(UserModel.class,(n,a)->switch(n){case "getId"->"user";case "isMemberOf"->member;case "joinGroup"->{member=true;yield null;}case "leaveGroup"->{member=false;yield null;}case "grantRole","setEnabled"->throw new AssertionError("Forbidden user mutation");default->null;});
        final OrganizationProvider orgs=p(OrganizationProvider.class,(n,a)->switch(n){case "isEnabled"->true;case "getById"->org;case "getOrganizationGroup"->root;case "getMemberById"->user;case "createGroup"->{created++;if(a.length==4)recreatedId=(String)a[1];exists=true;yield group;}case "isManagedMember"->false;default->null;});
        final UserProvider users=p(UserProvider.class,(n,a)->switch(n){case "getUserById"->user;case "getGroupMembersStream"->member?Stream.of(user):Stream.empty();case "removeUser"->throw new AssertionError("No global deletion");default->null;});
        final GroupProvider groups=p(GroupProvider.class,(n,a)->switch(n){case "getGroupById"->exists?group:null;case "removeGroup"->{removed=true;yield true;}default->null;});
        final KeycloakContext context=p(KeycloakContext.class,(n,a)->switch(n){case "getRealm"->realm;case "getPermissions"->p(Permissions.class,(x,y)->false);default->null;});
        final JpaConnectionProvider jpa=p(JpaConnectionProvider.class,(n,a)->p(EntityManager.class,(x,y)->"find".equals(x)&&member?new org.keycloak.models.jpa.entities.UserGroupMembershipEntity():null));
        final KeycloakSession session=p(KeycloakSession.class,(n,a)->switch(n){case "getContext"->context;case "getProvider"->a[0]==OrganizationProvider.class?orgs:jpa;case "users"->users;case "groups"->groups;default->null;});
        final Events events=new Events();KeycloakProvisioningNativeAccess access(){return new KeycloakProvisioningNativeAccess(session,events);}
    }
    static class Events extends AdminEventBuilder {
        List<ResourceType> types=new ArrayList<>();List<OperationType> operations=new ArrayList<>();
        Events(){super(null,null,null,"",seed());}
        static AdminEvent seed(){var event=new AdminEvent();event.setAuthDetails(new AuthDetails());return event;}
        @Override protected AdminEventBuilder updateStore(KeycloakSession s){return this;}
        @Override protected AdminEventBuilder addListeners(KeycloakSession s){return this;}
        @Override public AdminEventBuilder clone(KeycloakSession s){return this;}
        @Override public void success(){types.add(getEvent().getResourceType());operations.add(getEvent().getOperationType());}
    }
    interface Call {Object call(String name,Object[] args);}
    static <T>T p(Class<T> type,Call call){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},(p,m,a)->{var value=call.call(m.getName(),a);if(value!=null)return value;if(m.getReturnType()==boolean.class)return false;if(m.getReturnType()==int.class)return 0;return null;}));}
}
