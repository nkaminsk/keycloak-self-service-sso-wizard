package us.illimite.keycloak.scim.repositories.provisioning;

import java.util.*;
import java.util.stream.Collectors;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.models.jpa.entities.UserEntity;
import org.keycloak.models.jpa.entities.UserGroupMembershipEntity;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.userprofile.*;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.services.resources.admin.AdminEventBuilder;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningUserProfile;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.repositories.directory.ScopedDirectoryQuery;

/**
 * Native 26.8.1 organization/user adapter. Shares the Keycloak transaction; no remote calls. Realm-wide scopes have
 * no organization: membership is a no-op and groups are top-level realm groups without roles.
 */
public final class KeycloakProvisioningNativeAccess implements ProvisioningNativeAccess {
    public static final int MAX_GROUP_DEPTH = 256;
    private final KeycloakSession session;
    private final RealmModel realm;
    private final OrganizationProvider organizations;
    private final EntityManager em;
    private final AdminEventBuilder events;
    private final LockModeType directoryMode;
    private final Permissions permissions;
    private final Map<ProvisioningScope,java.util.function.Function<String,Optional<Boolean>>> visibility=new HashMap<>();
    public KeycloakProvisioningNativeAccess(KeycloakSession session) {
        this(session,null);
    }
    public KeycloakProvisioningNativeAccess(KeycloakSession session,AdminEventBuilder events) {
        this(session,events,null,session.getContext().getPermissions());
    }
    public KeycloakProvisioningNativeAccess(KeycloakSession session,AdminEventBuilder events,LockModeType directoryMode,Permissions permissions) {
        this.directoryMode=directoryMode;
        this.permissions=permissions;
        this.session=Objects.requireNonNull(session);this.realm=session.getContext().getRealm();
        this.organizations=session.getProvider(OrganizationProvider.class);
        this.em=session.getProvider(JpaConnectionProvider.class).getEntityManager();
        this.events=events;
    }
    private OrganizationModel organization(ProvisioningScope scope) {
        // A realm-wide scope has no organization to resolve.
        if(scope.realmWide())throw new ProvisioningException("not_found");
        if(realm==null||!realm.getId().equals(scope.realmId())||organizations==null||!organizations.isEnabled())throw new ProvisioningException("not_found");
        var org=organizations.getById(scope.organizationId());if(org==null||!org.isEnabled())throw new ProvisioningException("not_found");return org;
    }
    private void requireRealm(ProvisioningScope scope) {
        if(realm==null||!realm.getId().equals(scope.realmId()))throw new ProvisioningException("not_found");
    }
    @Override public void lockOrganization(ProvisioningScope scope) {
        ProvisioningOwnership.lockProviderForConnection(em,scope);
        boolean exists=directoryMode==null?ProvisioningOwnership.lockOrganization(em,scope)
                :ProvisioningOwnership.lockDirectoryOrganization(em,scope,directoryMode);
        if(!exists)throw new ProvisioningException("not_found");
        if(scope.realmWide()){requireRealm(scope);return;}
        if(em.createQuery("select o.id from OrganizationEntity o where o.realmId=:realm and o.id=:id and o.enabled=true",String.class)
            .setParameter("realm",scope.realmId()).setParameter("id",scope.organizationId())
            .setLockMode(LockModeType.PESSIMISTIC_READ).getResultList().isEmpty())throw new ProvisioningException("not_found");
    }
    @Override public boolean bindingPresent(ProvisioningConnectionEntity connection){return ProvisioningOwnership.bindingPresent(em,connection);}
    @Override public void requireOrganization(ProvisioningScope scope) {if(scope.realmWide())requireRealm(scope);else organization(scope);}
    @Override public String create(ProvisioningUserProfile profile) {
        // Only a fresh account inherits realm defaults. Retries and adoption take a different lifecycle path.
        if (realm.getDefaultGroupsStream().anyMatch(this::grantsAuthority))
            throw new ProvisioningException("default_group_policy_conflict");
        var userProfile=session.getProvider(UserProfileProvider.class).create(UserProfileContext.SCIM,attributes(profile));
        userProfile.validate();var user=userProfile.create(false);user.setEnabled(true);return user.getId();
    }
    @Override public UserState lockUser(ProvisioningScope scope,String id) {
        var org=scope.realmWide()?null:organization(scope);
        if(scope.realmWide())requireRealm(scope);
        var mode=directoryMode==null?LockModeType.PESSIMISTIC_WRITE:directoryMode;
        UserEntity row=em.find(UserEntity.class,id,mode);
        if(row==null||!realm.getId().equals(row.getRealmId()))throw new ProvisioningException("not_found");
        em.refresh(row,mode);
        return modelUserState(scope,org,user(id),row.isEnabled(),row.getFederationLink()==null,true);
    }
    @Override public UserState readLocalUser(ProvisioningScope scope,String id,boolean enabled) {
        requireRealm(scope);
        var org=scope.realmWide()?null:organization(scope);
        var member=user(id);
        return modelUserState(scope,org,member,enabled,member.getFederationLink()==null,false);
    }
    @Override public UserState lockBoundUser(ProvisioningScope scope,String id,int maxGroups) {
        requireRealm(scope);
        var mode=directoryMode==null?LockModeType.PESSIMISTIC_WRITE:directoryMode;
        var row=em.find(UserEntity.class,id,mode);
        if(row==null||!realm.getId().equals(row.getRealmId()))throw new ProvisioningException("not_found");
        em.refresh(row,mode);
        var visible=visibility.computeIfAbsent(scope,key->ScopedDirectoryQuery.userVisibility(em,session,key)).apply(id);
        if(visible.isEmpty())return lockUser(scope,id);
        if(!visible.get())throw new ProvisioningException("user_not_manageable");
        // Use the same relational authority check as search. Fetch only a page of membership IDs,
        // even on the precondition/read paths that Keycloak runs before a PATCH or DELETE.
        var member=user(id);
        var orgIds=em.createQuery("select o.id from OrganizationEntity o, UserGroupMembershipEntity m"
                        +" where o.realmId=:realm and m.groupId=o.groupId and m.user.id=:user",String.class)
                .setParameter("realm",scope.realmId()).setParameter("user",id).getResultList();
        if(maxGroups==0)return new UserState(row.isEnabled(),true,false,false,Set.copyOf(orgIds),Set.of());
        var groups=directoryMemberships(scope,id," order by g.id").setMaxResults(maxGroups).getResultList();
        if(groups.size()==maxGroups){
            String unowned=" and not exists (select p.id from ProvisionedResourceEntity p where p.realmId=:realm"
                    +" and p.connectionId=:connection and p.kind='GROUP' and p.nativeId=g.id and p.connectorCreated=true and p.deleted=false)";
            if(!directoryMemberships(scope,id,unowned).setParameter("connection",scope.connectionId()).setMaxResults(1).getResultList().isEmpty())
                throw new ProvisioningException("membership_conflict");
        }
        return new UserState(row.isEnabled(),true,false,!scope.realmWide()&&organizations.isManagedMember(organization(scope),member),
                Set.copyOf(orgIds),Set.copyOf(groups));
    }
    private UserState modelUserState(ProvisioningScope scope,OrganizationModel org,UserModel user,boolean enabled,boolean local,boolean includeOwnedGroups) {
        var defaultRole=realm.getDefaultRole();
        boolean authority=user.isServiceAccount()||user.getServiceAccountClientLink()!=null
            ||permissions.isAdminUser(user)
            ||user.getRoleMappingsStream().anyMatch(role->defaultRole==null||!defaultRole.getId().equals(role.getId()));
        Set<String> defaults=defaultGroupIds();
        var memberOrganizations=organizationsEnabled()?organizations.getByMember(user).toList():List.<OrganizationModel>of();
        Set<String> orgIds=memberOrganizations.stream().map(OrganizationModel::getId).collect(Collectors.toSet());
        boolean privileged=authority||organizationGroupsGrantAuthority(user,memberOrganizations);
        Set<String> groups=new HashSet<>();
        for(GroupModel group:user.getGroupsStream().toList()) {
            boolean groupAuthority=grantsAuthority(group);
            privileged|=groupAuthority;
            if(group.getType()==GroupModel.Type.ORGANIZATION) {
                if(scope.realmWide()&&!organizationsEnabled())orgIds.add(group.getId());
            } else if(!defaults.contains(group.getId())||groupAuthority) {
                if(!scope.realmWide())privileged=true;
                else if(includeOwnedGroups)groups.add(group.getId());
            }
        }
        if(scope.realmWide()||!includeOwnedGroups)return new UserState(enabled,local,privileged,false,Set.copyOf(orgIds),Set.copyOf(groups));
        var root=organizations.getOrganizationGroup(org);
        try(var directoryGroups=organizations.getOrganizationGroupsByMember(org,user)) {
            directoryGroups.map(GroupModel::getId).filter(id->!root.getId().equals(id)).forEach(groups::add);
        }
        return new UserState(enabled,local,privileged,organizations.isManagedMember(org,user),Set.copyOf(orgIds),Set.copyOf(groups));
    }

    private boolean organizationGroupsGrantAuthority(UserModel user,List<OrganizationModel> memberOrganizations) {
        // The stock cached UserModel deliberately filters organization groups out of getGroupsStream().
        // Read all persisted organization memberships, including a subgroup whose root membership has drifted.
        if(ScopedDirectoryQuery.usesNativeOrganizationStorage(session.getKeycloakSessionFactory())) {
            var ids=em.createQuery("select g.id from UserGroupMembershipEntity m join GroupEntity g on g.id=m.groupId"
                            +" where m.user.id=:user and g.realm=:realm and g.type=:type",String.class)
                    .setParameter("user",user.getId()).setParameter("realm",realm.getId())
                    .setParameter("type",GroupModel.Type.ORGANIZATION.intValue()).getResultList();
            return ids.stream().anyMatch(id->{
                var group=session.groups().getGroupById(realm,id);
                return group==null||grantsAuthority(group);
            });
        }
        for(var membership:memberOrganizations) {
            if(grantsAuthority(organizations.getOrganizationGroup(membership)))return true;
            try(var groups=organizations.getOrganizationGroupsByMember(membership,user)) {
                if(groups.anyMatch(this::grantsAuthority))return true;
            }
        }
        return false;
    }
    private boolean organizationsEnabled(){return organizations!=null&&organizations.isEnabled();}
    private Set<String> defaultGroupIds(){return realm.getDefaultGroupsStream().map(GroupModel::getId).collect(Collectors.toSet());}
    /**
     * Keycloak joins every new account to the realm's default groups. Role-free defaults remain eligible alongside
     * ordinary organization groups.
     */
    private boolean outsideOrganizationProvisioning(GroupModel group,Set<String> defaults) {
        return (group.getType()!=GroupModel.Type.ORGANIZATION&&!defaults.contains(group.getId()))||grantsAuthority(group);
    }
    /** An admin group, or any group in the ancestry carrying role mappings, grants authority beyond provisioning. */
    private boolean grantsAuthority(GroupModel group) {
        Set<String> seen=new HashSet<>();
        for(GroupModel current=group;current!=null;current=current.getParent()) {
            if(seen.size()>=MAX_GROUP_DEPTH||!seen.add(current.getId())||permissions.isAdminGroup(current)
                    ||current.getRoleMappingsStream().findAny().isPresent())return true;
        }
        return false;
    }
    @Override public void addMember(ProvisioningScope scope,String id) {
        if(scope.realmWide())return; // No membership step for realm-wide connections.
        requireEvents();
        var org=organization(scope);var user=user(id);
        if(organizations.isManagedMember(org,user))throw new ProvisioningException("membership_conflict");
        if(organizations.addMember(org,user))event(scope,id,null,OperationType.CREATE);
    }
    @Override public void removeMember(ProvisioningScope scope,String id) {
        if(scope.realmWide())return;
        requireEvents();
        var org=organization(scope);var user=user(id);
        // Native removeMember can delete the whole user if membership becomes MANAGED after this check.
        if(organizations.isManagedMember(org,user))throw new ProvisioningException("membership_conflict");
        var root=organizations.getOrganizationGroup(org);
        if(!hasDirectMembership(id,root.getId()))return;
        var context=session.getContext();
        var previous=context.getOrganization();
        if(previous==null)context.setOrganization(org);
        try {user.leaveGroup(root);} finally {if(previous==null)context.setOrganization(null);}
        OrganizationModel.OrganizationMemberLeaveEvent.fire(org,user,session);
        event(scope,id,null,OperationType.DELETE);
    }
    @Override public void leaveGroup(ProvisioningScope scope,String userId,String groupId) {
        requireEvents();
        requireOwnedOrganizationGroup(scope,groupId);var user=user(userId);var group=session.groups().getGroupById(realm,groupId);
        if(hasDirectMembership(userId,groupId)){
            // Invalidate the stock user cache before the native write, bypassing its complete realm-group ID load.
            if(user instanceof org.keycloak.models.cache.CachedUserModel cached)user=cached.getDelegateForUpdate();
            user.leaveGroup(group);event(scope,userId,groupId,OperationType.DELETE);
        }
    }
    @Override public void update(String id,ProvisioningUserProfile profile) {
        var nativeProfile=proposedProfile(id,profile);
        nativeProfile.validate();nativeProfile.update(false);
    }
    @Override public void validateProfile(String id,ProvisioningUserProfile profile){proposedProfile(id,profile).validate();}
    private UserProfile proposedProfile(String id,ProvisioningUserProfile profile){
        return session.getProvider(UserProfileProvider.class).create(UserProfileContext.SCIM,attributes(profile),user(id));
    }
    @Override public ProvisioningUserProfile userProfile(String id) {
        var user=user(id);
        return new ProvisioningUserProfile(user.getUsername(),user.getEmail(),user.getFirstName(),user.getLastName());
    }
    @Override public boolean exclusivelyOwnedIdentity(ProvisioningScope scope,String id,String ownedProviderId,String requiredSubject) {
        var user=user(id);var defaultRole=realm.getDefaultRole();
        // Additional roles or realm groups are independent ownership; keep the global profile/account intact.
        if(user.getRoleMappingsStream().anyMatch(role->defaultRole==null||!defaultRole.getId().equals(role.getId())))return false;
        // Realm-wide connections own realm groups; the lifecycle service checks that each one is connection-created.
        if(!scope.realmWide()){Set<String> defaults=defaultGroupIds();if(user.getGroupsStream().anyMatch(group->outsideOrganizationProvisioning(group,defaults)))return false;}
        return exclusiveLoginMethods(scope,id,ownedProviderId,requiredSubject);
    }
    @Override public boolean exclusiveLoginMethods(ProvisioningScope scope,String id,String ownedProviderId,String requiredSubject) {
        var user=user(id);
        if(user.credentialManager().getStoredCredentialsStream().findAny().isPresent())return false;
        if(requiredSubject!=null)return hasExclusiveBrokerSubject(scope,id,ownedProviderId,requiredSubject);
        var identities=session.users().getFederatedIdentitiesStream(realm,user).limit(2).toList();
        if(identities.isEmpty())return true;
        if(ownedProviderId==null||identities.size()!=1)return false;
        var provider=session.identityProviders().getById(ownedProviderId);
        return provider!=null&&providerInScope(scope,provider)
            &&provider.getAlias().equals(identities.get(0).getIdentityProvider());
    }
    private static boolean providerInScope(ProvisioningScope scope,IdentityProviderModel provider) {
        Set<String> ids=provider.getOrganizationIds()==null?Set.of():provider.getOrganizationIds();
        return scope.realmWide()?ids.isEmpty():ids.equals(Set.of(scope.organizationId()));
    }
    @Override public void linkBrokerSubject(ProvisioningScope scope,String userId,String providerId,String subject) {
        requireOrganization(scope);var provider=session.identityProviders().getById(providerId);
        if(provider==null||!provider.isEnabled()||!providerInScope(scope,provider)
            ||(!scope.realmWide()&&organizations.getIdentityProviderLink(organization(scope),provider)==null))throw new ProvisioningException("provider_scope_conflict");
        var identity=new FederatedIdentityModel(provider.getAlias(),subject,user(userId).getUsername());
        if(session.users().getUserByFederatedIdentity(realm,identity)!=null)throw new ProvisioningException("subject_conflict");
        // Called only immediately after native creation, before any projection is returned.
        session.users().addFederatedIdentity(realm,user(userId),identity);
    }
    @Override public void requireOwnedOrganizationGroup(ProvisioningScope scope,String groupId) {
        if(scope.realmWide()) {
            requireRealm(scope);var group=session.groups().getGroupById(realm,groupId);
            if(group==null||group.getType()!=GroupModel.Type.REALM||group.getParentId()!=null||grantsAuthority(group))
                throw new ProvisioningException("not_found");
            return;
        }
        var org=organization(scope);var group=session.groups().getGroupById(realm,groupId);
        if(group==null||group.getType()!=GroupModel.Type.ORGANIZATION||group.getOrganization()==null
            ||!org.getId().equals(group.getOrganization().getId())||group.getId().equals(organizations.getOrganizationGroup(org).getId())
            ||grantsAuthority(group))throw new ProvisioningException("not_found");
    }
    @Override public boolean teardownGroupPresent(ProvisioningScope scope, String id) {
        requireRealm(scope);
        var row = em.find(org.keycloak.models.jpa.entities.GroupEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
        if (row == null && session.groups().getGroupById(realm, id) == null) return false;
        if (row == null || !realm.getId().equals(row.getRealm())) throw new ProvisioningException("membership_conflict");
        try {
            requireOwnedOrganizationGroup(scope, id);
        } catch (ProvisioningException conflict) {
            throw new ProvisioningException("membership_conflict");
        }
        return true;
    }
    @Override public boolean teardownUserPresent(ProvisioningScope scope, String id, boolean membershipOwned, boolean checkRemainingGroups) {
        requireRealm(scope);
        var row = em.find(UserEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
        var user = session.users().getUserById(realm, id);
        if (row == null && user == null) return false;
        if (row == null || user == null || !realm.getId().equals(row.getRealmId()) || row.getFederationLink() != null)
            throw new ProvisioningException("membership_conflict");
        if (!scope.realmWide() && membershipOwned) {
            var org = organization(scope);
            if (!hasDirectMembership(id, organizations.getOrganizationGroup(org).getId()) || organizations.isManagedMember(org, user))
                throw new ProvisioningException("membership_conflict");
        }
        if (checkRemainingGroups && hasDirectoryMembership(scope, id)) throw new ProvisioningException("membership_conflict");
        return true;
    }
    /** UserModel.isMemberOf also traverses indirect memberships. Removal addresses one direct native edge. */
    private boolean hasDirectMembership(String userId, String groupId) {
        var user = em.getReference(UserEntity.class, userId);
        return em.find(UserGroupMembershipEntity.class, new UserGroupMembershipEntity.Key(user, groupId),
                LockModeType.PESSIMISTIC_WRITE) != null;
    }
    /** After group cleanup, a remaining non-default directory membership belongs to another owner. */
    private boolean hasDirectoryMembership(ProvisioningScope scope, String userId) {
        return !directoryMemberships(scope,userId,"").setMaxResults(1).getResultList().isEmpty();
    }
    private jakarta.persistence.TypedQuery<String> directoryMemberships(ProvisioningScope scope,String userId,String suffix) {
        String groups = scope.realmWide()
                ? "g.type=:realmGroup and not exists (select r.id from RealmEntity r join r.defaultGroupIds d where r.id=:realm and d=g.id)"
                : "g.organization.id=:org and g.id<>:root";
        var query = em.createQuery("select m.groupId from UserGroupMembershipEntity m, GroupEntity g"
                + " where m.user.id=:user and m.groupId=g.id and g.realm=:realm and " + groups + suffix, String.class)
                .setParameter("user", userId).setParameter("realm", scope.realmId());
        if (scope.realmWide()) query.setParameter("realmGroup", GroupModel.Type.REALM.intValue());
        else query.setParameter("org", scope.organizationId()).setParameter("root", organizations.getOrganizationGroup(organization(scope)).getId());
        return query;
    }
    /** Top-level realm group names are unique; a SCIM request never takes over an existing group by name. */
    private void requireFreeRealmGroupName(String name,String ownId) {
        if(session.groups().getTopLevelGroupsStream(realm,name,true,0,10).anyMatch(group->!group.getId().equals(ownId)))
            throw new ProvisioningException("group_name_conflict");
    }
    @Override public String createGroup(ProvisioningScope scope,String name) {
        requireEvents();
        if(scope.realmWide()){requireRealm(scope);requireFreeRealmGroupName(name,null);return session.groups().createGroup(realm,name).getId();}
        return organizations.createGroup(organization(scope),name,null).getId();
    }
    @Override public void recreateGroup(ProvisioningScope scope,String id,String name) {
        requireEvents();
        if(scope.realmWide()) {
            requireRealm(scope);
            if(session.groups().getGroupById(realm,id)!=null)throw new ProvisioningException("reprovision_conflict");
            requireFreeRealmGroupName(name,null);session.groups().createGroup(realm,id,name,null);return;
        }
        var org=organization(scope);
        if(session.groups().getGroupById(realm,id)!=null)throw new ProvisioningException("reprovision_conflict");
        organizations.createGroup(org,id,name,null);
    }
    @Override public void renameGroup(ProvisioningScope scope,String id,String name) {
        requireOwnedOrganizationGroup(scope,id);
        if(scope.realmWide())requireFreeRealmGroupName(name,id);
        session.groups().getGroupById(realm,id).setName(name);
    }
    @Override public String groupName(ProvisioningScope scope,String id) {
        requireOwnedOrganizationGroup(scope,id);
        return session.groups().getGroupById(realm,id).getName();
    }
    @Override public Set<String> groupMembers(ProvisioningScope scope,String id) {
        var members=groupMemberPage(scope,id,1001);
        if(members.size()>1000)throw new ProvisioningException("invalid_members");return members;
    }
    @Override public Set<String> groupMemberPage(ProvisioningScope scope,String id,int max) {
        requireOwnedOrganizationGroup(scope,id);
        return session.users().getGroupMembersStream(realm,session.groups().getGroupById(realm,id),0,max)
                .map(UserModel::getId).collect(Collectors.toCollection(LinkedHashSet::new));
    }
    @Override public void joinGroup(ProvisioningScope scope,String userId,String groupId) {
        requireEvents();requireOwnedOrganizationGroup(scope,groupId);
        if(scope.realmWide()) {
            var member=user(userId);var group=session.groups().getGroupById(realm,groupId);
            if(!member.isMemberOf(group)){member.joinGroup(group);event(scope,userId,groupId,OperationType.CREATE);}
            return;
        }
        // Joining a group never changes organization membership, so managed members (adopted SSO users) may join.
        var member=organizations.getMemberById(organization(scope),userId);
        if(member==null)throw new ProvisioningException("membership_conflict");
        var group=session.groups().getGroupById(realm,groupId);if(!member.isMemberOf(group)){member.joinGroup(group);event(scope,userId,groupId,OperationType.CREATE);}
    }
    @Override public void removeGroup(ProvisioningScope scope,String id) {
        requireOwnedOrganizationGroup(scope,id);var group=session.groups().getGroupById(realm,id);
        if(group.getSubGroupsStream().findAny().isPresent()||!groupMembers(scope,id).isEmpty())throw new ProvisioningException("group_not_empty");
        session.groups().removeGroup(realm,group);
    }
    private UserModel user(String id) {var user=session.users().getUserById(realm,id);if(user==null)throw new ProvisioningException("not_found");return user;}
    @Override public void disableAccount(String userId) {user(userId).setEnabled(false);}
    @Override public boolean hasExclusiveBrokerSubject(ProvisioningScope scope,String userId,String providerId,String subject) {
        return ProvisioningOwnership.hasExclusiveBrokerSubject(em,scope,userId,providerId,subject);
    }
    @Override public String brokerLinkedUser(ProvisioningScope scope,String providerId,String subject) {
        if(providerId==null||subject==null)return null;
        var provider=session.identityProviders().getById(providerId);if(provider==null)return null;
        var user=session.users().getUserByFederatedIdentity(realm,new FederatedIdentityModel(provider.getAlias(),subject,null));
        return user==null?null:user.getId();
    }
    @Override public void rollbackOnly() {session.getTransactionManager().setRollbackOnly();}
    private void requireEvents() {if(events==null)throw new ProvisioningException("membership_event_context_required");}
    private void event(ProvisioningScope scope,String userId,String groupId,OperationType operation) {
        var event=events.clone(session).operation(operation);
        if(scope.realmWide())event.resource(ResourceType.GROUP_MEMBERSHIP).resourcePath("users",userId,"groups",groupId);
        else if(groupId==null)event.resource(ResourceType.ORGANIZATION_MEMBERSHIP).resourcePath("organizations",scope.organizationId(),"members",userId);
        else event.resource(ResourceType.ORGANIZATION_GROUP_MEMBERSHIP).resourcePath("organizations",scope.organizationId(),"groups",groupId,"members",userId);
        event.success();
    }
    private static Map<String,List<String>> attributes(ProvisioningUserProfile profile) {
        Map<String,List<String>> attributes=new HashMap<>();attributes.put(UserModel.USERNAME,List.of(profile.username()));
        attributes.put(UserModel.EMAIL,profile.email()==null?List.of():List.of(profile.email()));
        attributes.put(UserModel.FIRST_NAME,profile.firstName()==null?List.of():List.of(profile.firstName()));
        attributes.put(UserModel.LAST_NAME,profile.lastName()==null?List.of():List.of(profile.lastName()));return attributes;
    }
}
