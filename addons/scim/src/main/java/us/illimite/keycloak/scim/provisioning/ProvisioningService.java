package us.illimite.keycloak.scim.provisioning;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Sole user lifecycle boundary for scoped SCIM and connection management. All calls require a transaction. */
public final class ProvisioningService {
    public record UserProfile(String username,String email,String firstName,String lastName) {
        public UserProfile {
            if(username==null||username.isBlank()||username.length()>255)throw new ProvisioningException("invalid_profile");
            for(String value:Arrays.asList(email,firstName,lastName))if(value!=null&&value.length()>255)throw new ProvisioningException("invalid_profile");
        }
    }
    public record Resource(String id,String nativeId,String externalId,boolean active,long version) {}
    private final ProvisioningStore store;
    private final ProvisioningNativeAccess nativeAccess;
    public ProvisioningService(ProvisioningStore store,ProvisioningNativeAccess nativeAccess) {
        this.store=Objects.requireNonNull(store); this.nativeAccess=Objects.requireNonNull(nativeAccess);
    }
    /** Atomic access-only removal. Caller holds the connection lock and changes its state in this transaction. */
    public void deactivateConnectionAccess(ProvisioningScope scope) {
        mutate(()->{
            nativeAccess.lockOrganization(scope);
            var connection=store.lockConnection(scope);
            if(connection==null)throw new ProvisioningException("not_found");
            requireConnection(scope,connection);
            nativeAccess.requireOrganization(scope);
            var resources=store.activeResources(scope,1001);
            if(resources.size()>1000)throw new ProvisioningException("deactivation_work_limit");
            Map<String,ProvisionedResourceEntity> users=new LinkedHashMap<>();
            Set<String> groups=new HashSet<>();
            for(var resource:resources) {
                requireOwned(scope,resource);
                if("USER".equals(resource.kind))users.put(resource.nativeId,resource);
                else if("GROUP".equals(resource.kind)&&resource.connectorCreated) {
                    nativeAccess.requireOwnedOrganizationGroup(scope,resource.nativeId);groups.add(resource.nativeId);
                } else throw new ProvisioningException("membership_conflict");
            }
            // Validate the entire graph before the first native mutation. Foreign members remain untouched.
            int edges=0;
            for(String group:groups) {
                var members=nativeAccess.groupMembers(scope,group);edges+=members.size();
                if(edges>10000)throw new ProvisioningException("deactivation_work_limit");
                if(!users.keySet().containsAll(members))throw new ProvisioningException("membership_conflict");
            }
            Map<String,ProvisioningNativeAccess.UserState> states=new LinkedHashMap<>();
            for(var binding:users.values()) {
                var state=nativeAccess.lockUser(scope,binding.nativeId);
                // Membership the connection granted is removed; an adopted account keeps the membership it already had.
                if((binding.membershipOwned&&(state.managedMembership()||!inScope(scope,state)))
                        ||!groups.containsAll(state.organizationGroupIds()))throw new ProvisioningException("membership_conflict");
                states.put(binding.nativeId,state);
            }
            for(var binding:users.values()) {
                for(String group:states.get(binding.nativeId).organizationGroupIds())nativeAccess.leaveGroup(scope,binding.nativeId,group);
                if(binding.membershipOwned)nativeAccess.removeMember(scope,binding.nativeId);
                binding.active=false;binding.version++;changed(binding);
            }
            return null;
        });
    }
    public Resource createUser(ProvisioningScope scope,String externalId,UserProfile profile) {
        return createUser(scope,externalId,profile,null);
    }
    public Resource createUser(ProvisioningScope scope,String externalId,UserProfile profile,Boolean requestedActive) {
        return mutate(()->createUserInternal(scope,externalId,profile,requestedActive));
    }
    private Resource createUserInternal(ProvisioningScope scope,String externalId,UserProfile profile,Boolean requestedActive) {
        var connection=connection(scope,true);requireCreateScope(connection,"USER");validateExternal(externalId);
        if(externalId!=null) {
            var existing=store.findExternal(scope,"USER",hash("external:"+externalId));
            if(existing!=null) {
                requireOwned(scope,existing);
                var state=checkedUser(scope,existing);
                // Adoption never writes the native profile. Its original broker subject identifies a retry.
                if(existing.connectorCreated) {
                    if(!matchesSuppliedProfile(profile,nativeAccess.userProfile(existing.nativeId)))throw new ProvisioningException("conflict");
                } else if(!brokerPinned(connection)||!nativeAccess.hasExclusiveBrokerSubject(scope,existing.nativeId,connection.targetProviderId,externalId))
                    throw new ProvisioningException("conflict");
                if(existing.deleted) {
                    requireUpdateScope(connection,"USER");
                    if(!existing.connectorCreated||!existing.membershipOwned||!accessDetached(state)
                        ||!ownedByThisConnectionOnly(scope,connection,existing.nativeId,existing.externalId,state))
                        throw new ProvisioningException("reprovision_conflict");
                    requireEnabledAccount(state);
                    nativeAccess.addMember(scope,existing.nativeId);
                    existing.deleted=false;existing.active=true;existing.version++;changed(existing);
                    return initialUserActivity(scope,view(existing),requestedActive);
                }
                var current=view(existing,state);
                if(requestedActive!=null&&requestedActive!=current.active())throw new ProvisioningException("conflict");
                return current;
            }
        }
        if(connection.externalIdIsBrokerSubject&&(connection.targetProviderId==null||externalId==null))throw new ProvisioningException("invalid_subject_policy");
        if(connection.externalIdIsBrokerSubject) {
            // A person who signed in through this connection before the first sync is adopted, never duplicated.
            String linked=nativeAccess.brokerLinkedUser(scope,connection.targetProviderId,externalId);
            if(linked!=null) {
                if(Boolean.FALSE.equals(requestedActive))requireUpdateScope(connection,"USER");
                return initialUserActivity(scope,adopt(scope,connection,linked,externalId),requestedActive);
            }
        }
        String userId=nativeAccess.create(profile); // No search/adoption by username or email.
        nativeAccess.addMember(scope,userId); // Native addMember creates UNMANAGED membership.
        if(connection.externalIdIsBrokerSubject)nativeAccess.linkBrokerSubject(scope,userId,connection.targetProviderId,externalId);
        var binding=newResource(scope,"USER",userId,externalId,true,true);
        store.insert(binding);changed(binding);
        return initialUserActivity(scope,view(binding),requestedActive);
    }
    private Resource initialUserActivity(ProvisioningScope scope,Resource created,Boolean requestedActive) {
        return Boolean.FALSE.equals(requestedActive)?setActiveInternal(scope,created.id(),false,created.version()):created;
    }
    private Resource adopt(ProvisioningScope scope,ProvisioningConnectionEntity connection,String userId,String externalId) {
        var state=nativeAccess.lockUser(scope,userId);
        if(!ownedByThisConnectionOnly(scope,connection,userId,externalId,state))throw new ProvisioningException("conflict");
        boolean added=state.organizationIds().isEmpty();
        if(added)nativeAccess.addMember(scope,userId);
        var binding=newResource(scope,"USER",userId,externalId,false,added);
        store.insert(binding);changed(binding);return view(binding);
    }
    /** The account belongs to this connection alone: no other projection, provider link, organization or group. */
    private boolean ownedByThisConnectionOnly(ProvisioningScope scope,ProvisioningConnectionEntity connection,String userId,
            String externalId,ProvisioningNativeAccess.UserState state) {
        if(connection.externalIdIsBrokerSubject&&(!brokerPinned(connection)||externalId==null))return false;
        return state.local()&&!state.privileged()&&store.otherUserBindings(scope,userId)==0
            &&withinScope(scope,state)
            &&ownedGroups(scope).containsAll(state.organizationGroupIds())
            &&nativeAccess.exclusivelyOwnedIdentity(scope,userId,connection.targetProviderId,
                    connection.externalIdIsBrokerSubject?externalId:null);
    }
    /** Realm-wide scopes have no membership step: every realm account is inside the scope. */
    private static boolean inScope(ProvisioningScope scope,ProvisioningNativeAccess.UserState state) {
        return scope.realmWide()||state.organizationIds().contains(scope.organizationId());
    }
    /** No organization outside this scope (membership in this scope's organization is allowed, not required). */
    private static boolean withinScope(ProvisioningScope scope,ProvisioningNativeAccess.UserState state) {
        return scope.realmWide()?state.organizationIds().isEmpty():Set.of(scope.organizationId()).containsAll(state.organizationIds());
    }
    /** Inside this scope and no other organization. */
    private static boolean onlyInScope(ProvisioningScope scope,ProvisioningNativeAccess.UserState state) {
        return scope.realmWide()?state.organizationIds().isEmpty():state.organizationIds().equals(Set.of(scope.organizationId()));
    }
    private Set<String> ownedGroups(ProvisioningScope scope) {
        Set<String> owned=new HashSet<>();
        for(var group:store.resources(scope,"GROUP")) {
            requireOwned(scope,group);
            if(group.connectorCreated&&!group.deleted)owned.add(group.nativeId);
        }
        return owned;
    }
    private static boolean brokerPinned(ProvisioningConnectionEntity connection) {
        return connection.externalIdIsBrokerSubject&&connection.targetProviderId!=null;
    }
    /**
     * Pre-linked leavers could otherwise still sign in through the provider, and realm-wide scopes have no membership
     * to remove, so an exclusively owned account is disabled.
     */
    private void deactivate(ProvisioningScope scope,ProvisioningConnectionEntity connection,ProvisionedResourceEntity binding,
            ProvisioningNativeAccess.UserState state) {
        boolean disable=(brokerPinned(connection)||(binding.connectorCreated&&scope.realmWide()))
                &&ownedByThisConnectionOnly(scope,connection,binding.nativeId,binding.externalId,state);
        if(binding.membershipOwned||!disable)detachOwnedAccess(scope,binding,state);
        else leaveOwnedGroups(scope,binding,state); // Adopted: the membership predates this connection and stays.
        if(disable&&state.enabled())nativeAccess.disableAccount(binding.nativeId);
    }
    private static boolean accessDetached(ProvisioningNativeAccess.UserState state) {
        return state.organizationIds().isEmpty()&&!state.managedMembership()&&state.organizationGroupIds().isEmpty();
    }
    private static void requireEnabledAccount(ProvisioningNativeAccess.UserState state) {
        // Keycloak does not track which actor last disabled an account. A Keycloak administrator must enable it.
        if(!state.enabled())throw new ProvisioningException("native_account_disabled");
    }
    private static boolean matchesSuppliedProfile(UserProfile requested,UserProfile current) {
        return matchesStoredIdentifier(requested.username(),current.username())
                &&(requested.email()==null||matchesStoredIdentifier(requested.email(),current.email()))
                &&(requested.firstName()==null||requested.firstName().equals(current.firstName()))
                &&(requested.lastName()==null||requested.lastName().equals(current.lastName()));
    }
    private static boolean matchesStoredIdentifier(String requested,String current) {
        // Local Keycloak users normalize username and email on write.
        return requested.equals(current)||org.keycloak.models.utils.KeycloakModelUtils.toLowerCaseSafe(requested).equals(current);
    }
    public Resource getUser(ProvisioningScope scope,String id) {
        connection(scope,false); var binding=resource(scope,id,"USER");
        if(binding.deleted)throw new ProvisioningException("not_found");
        var state=checkedUser(scope,binding);return view(binding,state);
    }
    public Resource updateProfile(ProvisioningScope scope,String id,UserProfile profile,long expectedVersion) {
        return mutate(()->updateProfileInternal(scope,id,profile,expectedVersion));
    }
    private Resource updateProfileInternal(ProvisioningScope scope,String id,UserProfile profile,long expectedVersion) {
        var connection=connection(scope,true);var binding=resource(scope,id,"USER");if(binding.deleted)throw new ProvisioningException("not_found");expected(binding,expectedVersion);
        var state=checkedUser(scope,binding);
        if(!binding.active||!state.enabled()||!exclusive(scope,connection,binding,state))throw new ProvisioningException("profile_not_owned");
        nativeAccess.update(binding.nativeId,profile); binding.version++;changed(binding); return view(binding);
    }
    public Resource setActive(ProvisioningScope scope,String id,boolean active,long expectedVersion) {
        return mutate(()->setActiveInternal(scope,id,active,expectedVersion));
    }
    private Resource setActiveInternal(ProvisioningScope scope,String id,boolean active,long expectedVersion) {
        var connection=connection(scope,true); var binding=resource(scope,id,"USER");if(binding.deleted)throw new ProvisioningException("not_found");expected(binding,expectedVersion);
        var state=checkedUser(scope,binding);
        if(active)requireEnabledAccount(state);
        if(binding.active==active)return view(binding,state);
        if(active) {
            if((!binding.connectorCreated&&!brokerPinned(connection))
                    ||!ownedByThisConnectionOnly(scope,connection,binding.nativeId,binding.externalId,state))
                throw new ProvisioningException("membership_conflict");
            if(binding.membershipOwned) {
                if(!accessDetached(state))throw new ProvisioningException("membership_conflict");
                nativeAccess.addMember(scope,binding.nativeId);
            } else if(!(brokerPinned(connection)||scope.realmWide())||!onlyInScope(scope,state))
                throw new ProvisioningException("membership_conflict");
        } else {
            deactivate(scope,connection,binding,state);
        }
        binding.active=active;binding.version++; changed(binding);return view(binding);
    }
    /** A tombstone reserves the external ID. Repeated deletion is idempotent, while reads return 404. */
    public void deleteUser(ProvisioningScope scope,String id,long expectedVersion) {
        mutate(()->{var connection=connection(scope,true);var binding=resource(scope,id,"USER");
            if(binding.deleted)return null;
            expected(binding,expectedVersion);
            var state=checkedUser(scope,binding);
            if(binding.active)deactivate(scope,connection,binding,state);
            else if(!state.organizationGroupIds().isEmpty()
                    ||(binding.membershipOwned?!state.organizationIds().isEmpty():!withinScope(scope,state)))
                throw new ProvisioningException("membership_conflict");
            binding.active=false;binding.deleted=true;binding.version++;changed(binding);return null;
        });
    }
    private void leaveOwnedGroups(ProvisioningScope scope,ProvisionedResourceEntity binding,ProvisioningNativeAccess.UserState state) {
        if(!ownedGroups(scope).containsAll(state.organizationGroupIds()))throw new ProvisioningException("membership_conflict");
        for(String group:state.organizationGroupIds())nativeAccess.leaveGroup(scope,binding.nativeId,group);
    }
    private void detachOwnedAccess(ProvisioningScope scope,ProvisionedResourceEntity binding,ProvisioningNativeAccess.UserState state) {
        // A foreign organization would still grant access, so the source cannot claim global deactivation.
        if(!binding.membershipOwned||!onlyInScope(scope,state)
            ||state.managedMembership())throw new ProvisioningException("membership_conflict");
        if(!ownedGroups(scope).containsAll(state.organizationGroupIds()))throw new ProvisioningException("membership_conflict");
        for(String group:state.organizationGroupIds())nativeAccess.leaveGroup(scope,binding.nativeId,group);
        nativeAccess.removeMember(scope,binding.nativeId);
    }
    /** Bind only a freshly-created native ORGANIZATION group; Task8 adapter owns native group operations. */
    public Resource registerCreatedGroup(ProvisioningScope scope,String nativeId,String externalId) {
        return mutate(()->registerCreatedGroupInternal(scope,nativeId,externalId));
    }
    private Resource registerCreatedGroupInternal(ProvisioningScope scope,String nativeId,String externalId) {
        requireFeature(connection(scope,true),"GROUP");validateExternal(externalId);nativeAccess.requireOwnedOrganizationGroup(scope,nativeId);
        if(externalId!=null&&store.findExternal(scope,"GROUP",hash("external:"+externalId))!=null)throw new ProvisioningException("conflict");
        var group=newResource(scope,"GROUP",nativeId,externalId,true,false);store.insert(group);changed(group);return view(group);
    }
    public Resource getGroup(ProvisioningScope scope,String id) {
        connection(scope,false);var binding=resource(scope,id,"GROUP");if(binding.deleted)throw new ProvisioningException("not_found");
        nativeAccess.requireOwnedOrganizationGroup(scope,binding.nativeId);return view(binding);
    }
    /** Group writes share the user lifecycle transaction and accept opaque owned user resource IDs only. */
    public Resource createGroup(ProvisioningScope scope,String externalId,String displayName,Set<String> userResourceIds) {
        return mutate(()->{
            var connection=connection(scope,true);requireCreateScope(connection,"GROUP");validateExternal(externalId);validateGroupName(displayName);
            var existing=externalId==null?null:store.findExternal(scope,"GROUP",hash("external:"+externalId));
            if(existing!=null){requireOwned(scope,existing);
                if(existing.deleted){
                    requireUpdateScope(connection,"GROUP");
                    if(!existing.connectorCreated)throw new ProvisioningException("reprovision_conflict");
                    var members=checkedGroupMembers(scope,userResourceIds);
                    nativeAccess.recreateGroup(scope,existing.nativeId,displayName);
                    for(String member:members)nativeAccess.joinGroup(scope,member,existing.nativeId);
                    existing.deleted=false;existing.active=true;existing.version++;changed(existing);return view(existing);
                }
                if(!existing.connectorCreated)throw new ProvisioningException("group_not_owned");
                if(!displayName.equals(nativeAccess.groupName(scope,existing.nativeId))
                        ||!checkedGroupMembers(scope,userResourceIds).equals(checkedCurrentGroupMembers(scope,existing.nativeId)))
                    throw new ProvisioningException("conflict");
                return view(existing);}
            var members=checkedGroupMembers(scope,userResourceIds);
            String nativeId=nativeAccess.createGroup(scope,displayName);
            var group=newResource(scope,"GROUP",nativeId,externalId,true,false);store.insert(group);
            for(String member:members)nativeAccess.joinGroup(scope,member,nativeId);
            changed(group);return view(group);
        });
    }
    public Resource updateGroup(ProvisioningScope scope,String id,String displayName,Set<String> userResourceIds,long expectedVersion) {
        return mutate(()->{
            connection(scope,true);var group=resource(scope,id,"GROUP");if(group.deleted)throw new ProvisioningException("not_found");
            expected(group,expectedVersion);validateGroupName(displayName);nativeAccess.requireOwnedOrganizationGroup(scope,group.nativeId);
            if(!group.connectorCreated)throw new ProvisioningException("group_not_owned");
            var desired=checkedGroupMembers(scope,userResourceIds);var current=checkedCurrentGroupMembers(scope,group.nativeId);
            nativeAccess.renameGroup(scope,group.nativeId,displayName);
            for(String member:current)if(!desired.contains(member))nativeAccess.leaveGroup(scope,member,group.nativeId);
            for(String member:desired)if(!current.contains(member))nativeAccess.joinGroup(scope,member,group.nativeId);
            group.version++;changed(group);return view(group);
        });
    }
    public void deleteGroup(ProvisioningScope scope,String id,long expectedVersion) {
        mutate(()->{
            connection(scope,true);var group=resource(scope,id,"GROUP");if(group.deleted)return null;expected(group,expectedVersion);
            if(!group.connectorCreated)throw new ProvisioningException("group_not_owned");
            nativeAccess.requireOwnedOrganizationGroup(scope,group.nativeId);
            var current=checkedCurrentGroupMembers(scope,group.nativeId);
            for(String member:current)nativeAccess.leaveGroup(scope,member,group.nativeId);
            nativeAccess.removeGroup(scope,group.nativeId);group.active=false;group.deleted=true;group.version++;changed(group);return null;
        });
    }
    private Set<String> checkedGroupMembers(ProvisioningScope scope,Set<String> ids) {
        if(ids==null||ids.size()>1000)throw new ProvisioningException("invalid_members");
        Set<String> result=new HashSet<>();
        for(String id:ids){var row=resource(scope,id,"USER");var user=checkedUser(scope,row);
            if(row.deleted||!row.active||!user.enabled()||!onlyInScope(scope,user))throw new ProvisioningException("membership_conflict");
            result.add(row.nativeId);}
        return result;
    }
    private Set<String> checkedCurrentGroupMembers(ProvisioningScope scope,String nativeGroupId) {
        Set<String> current=nativeAccess.groupMembers(scope,nativeGroupId);Set<String> owned=new HashSet<>();
        for(var row:store.resourcesByNativeIds(scope,"USER",current))if(!row.deleted&&current.contains(row.nativeId)){
            requireOwned(scope,row);owned.addAll(checkedGroupMembers(scope,Set.of(row.id)));}
        if(!owned.equals(current))throw new ProvisioningException("membership_conflict");return current;
    }
    private static void validateGroupName(String name){if(name==null||name.isBlank()||name.length()>255||name.indexOf('/')>=0)throw new ProvisioningException("invalid_group_name");}
    ProvisioningConnectionEntity connection(ProvisioningScope scope,boolean write) {
        nativeAccess.lockOrganization(scope);
        var connection=store.lockConnection(scope);
        if(connection==null)throw new ProvisioningException("not_found");
        requireConnection(scope,connection);
        if("RECOVERY_REQUIRED".equals(connection.state))throw new ProvisioningException("provisioning_recovery_required");
        if(!("ACTIVE".equals(connection.state)||(!write&&"DRAFT".equals(connection.state))))
            throw new ProvisioningException("connection_inactive");
        if(!nativeAccess.bindingPresent(connection)){
            connection.state="RECOVERY_REQUIRED";connection.stateChangedAt=java.time.Instant.now().getEpochSecond();store.flush();
            throw new ProvisioningException("provisioning_recovery_required");
        }
        nativeAccess.requireOrganization(scope);return connection;
    }
    private static void requireFeature(ProvisioningConnectionEntity connection,String kind){if(("USER".equals(kind)&&!connection.usersAllowed())||("GROUP".equals(kind)&&!connection.groupsAllowed()))throw new ProvisioningException("feature_disabled");}
    private static void requireCreateScope(ProvisioningConnectionEntity connection,String kind) {
        if(!connection.allows("POST",kind))throw new ProvisioningException("create_scope_required");
    }
    private static void requireUpdateScope(ProvisioningConnectionEntity connection,String kind) {
        if(!connection.allows("PUT",kind)&&!connection.allows("PATCH",kind))throw new ProvisioningException("update_scope_required");
    }
    private ProvisionedResourceEntity resource(ProvisioningScope scope,String id,String kind) {
        requireFeature(connection(scope,false),kind);
        var binding=store.lockResource(scope,id);
        if(binding==null||!kind.equals(binding.kind))throw new ProvisioningException("not_found");
        requireOwned(scope,binding);return binding;
    }
    private ProvisioningNativeAccess.UserState checkedUser(ProvisioningScope scope,ProvisionedResourceEntity binding) {
        var user=nativeAccess.lockUser(scope,binding.nativeId);
        if(!user.local()||user.privileged())throw new ProvisioningException("user_not_manageable");
        if(binding.active&&!inScope(scope,user))throw new ProvisioningException("membership_drift");
        return user;
    }
    private boolean exclusive(ProvisioningScope scope,ProvisioningConnectionEntity connection,ProvisionedResourceEntity binding,
            ProvisioningNativeAccess.UserState user) {
        return binding.connectorCreated&&binding.membershipOwned&&!user.managedMembership()&&onlyInScope(scope,user)
            &&ownedByThisConnectionOnly(scope,connection,binding.nativeId,binding.externalId,user);
    }
    /** The connection row is exactly this scope: realm, organization (or none) and ID. */
    static void requireConnection(ProvisioningScope scope,ProvisioningConnectionEntity connection) {
        if(!scope.realmId().equals(connection.realmId)||!Objects.equals(scope.organizationId(),connection.organizationId)
            ||!scope.connectionId().equals(connection.id))throw new ProvisioningException("not_found");
    }
    /** A resource or credential belongs to this scope's realm and connection; the connection carries the organization. */
    static void requireOwned(ProvisioningScope scope,String realm,String connection) {
        if(!scope.realmId().equals(realm)||!scope.connectionId().equals(connection))throw new ProvisioningException("not_found");
    }
    static void requireOwned(ProvisioningScope scope,ProvisionedResourceEntity resource) {requireOwned(scope,resource.realmId,resource.connectionId);}
    static void expected(ProvisionedResourceEntity binding,long expected) {if(binding.version!=expected)throw new ProvisioningException("version_conflict");}
    static void validateExternal(String externalId) {if(externalId!=null&&(externalId.isEmpty()||externalId.length()>1024))throw new ProvisioningException("invalid_external_id");}
    static String hash(String value) {
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));}
        catch(NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}
    }
    static ProvisionedResourceEntity newResource(ProvisioningScope scope,String kind,String nativeId,String externalId,boolean created,boolean membershipOwned) {
        var row=new ProvisionedResourceEntity();row.id=UUID.randomUUID().toString();row.realmId=scope.realmId();row.connectionId=scope.connectionId();
        row.kind=kind;row.nativeId=nativeId;row.externalId=externalId;row.externalIdHash=hash(externalId==null?"missing:"+row.id:"external:"+externalId);
        row.connectorCreated=created;row.membershipOwned=membershipOwned;return row;
    }
    static Resource view(ProvisionedResourceEntity row) {return new Resource(row.id,row.nativeId,row.externalId,row.active,row.version);}
    static Resource view(ProvisionedResourceEntity row,ProvisioningNativeAccess.UserState state) {
        return new Resource(row.id,row.nativeId,row.externalId,row.active&&state.enabled(),row.version);
    }
    private void changed(ProvisionedResourceEntity row) {store.flush();store.changed(row);}
    private <T> T mutate(java.util.function.Supplier<T> work) {
        try{return work.get();}catch(RuntimeException error){nativeAccess.rollbackOnly();throw error;}
    }
}
