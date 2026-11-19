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
    public record Resource(String id,String nativeId,String externalId,boolean active,long version,boolean offboarding) {
        public Resource(String id,String nativeId,String externalId,boolean active,long version){
            this(id,nativeId,externalId,active,version,false);
        }
    }
    private final ProvisioningStore store;
    private final ProvisioningNativeAccess nativeAccess;
    public ProvisioningService(ProvisioningStore store,ProvisioningNativeAccess nativeAccess) {
        this.store=Objects.requireNonNull(store); this.nativeAccess=Objects.requireNonNull(nativeAccess);
    }
    // A request may finish at most this many projections and remove at most this many native group memberships.
    static final int DEACTIVATION_BATCH = 100;

    /** Process one transaction of a fenced owner teardown. Inactive projections are its durable progress. */
    public boolean deactivateConnectionAccess(ProvisioningScope scope) {
        return mutate(() -> {
            nativeAccess.lockOrganization(scope);
            var connection = store.lockConnection(scope);
            if (connection == null) throw new ProvisioningException("not_found");
            requireConnection(scope, connection);
            if (!"DISABLING".equals(connection.state)) throw new ProvisioningException("connection_inactive");
            nativeAccess.requireOrganization(scope);

            // Groups precede users so a person with many groups never needs an unbounded membership read.
            var remaining = store.activeResources(scope, DEACTIVATION_BATCH + 1);
            var batch = remaining.stream().limit(DEACTIVATION_BATCH).toList();
            int edgesLeft = DEACTIVATION_BATCH;
            for (var binding : batch) {
                requireOwned(scope, binding);
                if (!"GROUP".equals(binding.kind)) continue;
                if (!binding.connectorCreated) throw new ProvisioningException("membership_conflict");
                if (nativeAccess.teardownGroupPresent(scope, binding.nativeId)) {
                    var members = nativeAccess.groupMemberPage(scope, binding.nativeId, edgesLeft + 1);
                    var page = members.stream().limit(edgesLeft).collect(java.util.stream.Collectors.toSet());
                    var users = store.resourcesByNativeIds(scope, "USER", page);
                    if (users.size() != page.size()) throw new ProvisioningException("membership_conflict");
                    for (var user : users) {
                        requireOwned(scope, user);
                        if (!page.contains(user.nativeId) || !user.active || user.deleted
                                || !nativeAccess.teardownUserPresent(scope, user.nativeId, user.membershipOwned, false))
                            throw new ProvisioningException("membership_conflict");
                    }
                    for (String user : page) nativeAccess.leaveGroup(scope, user, binding.nativeId);
                    edgesLeft -= page.size();
                    if (members.size() > page.size()) return false;
                }
                retireProjection(binding);
            }
            // Validate the user batch before detaching any organization membership in it.
            var ownedMemberships = new ArrayList<ProvisionedResourceEntity>();
            for (var binding : batch) {
                if ("GROUP".equals(binding.kind)) continue;
                if (!"USER".equals(binding.kind)) throw new ProvisioningException("membership_conflict");
                if (nativeAccess.teardownUserPresent(scope, binding.nativeId, binding.membershipOwned, true) && binding.membershipOwned)
                    ownedMemberships.add(binding);
            }
            for (var user : ownedMemberships) nativeAccess.removeMember(scope, user.nativeId);
            batch.stream().filter(binding -> "USER".equals(binding.kind)).forEach(this::retireProjection);
            return remaining.size() <= DEACTIVATION_BATCH;
        });
    }

    private void retireProjection(ProvisionedResourceEntity binding) {
        binding.active = false;
        binding.offboarding = false;
        binding.version++;
        changed(binding);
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
                var state=existing.offboarding?offboardingUser(scope,existing):checkedUser(scope,existing);
                // Adoption never writes the native profile. Its original broker subject identifies a retry.
                if(existing.connectorCreated) {
                    if(!matchesSuppliedProfile(profile,nativeAccess.userProfile(existing.nativeId)))throw new ProvisioningException("conflict");
                } else if(!brokerPinned(connection)||!nativeAccess.hasExclusiveBrokerSubject(scope,existing.nativeId,connection.targetProviderId,externalId))
                    throw new ProvisioningException("conflict");
                if(existing.deleted) {
                    requireUpdateScope(connection,"USER");
                    if(!canRestoreAccess(scope,connection,existing,state))
                        throw new ProvisioningException("reprovision_conflict");
                    requireEnabledAccount(state);
                    if(existing.membershipOwned)nativeAccess.addMember(scope,existing.nativeId);
                    existing.deleted=false;existing.active=true;existing.version++;changed(existing);
                    return initialUserActivity(scope,view(existing),requestedActive);
                }
                if(existing.offboarding && Boolean.FALSE.equals(requestedActive)){
                    requireUpdateScope(connection,"USER");
                    return setActiveInternal(scope,existing.id,false,existing.version);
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
            &&ownsMembershipGroups(scope,state.organizationGroupIds())
            &&nativeAccess.exclusiveLoginMethods(scope,userId,connection.targetProviderId,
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
    private boolean ownsMembershipGroups(ProvisioningScope scope, Set<String> groupIds) {
        var remaining = groupIds.iterator();
        while (remaining.hasNext()) {
            var requested = new HashSet<String>();
            while (remaining.hasNext() && requested.size() < ProvisioningStore.NATIVE_ID_BATCH)
                requested.add(remaining.next());
            var owned = new HashSet<String>();
            for (var group : store.resourcesByNativeIds(scope, "GROUP", requested)) {
                requireOwned(scope, group);
                if ("GROUP".equals(group.kind) && group.connectorCreated && !group.deleted) owned.add(group.nativeId);
            }
            if (!owned.containsAll(requested)) return false;
        }
        return true;
    }
    private static boolean brokerPinned(ProvisioningConnectionEntity connection) {
        return connection.externalIdIsBrokerSubject&&connection.targetProviderId!=null;
    }
    /**
     * Pre-linked leavers could otherwise still sign in through the provider, and realm-wide scopes have no membership
     * to remove, so an exclusively owned account is disabled.
     */
    private boolean deactivate(ProvisioningScope scope,ProvisioningConnectionEntity connection,ProvisionedResourceEntity binding,
            ProvisioningNativeAccess.UserState state,boolean prepareOnly) {
        boolean disable=(brokerPinned(connection)||(binding.connectorCreated&&scope.realmWide()))
                &&ownedByThisConnectionOnly(scope,connection,binding.nativeId,binding.externalId,state);
        if(scope.realmWide()&&!disable)throw new ProvisioningException("realm_account_ownership_conflict");
        boolean detachMembership=binding.membershipOwned||!disable;
        if(detachMembership && (!binding.membershipOwned||!onlyInScope(scope,state)||state.managedMembership()))
            throw new ProvisioningException("membership_conflict");
        if(!disable && !ownsMembershipGroups(scope,state.organizationGroupIds()))throw new ProvisioningException("membership_conflict");
        boolean more=state.organizationGroupIds().size()>DEACTIVATION_BATCH;
        if(prepareOnly&&!more)return true;
        state.organizationGroupIds().stream().limit(DEACTIVATION_BATCH).forEach(group->nativeAccess.leaveGroup(scope,binding.nativeId,group));
        if(more){
            binding.offboarding=true;
            store.flush(); // The user ETag is unchanged until the requested user mutation completes.
            return false;
        }
        binding.offboarding=false;
        if(detachMembership)nativeAccess.removeMember(scope,binding.nativeId);
        if(disable&&state.enabled())nativeAccess.disableAccount(binding.nativeId);
        return true;
    }
    private boolean canRestoreAccess(ProvisioningScope scope,ProvisioningConnectionEntity connection,
            ProvisionedResourceEntity binding,ProvisioningNativeAccess.UserState state) {
        if(!binding.connectorCreated&&!brokerPinned(connection))return false;
        if(!ownedByThisConnectionOnly(scope,connection,binding.nativeId,binding.externalId,state))return false;
        return binding.membershipOwned ? accessDetached(state)
                : brokerPinned(connection)&&onlyInScope(scope,state);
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
    /** Validate the same live native binding once for a scoped read transaction. */
    public void requireReadableConnection(ProvisioningScope scope, String kind) {
        requireFeature(connection(scope, false), kind);
    }
    public Resource getUser(ProvisioningScope scope,String id) {
        connection(scope,false); var binding=resource(scope,id,"USER");
        if(binding.deleted)throw new ProvisioningException("not_found");
        var state=nativeAccess.lockBoundUser(scope,binding.nativeId,0);
        requireReadableUser(scope,binding.active,state);return view(binding,state);
    }
    public Resource updateProfile(ProvisioningScope scope,String id,UserProfile profile,long expectedVersion) {
        return mutate(()->updateProfileInternal(scope,id,profile,expectedVersion));
    }
    private Resource updateProfileInternal(ProvisioningScope scope,String id,UserProfile profile,long expectedVersion) {
        var connection=connection(scope,true);var binding=resource(scope,id,"USER");if(binding.deleted)throw new ProvisioningException("not_found");expected(binding,expectedVersion);
        if(binding.offboarding)throw new ProvisioningException("offboarding_in_progress_conflict");
        var state=checkedUser(scope,binding);
        if(!binding.active||!state.enabled()||!exclusive(scope,connection,binding,state))throw new ProvisioningException("profile_not_owned");
        nativeAccess.update(binding.nativeId,profile); binding.version++;changed(binding); return view(binding);
    }
    public Resource setActive(ProvisioningScope scope,String id,boolean active,long expectedVersion) {
        return mutate(()->setActiveInternal(scope,id,active,expectedVersion));
    }
    private Resource setActiveInternal(ProvisioningScope scope,String id,boolean active,long expectedVersion) {
        var connection=connection(scope,true); var binding=resource(scope,id,"USER");if(binding.deleted)throw new ProvisioningException("not_found");expected(binding,expectedVersion);
        if(active&&binding.offboarding)throw new ProvisioningException("offboarding_in_progress_conflict");
        var state=active?checkedUser(scope,binding):offboardingUser(scope,binding);
        if(active)requireEnabledAccount(state);
        boolean liveRealmAccount=scope.realmWide() && state.enabled();
        if(binding.active==active && (active||!liveRealmAccount))return view(binding,state);
        if(active) {
            if(!canRestoreAccess(scope,connection,binding,state))throw new ProvisioningException("membership_conflict");
            if(binding.membershipOwned)nativeAccess.addMember(scope,binding.nativeId);
        } else {
            if(!deactivate(scope,connection,binding,state,false))return view(binding);
        }
        binding.active=active;binding.version++; changed(binding);return view(binding);
    }
    /** A tombstone reserves the external ID. Repeated deletion is idempotent, while reads return 404. */
    public boolean deleteUser(ProvisioningScope scope,String id,long expectedVersion) {
        return mutate(()->{var connection=connection(scope,true);var binding=resource(scope,id,"USER");
            if(binding.deleted)return true;
            expected(binding,expectedVersion);
            var state=offboardingUser(scope,binding);
            if(binding.active || (scope.realmWide() && state.enabled())){if(!deactivate(scope,connection,binding,state,false))return false;}
            else if(!state.organizationGroupIds().isEmpty()
                    ||(binding.membershipOwned?!state.organizationIds().isEmpty():!withinScope(scope,state)))
                throw new ProvisioningException("membership_conflict");
            binding.active=false;binding.deleted=true;binding.version++;changed(binding);return true;
        });
    }
    private ProvisioningNativeAccess.UserState offboardingUser(ProvisioningScope scope,ProvisionedResourceEntity binding) {
        var state=nativeAccess.lockBoundUser(scope,binding.nativeId,DEACTIVATION_BATCH+1);
        requireReadableUser(scope,binding.active,state);return state;
    }
    /** Keep a compound PUT/PATCH's profile edit and its final active=false transition in the same transaction. */
    public boolean prepareProfileAndSuspension(ProvisioningScope scope,String id,UserProfile profile,long expectedVersion) {
        return mutate(()->{
            var connection=connection(scope,true);var binding=resource(scope,id,"USER");expected(binding,expectedVersion);
            if(binding.deleted||!binding.active)throw new ProvisioningException("profile_not_owned");
            var state=offboardingUser(scope,binding);
            if(!state.enabled()||!exclusive(scope,connection,binding,state))throw new ProvisioningException("profile_not_owned");
            if(state.organizationGroupIds().size()>DEACTIVATION_BATCH)nativeAccess.validateProfile(binding.nativeId,profile);
            boolean ready=deactivate(scope,connection,binding,state,true);
            if(ready)binding.offboarding=false;
            return ready;
        });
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
        for(String id:ids){var row=resource(scope,id,"USER");
            if(row.offboarding)throw new ProvisioningException("offboarding_in_progress_conflict");
            var user=checkedUser(scope,row);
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
        requireReadableUser(scope,binding.active,user);
        return user;
    }
    public static void requireReadableUser(ProvisioningScope scope,boolean active,ProvisioningNativeAccess.UserState user) {
        if(!user.local()||user.privileged())throw new ProvisioningException("user_not_manageable");
        if(active&&!inScope(scope,user))throw new ProvisioningException("membership_drift");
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
    static Resource view(ProvisionedResourceEntity row) {return new Resource(row.id,row.nativeId,row.externalId,row.active,row.version,row.offboarding);}
    static Resource view(ProvisionedResourceEntity row,ProvisioningNativeAccess.UserState state) {
        return new Resource(row.id,row.nativeId,row.externalId,row.active&&state.enabled(),row.version,row.offboarding);
    }
    private void changed(ProvisionedResourceEntity row) {store.flush();store.changed(row);}
    private <T> T mutate(java.util.function.Supplier<T> work) {
        try{return work.get();}catch(RuntimeException error){nativeAccess.rollbackOnly();throw error;}
    }
}
