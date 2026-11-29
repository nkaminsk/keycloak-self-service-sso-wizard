package us.illimite.keycloak.scim.repositories.provisioning;

import java.util.Set;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningUserProfile;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;

/** Native mutations only. Implementations must never remove a user, grant roles or write credentials. */
public interface ProvisioningNativeAccess {
    record UserState(boolean enabled,boolean local,boolean privileged,boolean managedMembership,
                     Set<String> organizationIds,Set<String> organizationGroupIds) {
        public void requireReadable(ProvisioningScope scope, boolean active) {
            if(!local()||privileged())throw new ProvisioningException("user_not_manageable");
            if(active&&!scope.realmWide()&&!organizationIds().contains(scope.organizationId()))throw new ProvisioningException("membership_drift");
        }
    }

    void lockOrganization(ProvisioningScope scope);
    boolean bindingPresent(ProvisioningConnectionEntity connection);
    void requireOrganization(ProvisioningScope scope);
    String create(ProvisioningUserProfile profile);
    UserState lockUser(ProvisioningScope scope,String id);
    /** For an existing projection. Zero omits group IDs on a read. A truncated offboarding page must
     * prove every remaining directory membership has a live, connector-created group binding. */
    default UserState lockBoundUser(ProvisioningScope scope,String id,int maxGroups){return lockUser(scope,id);}
    /** Inspect a known local account using the model provider's live permissions and memberships. */
    UserState readLocalUser(ProvisioningScope scope,String id,boolean enabled);
    void addMember(ProvisioningScope scope,String id);
    void removeMember(ProvisioningScope scope,String id);
    void leaveGroup(ProvisioningScope scope,String userId,String groupId);
    void update(String id,ProvisioningUserProfile profile);
    void validateProfile(String id,ProvisioningUserProfile profile);
    void linkBrokerSubject(ProvisioningScope scope,String userId,String providerId,String subject);
    ProvisioningUserProfile userProfile(String userId);
    boolean exclusivelyOwnedIdentity(ProvisioningScope scope,String userId,String ownedProviderId,String requiredSubject);
    /** Called with the user's authority, organization and group ownership already checked under the user lock. */
    default boolean exclusiveLoginMethods(ProvisioningScope scope,String userId,String ownedProviderId,String requiredSubject){
        return exclusivelyOwnedIdentity(scope,userId,ownedProviderId,requiredSubject);
    }
    void requireOwnedOrganizationGroup(ProvisioningScope scope,String groupId);
    /** False only for confirmed native absence. Present objects with conflicting ownership reject teardown. */
    boolean teardownGroupPresent(ProvisioningScope scope,String groupId);
    boolean teardownUserPresent(ProvisioningScope scope,String userId,boolean membershipOwned,boolean checkRemainingGroups);
    Set<String> groupMemberPage(ProvisioningScope scope,String groupId,int max);
    String groupName(ProvisioningScope scope,String groupId);
    default String createGroup(ProvisioningScope scope,String name){throw new ProvisioningException("groups_unsupported");}
    default void recreateGroup(ProvisioningScope scope,String id,String name){throw new ProvisioningException("groups_unsupported");}
    default void renameGroup(ProvisioningScope scope,String id,String name){throw new ProvisioningException("groups_unsupported");}
    default Set<String> groupMembers(ProvisioningScope scope,String id){throw new ProvisioningException("groups_unsupported");}
    default void joinGroup(ProvisioningScope scope,String userId,String groupId){throw new ProvisioningException("groups_unsupported");}
    default void removeGroup(ProvisioningScope scope,String id){throw new ProvisioningException("groups_unsupported");}
    /** Disables an existing account this connection exclusively owns. */
    default void disableAccount(String userId){throw new ProvisioningException("disable_unsupported");}
    /** The account already linked to this provider with exactly this subject, or null. */
    default String brokerLinkedUser(ProvisioningScope scope,String providerId,String subject){return null;}
    /** Checks the persisted link while the caller holds the native user lock. */
    boolean hasExclusiveBrokerSubject(ProvisioningScope scope,String userId,String providerId,String subject);
    void rollbackOnly();
}
