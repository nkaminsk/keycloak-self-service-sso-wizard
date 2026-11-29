package us.illimite.keycloak.scim.services;

import static org.junit.Assert.*;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import org.junit.Test;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningScopes;
import us.illimite.keycloak.scim.models.ProvisioningUserProfile;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningNativeAccess;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningStore;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;
import us.illimite.keycloak.scim.security.ProvisioningOAuthBindingService;

/** Tests the ownership decisions against a stateful native boundary, with no realm admin credentials. */
public class ProvisioningCoreTest {
    final ProvisioningScope scope = new ProvisioningScope("realm", "org", "connection");
    final MemoryStore store = new MemoryStore();
    final Native nativeUsers = new Native();
    final ProvisioningService service = new ProvisioningService(store, nativeUsers);
    final ProvisioningUserProfile profile = new ProvisioningUserProfile("alice", "a@example.com", "Alice", "A");
    public ProvisioningCoreTest() {
        store.connection.id="connection"; store.connection.realmId="realm"; store.connection.organizationId="org";
        store.connection.state="ACTIVE";
    }

    @Test public void draftCredentialCanTestButCannotCreateUsers() {
        store.connection.state="DRAFT";
        ProvisioningCredentialService credentials = credentials();
        var reveal=credentials.issue(scope, 2000);
        assertEquals(scope, credentials.authenticate("realm", reveal.secret()));
        assertThrows(ProvisioningException.class, () -> service.createUser(scope,"external",profile));
        assertTrue(nativeUsers.users.isEmpty());
    }
    @Test public void secretIsHashedAndRotationRevokesOldTokenImmediately() {
        var credentials=credentials(); var first=credentials.issue(scope,2000);
        assertFalse(store.credentials.values().toString().contains(first.secret()));
        assertNotEquals(first.secret(),store.credentials.get(first.id()).secretHash);
        assertEquals(scope,credentials.authenticate("realm",first.secret()));
        assertThrows(ProvisioningException.class,()->credentials.authenticate("foreign",first.secret()));
        var second=credentials.rotate(scope,first.id(),2000);
        assertThrows(ProvisioningException.class,()->credentials.authenticate("realm",first.secret()));
        assertEquals(scope,credentials.authenticate("realm",second.secret()));
        credentials.revoke(scope,second.id());
        assertThrows(ProvisioningException.class,()->credentials.authenticate("realm",second.secret()));
        assertFalse(second.toString().contains(second.secret()));
    }
    @Test public void expiryAndConnectionDisableInvalidateBearer() {
        var credentials=credentials(); var first=credentials.issue(scope,1001);
        assertThrows(ProvisioningException.class,()->new ProvisioningCredentialService(store,nativeUsers,Clock.fixed(Instant.ofEpochSecond(1001),ZoneOffset.UTC)).authenticate("realm",first.secret()));
        store.connection.state="DISABLED";
        assertThrows(ProvisioningException.class,()->credentials.authenticate("realm",first.secret()));
    }
    @Test public void nativeBindingDriftDoesNotReopenADisabledConnection() {
        store.connection.state="DISABLED";
        nativeUsers.bindingsPresent=false;
        assertEquals("connection_inactive",
                assertThrows(ProvisioningException.class,()->credentials().issue(scope,2000)).getMessage());
        assertEquals("DISABLED",store.connection.state);
        assertTrue(store.credentials.isEmpty());
    }
    @Test public void verifiedOAuthClientResolvesOnlyPinnedActiveScope() {
        var resolver=new ProvisioningOAuthBindingService(store,nativeUsers);
        store.connection.clientId="native-client-id";
        store.connection.clientBindingHash=ProvisioningOAuthBindingService.bindingHash("realm","native-client-id");
        assertEquals(scope,resolver.resolveActive("realm","native-client-id"));
        assertThrows(ProvisioningException.class,()->resolver.resolveActive("foreign","native-client-id"));
        assertThrows(ProvisioningException.class,()->resolver.resolveActive("realm","other-client"));
        store.connection.state="DRAFT";
        assertThrows(ProvisioningException.class,()->resolver.resolveActive("realm","native-client-id"));
    }
    @Test public void createUsesFreshUserAndExternalIdRetryIsStable() {
        var first=service.createUser(scope,"external",profile);
        assertEquals(first.id(),service.createUser(scope,"external",profile).id());
        assertEquals(1,nativeUsers.users.size());
        assertEquals(Set.of("org"),nativeUsers.users.get(first.nativeId()).organizations);
        assertEquals("external",first.externalId());
        assertThrows(ProvisioningException.class,()->service.createUser(scope,"external",new ProvisioningUserProfile("bob",null,null,null)));
    }
    @Test public void usernameCollisionNeverAdoptsExistingAccount() {
        nativeUsers.create(profile);
        assertThrows(ProvisioningException.class,()->service.createUser(scope,"external",profile));
        assertTrue(store.bindings.isEmpty());
    }
    @Test public void userRetryChecksOnlySuppliedConnectorManagedProfileFields() {
        var created=service.createUser(scope,"external",profile);
        assertEquals(created,service.createUser(scope,"external",new ProvisioningUserProfile("alice",null,null,null)));
        assertEquals("conflict",assertThrows(ProvisioningException.class,()->service.createUser(scope,"external",
                new ProvisioningUserProfile("alice",null,"Different",null))).getMessage());
        assertEquals(created,service.getUser(scope,created.id()));
    }
    @Test public void retryOfAdoptionUsesThePinnedSubjectEvenWhenTheNativeProfileDiffers() {
        brokerPinned();
        var earlier=new Native.User();earlier.username="native-login";earlier.broker="provider:subject-1";
        nativeUsers.users.put("existing",earlier);
        var adopted=service.createUser(scope,"subject-1",profile);
        assertEquals(adopted,service.createUser(scope,"subject-1",profile));
        assertEquals("native-login",earlier.username);
    }
    @Test public void userRetryUsesKeycloaksStoredIdentifierSpelling() {
        var created=service.createUser(scope,"source-id",new ProvisioningUserProfile("kim","kim@example.com",null,null));
        assertEquals(created,service.createUser(scope,"source-id",new ProvisioningUserProfile("Kim","Kim@example.com",null,null)));
        assertEquals("conflict",assertThrows(ProvisioningException.class,()->service.createUser(scope,"source-id",
                new ProvisioningUserProfile("k\u0131m",null,null,null))).getMessage());
    }
    @Test public void crossTenantAndNativeIdsCannotResolve() {
        var created=service.createUser(scope,"external",profile);
        assertThrows(ProvisioningException.class,()->service.getUser(scope,created.nativeId()));
        assertThrows(ProvisioningException.class,()->service.getUser(new ProvisioningScope("realm","other","connection"),created.id()));
    }
    @Test public void suspendDetachesOwnedAccessAndReactivationRestoresItWithoutGlobalToggle() {
        var created=service.createUser(scope,"external",profile);
        var suspended=service.setActive(scope,created.id(),false,created.version());
        assertFalse(suspended.active()); assertTrue(nativeUsers.users.get(created.nativeId()).enabled);
        assertTrue(nativeUsers.users.get(created.nativeId()).organizations.isEmpty());
        var restored=service.setActive(scope,created.id(),true,suspended.version());
        assertTrue(restored.active()); assertTrue(nativeUsers.users.get(created.nativeId()).enabled);
        assertEquals(Set.of("org"),nativeUsers.users.get(created.nativeId()).organizations);
        assertEquals(1,nativeUsers.users.size());
    }
    @Test public void externalAdminDisableBlocksReactivationWithoutChangingAdminDecision() {
        var created=service.createUser(scope,"external",profile);
        var suspended=service.setActive(scope,created.id(),false,created.version());
        nativeUsers.users.get(created.nativeId()).enabled=false;
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),true,suspended.version()));
        assertFalse(nativeUsers.users.get(created.nativeId()).enabled);
        assertTrue(nativeUsers.users.get(created.nativeId()).organizations.isEmpty());
        assertFalse(store.bindings.get(created.id()).active);
    }
    @Test public void sharedAccountCannotBeClaimedInactiveWhileForeignOrgAccessRemains() {
        var created=service.createUser(scope,"external",profile);
        var user=nativeUsers.users.get(created.nativeId()); user.organizations.add("foreign");
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),false,created.version()));
        assertTrue(user.enabled); assertEquals(Set.of("org","foreign"),user.organizations);
        assertTrue(store.bindings.get(created.id()).active);
    }
    @Test public void managedOrForeignGroupMembershipFailsBeforeProjectedStateChange() {
        var created=service.createUser(scope,"external",profile);
        var user=nativeUsers.users.get(created.nativeId()); user.managed=true;
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),false,created.version()));
        assertTrue(service.getUser(scope,created.id()).active()); assertTrue(user.enabled);
        user.managed=false; user.groups.add("foreign-group");
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),false,created.version()));
        assertTrue(service.getUser(scope,created.id()).active());
    }
    @Test public void ownedGroupIsDetachedBeforeOwnedMembership() {
        var created=service.createUser(scope,"external",profile);
        var group=service.registerCreatedGroup(scope,"owned-group","external-group");
        nativeUsers.users.get(created.nativeId()).groups.add(group.nativeId());
        var suspended=service.setActive(scope,created.id(),false,created.version());
        assertFalse(suspended.active());
        assertTrue(nativeUsers.users.get(created.nativeId()).groups.isEmpty());
        assertTrue(nativeUsers.users.get(created.nativeId()).organizations.isEmpty());
    }
    @Test public void staleVersionCannotDeactivateAndPrivilegedDriftFailsClosed() {
        var created=service.createUser(scope,"external",profile);
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),false,created.version()+1));
        nativeUsers.users.get(created.nativeId()).privileged=true;
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),false,created.version()));
        assertTrue(store.bindings.get(created.id()).active);
    }
    @Test public void profileChangesRequireCurrentExclusiveOwnership() {
        var created=service.createUser(scope,"external",profile);
        var changed=new ProvisioningUserProfile("alice-renamed",null,null,null);
        var updated=service.updateProfile(scope,created.id(),changed,created.version());
        assertEquals("alice-renamed",nativeUsers.users.get(created.nativeId()).username);
        nativeUsers.users.get(created.nativeId()).groups.add("foreign-group");
        assertThrows(ProvisioningException.class,()->service.updateProfile(scope,updated.id(),changed,updated.version()));
        assertEquals(updated.version(),store.bindings.get(updated.id()).version);
    }
    @Test public void preexistingProjectionCannotEditProfileOrDisableGlobalUser() {
        var created=service.createUser(scope,"external",profile);
        store.bindings.get(created.id()).connectorCreated=false;
        store.bindings.get(created.id()).membershipOwned=false;
        assertThrows(ProvisioningException.class,()->service.updateProfile(scope,created.id(),profile,created.version()));
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),false,created.version()));
        assertTrue(nativeUsers.users.get(created.nativeId()).enabled);
        assertEquals(Set.of("org"),nativeUsers.users.get(created.nativeId()).organizations);
        assertTrue(store.bindings.get(created.id()).active);
    }
    private void brokerPinned() {store.connection.targetProviderId="provider"; store.connection.externalIdIsBrokerSubject=true;}
    @Test public void deactivationDisablesExclusiveConnectorAccount() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        service.setActive(scope,created.id(),false,created.version());
        assertFalse(nativeUsers.users.get(created.nativeId()).enabled);
        assertTrue(nativeUsers.users.get(created.nativeId()).organizations.isEmpty());
    }
    @Test public void deactivationKeepsSharedAccountEnabled() {
        brokerPinned(); nativeUsers.exclusive=false;
        var created=service.createUser(scope,"subject-1",profile);
        service.setActive(scope,created.id(),false,created.version());
        assertTrue(nativeUsers.users.get(created.nativeId()).enabled);
        assertTrue(nativeUsers.users.get(created.nativeId()).organizations.isEmpty());
    }
    @Test public void reactivationRequiresAnAdministratorToEnableTheNativeAccountFirst() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        var suspended=service.setActive(scope,created.id(),false,created.version());
        var user=nativeUsers.users.get(created.nativeId());
        assertEquals("native_account_disabled",assertThrows(ProvisioningException.class,
                ()->service.setActive(scope,created.id(),true,suspended.version())).getMessage());
        assertFalse(user.enabled);
        assertTrue(user.organizations.isEmpty());
        assertEquals(suspended,service.getUser(scope,created.id()));

        user.enabled=true;
        var restored=service.setActive(scope,created.id(),true,suspended.version());
        assertTrue(restored.active());
        assertTrue(user.enabled);
        assertEquals(Set.of("org"),user.organizations);
    }
    @Test public void reactivationNeverEnablesForeignDisable() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        nativeUsers.users.get(created.nativeId()).enabled=false;
        var suspended=service.setActive(scope,created.id(),false,created.version());
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),true,suspended.version()));
        assertFalse(nativeUsers.users.get(created.nativeId()).enabled);
    }
    @Test public void createAdoptsEarlierSsoAccount() {
        brokerPinned();
        var earlier=new Native.User();earlier.username="alice";earlier.broker="provider:subject-1";earlier.managed=true;earlier.organizations.add("org");
        nativeUsers.users.put("earlier",earlier);
        var adopted=service.createUser(scope,"subject-1",profile);
        assertEquals("earlier",adopted.nativeId());
        assertEquals(1,nativeUsers.users.size());
        assertFalse(store.bindings.get(adopted.id()).connectorCreated);
        service.setActive(scope,adopted.id(),false,adopted.version());
        assertFalse(earlier.enabled);
        assertEquals(Set.of("org"),earlier.organizations);
    }
    @Test public void createRejectsAccountLinkedElsewhere() {
        brokerPinned();
        var earlier=new Native.User();earlier.username="alice";earlier.broker="provider:subject-1";earlier.organizations.add("other-org");
        nativeUsers.users.put("earlier",earlier);
        assertEquals("conflict",assertThrows(ProvisioningException.class,()->service.createUser(scope,"subject-1",profile)).getMessage());
        nativeUsers.exclusive=false; earlier.organizations.clear();
        assertEquals("conflict",assertThrows(ProvisioningException.class,()->service.createUser(scope,"subject-1",profile)).getMessage());
    }
    @Test public void exactExternalIdCanBePinnedAsBrokerSubjectOnlyOnNewUsers() {
        store.connection.targetProviderId="provider"; store.connection.externalIdIsBrokerSubject=true;
        var created=service.createUser(scope,"ExactCaseSubject",profile);
        assertEquals("provider:ExactCaseSubject",nativeUsers.users.get(created.nativeId()).broker);
        service.createUser(scope,"ExactCaseSubject",profile);
        assertEquals(1,nativeUsers.users.size());
    }
    @Test public void deleteTombstonesReadAndRetryCanReprovisionSameOwnedIdentity() {
        var created=service.createUser(scope,"external",profile);
        service.deleteUser(scope,created.id(),created.version());
        assertThrows(ProvisioningException.class,()->service.getUser(scope,created.id()));
        assertTrue(store.bindings.get(created.id()).deleted);
        assertTrue(nativeUsers.users.get(created.nativeId()).enabled);
        assertTrue(nativeUsers.users.get(created.nativeId()).organizations.isEmpty());
        service.deleteUser(scope,created.id(),store.bindings.get(created.id()).version);
        var reprovisioned=service.createUser(scope,"external",profile);
        assertEquals(created.id(),reprovisioned.id());
        assertEquals(created.nativeId(),reprovisioned.nativeId());
        assertTrue(reprovisioned.active());
        assertEquals(1,nativeUsers.users.size());
    }
    @Test public void deleteConflictPreservesSharedAccountAndProjection() {
        var created=service.createUser(scope,"external",profile);
        nativeUsers.users.get(created.nativeId()).organizations.add("foreign");
        assertThrows(ProvisioningException.class,()->service.deleteUser(scope,created.id(),created.version()));
        assertTrue(store.bindings.get(created.id()).active);
        assertFalse(store.bindings.get(created.id()).deleted);
    }
    @Test public void inactiveProjectionCannotBeDeletedIfForeignAccessAppeared() {
        var created=service.createUser(scope,"external",profile);
        var suspended=service.setActive(scope,created.id(),false,created.version());
        nativeUsers.users.get(created.nativeId()).organizations.add("foreign");
        assertThrows(ProvisioningException.class,()->service.deleteUser(scope,created.id(),suspended.version()));
        assertFalse(store.bindings.get(created.id()).deleted);
    }
    @Test public void nativeAdminDisableIsVisibleButCannotBeOverridden() {
        var created=service.createUser(scope,"external",profile);
        nativeUsers.users.get(created.nativeId()).enabled=false;
        assertFalse(service.getUser(scope,created.id()).active());
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),true,created.version()));
        assertFalse(nativeUsers.users.get(created.nativeId()).enabled);
    }
    @Test public void groupLifecycleRejectsForeignAndInactiveMembersBeforeNativeWrites() {
        var user=service.createUser(scope,"u",profile);
        assertThrows(ProvisioningException.class,()->service.createGroup(scope,"g","staff",Set.of("foreign")));
        service.setActive(scope,user.id(),false,user.version());
        assertThrows(ProvisioningException.class,()->service.createGroup(scope,"g","staff",Set.of(user.id())));
    }
    @Test public void groupLifecycleKeepsOpaqueIdAndRejectsStaleVersion() {
        var user=service.createUser(scope,"u",profile);
        var group=service.createGroup(scope,"g","staff",Set.of(user.id()));
        assertEquals(group,service.createGroup(scope,"g","staff",Set.of(user.id())));
        assertThrows(ProvisioningException.class,()->service.updateGroup(scope,group.id(),"new",Set.of(),999));
        var current=service.getGroup(scope,group.id());service.deleteGroup(scope,current.id(),current.version());
        assertThrows(ProvisioningException.class,()->service.getGroup(scope,current.id()));
        assertTrue(nativeUsers.users.containsKey(user.nativeId()));
    }
    @Test public void duplicateGroupCreateCannotRenameOrReplaceMembers() {
        store.connection.scopes="post:users post:groups";
        var alice=service.createUser(scope,"alice",profile);
        var bob=service.createUser(scope,"bob",new ProvisioningUserProfile("bob",null,null,null));
        var group=service.createGroup(scope,"staff","Staff",Set.of(alice.id()));

        assertEquals("conflict",assertThrows(ProvisioningException.class,
                ()->service.createGroup(scope,"staff","Engineering",Set.of(alice.id()))).getMessage());
        assertEquals("conflict",assertThrows(ProvisioningException.class,
                ()->service.createGroup(scope,"staff","Staff",Set.of(bob.id()))).getMessage());
        assertEquals("Staff",nativeUsers.groupName(scope,group.nativeId()));
        assertEquals(Set.of(alice.nativeId()),nativeUsers.groupMembers(scope,group.nativeId()));
        assertEquals(group,service.getGroup(scope,group.id()));
    }
    @Test public void createOnlyCanInitializeAndRetryANewInactiveUser() {
        store.connection.scopes="post:users";
        var result=service.createUser(scope,"external",profile,false);
        assertFalse(result.active());
        assertTrue(nativeUsers.users.get(result.nativeId()).organizations.isEmpty());
        assertEquals(result,service.createUser(scope,"external",profile,false));
        assertEquals("conflict",assertThrows(ProvisioningException.class,
                ()->service.createUser(scope,"external",profile,true)).getMessage());
        assertEquals(result,service.getUser(scope,result.id()));
    }
    @Test public void inactiveAdoptionRequiresUserUpdateAuthorityBeforeAddingAMembership() {
        brokerPinned();
        var earlier=new Native.User();earlier.username="alice";earlier.broker="provider:subject";
        nativeUsers.users.put("earlier",earlier);
        store.connection.scopes="post:users patch:groups";
        assertEquals("update_scope_required",assertThrows(ProvisioningException.class,
                ()->service.createUser(scope,"subject",profile,false)).getMessage());
        assertTrue(earlier.enabled);
        assertTrue(earlier.organizations.isEmpty());
        assertTrue(store.bindings.isEmpty());
        store.connection.scopes="post:users patch:users";
        assertFalse(service.createUser(scope,"subject",profile,false).active());
        assertFalse(earlier.enabled);
    }
    @Test public void restoringDeletedResourcesRequiresUpdateScopeForThatResourceType() {
        var user=service.createUser(scope,"external",profile);
        var group=service.createGroup(scope,"staff","Staff",Set.of());
        service.deleteUser(scope,user.id(),user.version());
        service.deleteGroup(scope,group.id(),group.version());
        store.connection.scopes="post:users post:groups patch:groups";
        assertEquals("update_scope_required",assertThrows(ProvisioningException.class,
                ()->service.createUser(scope,"external",profile)).getMessage());
        assertTrue(store.bindings.get(user.id()).deleted);
        assertTrue(nativeUsers.users.get(user.nativeId()).organizations.isEmpty());
        store.connection.scopes="post:users post:groups put:users";
        assertEquals("update_scope_required",assertThrows(ProvisioningException.class,
                ()->service.createGroup(scope,"staff","Staff",Set.of())).getMessage());
        assertTrue(store.bindings.get(group.id()).deleted);
        assertEquals(user.id(),service.createUser(scope,"external",profile).id());
        store.connection.scopes="post:users post:groups patch:groups";
        assertEquals(group.id(),service.createGroup(scope,"staff","Staff",Set.of(user.id())).id());
        assertEquals(Set.of(user.nativeId()),nativeUsers.groupMembers(scope,group.nativeId()));
    }
    @Test public void frozenFeatureFlagsRejectDirectLifecycleWrites() {
        store.connection.scopes="get:groups post:groups";
        assertThrows(ProvisioningException.class,()->service.createUser(scope,"u",profile));
        store.connection.scopes=ProvisioningScopes.format(ProvisioningScopes.DEFAULT);
        assertThrows(ProvisioningException.class,()->service.createGroup(scope,"g","staff",Set.of()));
    }
    @Test public void connectionDisableRemovesOwnedAccessOfSharedPrivilegedAndPreexistingUsersOnly() {
        var created=service.createUser(scope,"external",profile);
        var group=service.createGroup(scope,"group","staff",Set.of(created.id()));
        var user=nativeUsers.users.get(created.nativeId());user.organizations.add("foreign");user.privileged=true;
        store.bindings.get(created.id()).connectorCreated=false;
        store.connection.state="DISABLING";service.deactivateConnectionAccess(scope);
        assertEquals(Set.of("foreign"),user.organizations);assertTrue(user.groups.isEmpty());
        assertTrue(user.enabled);assertTrue(user.privileged);assertEquals("alice",user.username);
        assertFalse(store.bindings.get(created.id()).active);assertEquals(1,nativeUsers.users.size());
        assertFalse(store.bindings.get(group.id()).active);assertTrue(nativeUsers.groupNames.containsKey(group.nativeId()));
    }
    @Test public void connectionDisablePreflightsAllOwnershipBeforeRemovingAnyAccess() {
        var first=service.createUser(scope,"first",profile);
        var second=service.createUser(scope,"second",new ProvisioningUserProfile("bob",null,null,null));
        nativeUsers.users.get(second.nativeId()).groups.add("foreign-group");
        store.connection.state="DISABLING";
        assertEquals("membership_conflict",assertThrows(ProvisioningException.class,()->service.deactivateConnectionAccess(scope)).getMessage());
        assertEquals(Set.of("org"),nativeUsers.users.get(first.nativeId()).organizations);
        assertTrue(store.bindings.get(first.id()).active);assertTrue(store.bindings.get(second.id()).active);
    }
    @Test public void denseDirectoryResumesWithinItsNativeMembershipBudget() {
        var users=new LinkedHashSet<String>();
        for(int i=0;i<101;i++)users.add(service.createUser(scope,"u"+i,new ProvisioningUserProfile("u"+i,null,null,null)).id());
        for(int i=0;i<100;i++)service.createGroup(scope,"g"+i,"Staff "+i,users);
        store.connection.state="DISABLING";
        int before=10100;
        for(int step=0;step<200;step++){
            boolean done=service.deactivateConnectionAccess(scope);
            int remaining=nativeUsers.users.values().stream().mapToInt(user->user.groups.size()).sum();
            assertTrue(before-remaining<=ProvisioningService.DEACTIVATION_BATCH);
            before=remaining;
            if(done)break;
        }
        assertEquals(0,before);
        assertTrue(store.bindings.values().stream().noneMatch(row->row.active));
        assertTrue(nativeUsers.users.values().stream().allMatch(u->u.organizations.isEmpty()));
    }
    @Test public void connectionDisableRejectsForeignMembersInClaimedGroupAndManagedMembership() {
        var user=service.createUser(scope,"u",profile);var group=service.createGroup(scope,"g","staff",Set.of(user.id()));
        String foreign=nativeUsers.create(new ProvisioningUserProfile("foreign",null,null,null));
        nativeUsers.users.get(foreign).groups.add(group.nativeId());
        store.connection.state="DISABLING";
        assertThrows(ProvisioningException.class,()->service.deactivateConnectionAccess(scope));
        assertEquals(Set.of(group.nativeId()),nativeUsers.users.get(user.nativeId()).groups);
        nativeUsers.users.get(foreign).groups.clear();nativeUsers.users.get(user.nativeId()).managed=true;
        assertThrows(ProvisioningException.class,()->service.deactivateConnectionAccess(scope));
        assertTrue(store.bindings.get(user.id()).active);
    }
    @Test public void brokenNativeOwnershipBlocksIssuanceAndScimWritesImmediately() {
        nativeUsers.bindingsPresent=false;
        assertEquals("provisioning_recovery_required",assertThrows(ProvisioningException.class,()->credentials().issue(scope,2000)).getMessage());
        assertEquals("RECOVERY_REQUIRED",store.connection.state);
        assertThrows(ProvisioningException.class,()->service.createUser(scope,"u",profile));
        assertTrue(store.credentials.isEmpty());assertTrue(nativeUsers.users.isEmpty());
    }
    @Test public void reprovisionRequiresAnAdministratorToEnableTheNativeAccountFirst() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        service.deleteUser(scope,created.id(),created.version());
        var user=nativeUsers.users.get(created.nativeId());
        assertEquals("native_account_disabled",assertThrows(ProvisioningException.class,
                ()->service.createUser(scope,"subject-1",profile)).getMessage());
        assertFalse(user.enabled);
        assertTrue(user.organizations.isEmpty());
        assertTrue(store.bindings.get(created.id()).deleted);

        user.enabled=true;
        var again=service.createUser(scope,"subject-1",profile);
        assertEquals(created.id(),again.id());
        assertEquals(created.nativeId(),again.nativeId());
        assertTrue(again.active());
        assertTrue(user.enabled);
        assertEquals(Set.of("org"),user.organizations);
    }
    @Test public void enabledAccountWithIndependentOwnershipCannotBeReprovisioned() {
        var created=service.createUser(scope,"external",profile);
        service.deleteUser(scope,created.id(),created.version());
        nativeUsers.exclusive=false;
        assertEquals("reprovision_conflict",assertThrows(ProvisioningException.class,
                ()->service.createUser(scope,"external",profile)).getMessage());
        var user=nativeUsers.users.get(created.nativeId());
        assertTrue(user.enabled);
        assertTrue(user.organizations.isEmpty());
        assertTrue(store.bindings.get(created.id()).deleted);
    }
    @Test public void reprovisionNeverEnablesAdministratorDisable() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        nativeUsers.users.get(created.nativeId()).enabled=false;
        service.deleteUser(scope,created.id(),created.version());
        assertEquals("native_account_disabled",assertThrows(ProvisioningException.class,()->service.createUser(scope,"subject-1",profile)).getMessage());
        assertFalse(nativeUsers.users.get(created.nativeId()).enabled);
    }
    @Test public void organizationAdoptionRejectsAccountInGroupsTheConnectionDoesNotOwn() {
        brokerPinned();
        var earlier=new Native.User();earlier.username="alice";earlier.broker="provider:subject-1";earlier.organizations.add("org");earlier.groups.add("admin-assigned");
        nativeUsers.users.put("earlier",earlier);
        assertEquals("conflict",assertThrows(ProvisioningException.class,()->service.createUser(scope,"subject-1",profile)).getMessage());
    }
    @Test public void realmWideScopesHaveNoOrganization() {
        var realm=ProvisioningScope.realmWide("realm","connection");
        assertNull(realm.organizationId());assertTrue(realm.realmWide());assertFalse(scope.realmWide());
        var owner=us.illimite.keycloak.scim.models.ManagementScope.realmOwner("realm");
        assertNull(owner.organizationId());assertTrue(owner.realmWide());
        assertThrows(ProvisioningException.class,()->new ProvisioningScope("realm"," ","connection"));
        assertThrows(us.illimite.keycloak.scim.errors.ManagementException.class,
                ()->us.illimite.keycloak.scim.models.ManagementScope.owner("realm",null,true));
        assertEquals("an organization ID is never reinterpreted","realm-wide",
                us.illimite.keycloak.scim.models.ManagementScope.owner("realm","realm-wide",true).organizationId());
    }

    private ProvisioningScope realmWide() {
        store.connection.organizationId=null;brokerPinned();
        return ProvisioningScope.realmWide("realm","connection");
    }
    @Test public void realmWideCreateLinksBrokerSubjectWithoutMembership() {
        var realm=realmWide();
        var created=service.createUser(realm,"subject-1",profile);
        var user=nativeUsers.users.get(created.nativeId());
        assertTrue(user.organizations.isEmpty());
        assertEquals("provider:subject-1",user.broker);
        assertTrue(service.getUser(realm,created.id()).active());
        assertEquals(created.id(),service.createUser(realm,"subject-1",profile).id());
    }
    @Test public void realmWideDeactivationDisablesExclusiveAccountAndLeavesOwnedGroups() {
        var realm=realmWide();
        var created=service.createUser(realm,"subject-1",profile);
        var group=service.createGroup(realm,"g","staff",Set.of(created.id()));
        var user=nativeUsers.users.get(created.nativeId());
        assertEquals(Set.of(group.nativeId()),user.groups);
        var suspended=service.setActive(realm,created.id(),false,created.version());
        assertFalse(suspended.active());assertFalse(user.enabled);assertTrue(user.groups.isEmpty());
        assertEquals("native_account_disabled",assertThrows(ProvisioningException.class,
                ()->service.setActive(realm,created.id(),true,suspended.version())).getMessage());
        assertFalse(user.enabled);
        user.enabled=true;
        assertTrue(service.setActive(realm,created.id(),true,suspended.version()).active());
        assertTrue(user.enabled);
    }
    @Test public void realmWideAccountInAnOrganizationIsNotExclusive() {
        var realm=realmWide();
        var created=service.createUser(realm,"subject-1",profile);
        var user=nativeUsers.users.get(created.nativeId());user.organizations.add("org-a");
        assertThrows(ProvisioningException.class,()->service.updateProfile(realm,created.id(),new ProvisioningUserProfile("renamed",null,null,null),created.version()));
        assertEquals("realm_account_ownership_conflict",assertThrows(ProvisioningException.class,()->service.setActive(realm,created.id(),false,created.version())).getMessage());
        assertTrue(user.enabled);assertEquals("alice",user.username);
    }
    @Test public void highFanoutSuspensionResumesAfterInterruptionAndFencesCompetingGroupWrites() {
        var created=service.createUser(scope,"alice",profile);
        var user=nativeUsers.users.get(created.nativeId());
        for(int i=0;i<5003;i++){
            var group=ProvisioningService.newResource(scope,"GROUP","group-"+i,null,true,false);
            store.insert(group);user.groups.add(group.nativeId);
        }
        var result=service.setActive(scope,created.id(),false,created.version());
        assertTrue("a partial batch must keep the projection active",result.active());
        assertEquals(4903,user.groups.size());
        assertThrows(ProvisioningException.class,()->service.createGroup(scope,null,"Late",Set.of(created.id())));
        assertThrows(ProvisioningException.class,()->service.setActive(scope,created.id(),true,created.version()));
        // A different request can resume after the original caller disappears.
        var resumed=new ProvisioningService(store,nativeUsers);
        while(result.active()){
            int previous=user.groups.size();
            result=resumed.setActive(scope,created.id(),false,created.version());
            assertEquals(Math.max(0,previous-100),user.groups.size());
        }
        assertEquals(created.version()+1,result.version());
        assertTrue(user.organizations.isEmpty());
    }
    @Test public void realmWideLeaverRequiresExclusiveAccountForBothSuspendAndDelete() {
        var realm=realmWide();
        var created=service.createUser(realm,"subject-1",profile);
        var group=service.createGroup(realm,"staff","Staff",Set.of(created.id()));
        var user=nativeUsers.users.get(created.nativeId());
        nativeUsers.exclusive=false;
        for (Runnable operation : List.<Runnable>of(
                () -> service.setActive(realm,created.id(),false,created.version()),
                () -> service.deleteUser(realm,created.id(),created.version()))) {
            assertEquals("realm_account_ownership_conflict",assertThrows(ProvisioningException.class,operation::run).getMessage());
            assertEquals(created,service.getUser(realm,created.id()));
            assertTrue(user.enabled);
            assertEquals(Set.of(group.nativeId()),user.groups);
            assertEquals("provider:subject-1",user.broker);
        }
        nativeUsers.exclusive=true;
        service.deleteUser(realm,created.id(),created.version());
        assertFalse(user.enabled);
        assertTrue(store.bindings.get(created.id()).deleted);
    }
    @Test public void oldInactiveRealmProjectionStillChecksALiveNativeAccountOnOffboarding() {
        var realm=realmWide();
        var created=service.createUser(realm,"subject-1",profile);
        store.bindings.get(created.id()).active=false;
        nativeUsers.exclusive=false;
        assertThrows(ProvisioningException.class,()->service.setActive(realm,created.id(),false,created.version()));
        assertThrows(ProvisioningException.class,()->service.deleteUser(realm,created.id(),created.version()));
        assertFalse(store.bindings.get(created.id()).deleted);
        assertTrue(nativeUsers.users.get(created.nativeId()).enabled);
    }
    @Test public void realmWideGroupMembersMustBeOwnedUsersOutsideOrganizations() {
        var realm=realmWide();
        var created=service.createUser(realm,"subject-1",profile);
        assertThrows(ProvisioningException.class,()->service.createGroup(realm,"g","staff",Set.of("foreign")));
        nativeUsers.users.get(created.nativeId()).organizations.add("org-a");
        assertThrows(ProvisioningException.class,()->service.createGroup(realm,"g","staff",Set.of(created.id())));
    }
    @Test public void realmWideAdoptionRequiresNoOrganizationAndOwnedGroupsOnly() {
        var realm=realmWide();
        var earlier=new Native.User();earlier.username="alice";earlier.broker="provider:subject-1";earlier.groups.add("staff");
        nativeUsers.users.put("earlier",earlier);
        assertEquals("conflict",assertThrows(ProvisioningException.class,()->service.createUser(realm,"subject-1",profile)).getMessage());
        earlier.groups.clear();earlier.organizations.add("org-a");
        assertEquals("conflict",assertThrows(ProvisioningException.class,()->service.createUser(realm,"subject-1",profile)).getMessage());
        earlier.organizations.clear();
        var adopted=service.createUser(realm,"subject-1",profile);
        assertEquals("earlier",adopted.nativeId());
        assertTrue(earlier.organizations.isEmpty());
        service.setActive(realm,adopted.id(),false,adopted.version());
        assertFalse(earlier.enabled);
    }
    @Test public void realmWideConnectionDisableLeavesOwnedGroupsAndKeepsAccounts() {
        var realm=realmWide();
        var created=service.createUser(realm,"subject-1",profile);
        service.createGroup(realm,"g","staff",Set.of(created.id()));
        store.connection.state="DISABLING";service.deactivateConnectionAccess(realm);
        var user=nativeUsers.users.get(created.nativeId());
        assertTrue(user.groups.isEmpty());assertTrue(user.enabled);
        assertFalse(store.bindings.get(created.id()).active);
    }
    /** A member who signed in through SSO before the first sync; Keycloak made them a managed organization member. */
    private Native.User earlierMember() {
        brokerPinned();
        var earlier=new Native.User();earlier.username="alice";earlier.broker="provider:subject-1";earlier.managed=true;earlier.organizations.add("org");
        nativeUsers.users.put("earlier",earlier);return earlier;
    }
    @Test public void adoptedMembersCanJoinGroupsTheConnectionCreates() {
        var earlier=earlierMember();
        var adopted=service.createUser(scope,"subject-1",profile);
        var group=service.createGroup(scope,"g","staff",Set.of(adopted.id()));
        assertEquals(Set.of(group.nativeId()),earlier.groups);
    }
    @Test public void adoptedLeaverIsDisabledLeavesOwnedGroupsAndCanBeDeleted() {
        var earlier=earlierMember();
        var adopted=service.createUser(scope,"subject-1",profile);
        service.createGroup(scope,"g","staff",Set.of(adopted.id()));
        var suspended=service.setActive(scope,adopted.id(),false,adopted.version());
        assertFalse(earlier.enabled);assertTrue(earlier.groups.isEmpty());
        assertEquals("membership the connection did not grant stays",Set.of("org"),earlier.organizations);
        service.deleteUser(scope,adopted.id(),suspended.version());
        assertTrue(store.bindings.get(adopted.id()).deleted);
        assertEquals(Set.of("org"),earlier.organizations);
    }
    @Test public void deletedAdoptedUserCanReturnOnlyWithOriginalIdentityAndMembership() {
        var earlier=earlierMember();
        var adopted=service.createUser(scope,"subject-1",profile);
        service.deleteUser(scope,adopted.id(),adopted.version());
        assertEquals("native_account_disabled",assertThrows(ProvisioningException.class,
                ()->service.createUser(scope,"subject-1",profile)).getMessage());
        earlier.enabled=true;
        earlier.broker="provider:different";
        assertThrows(ProvisioningException.class,()->service.createUser(scope,"subject-1",profile));
        earlier.broker="provider:subject-1";
        earlier.organizations.clear();
        assertThrows(ProvisioningException.class,()->service.createUser(scope,"subject-1",profile));
        earlier.organizations.add("org");
        var restored=service.createUser(scope,"subject-1",new ProvisioningUserProfile("changed",null,null,null));
        assertEquals(adopted.id(),restored.id());assertEquals("earlier",restored.nativeId());
        assertTrue(restored.active());assertEquals("alice",earlier.username);assertTrue(earlier.managed);
        assertFalse(store.bindings.get(restored.id()).membershipOwned);
        assertEquals(Set.of("org"),earlier.organizations);
    }
    @Test public void restoredAdoptedUserChecksOnlyItsOwnGroupsInBoundedQueries() {
        var earlier=earlierMember();
        var adopted=service.createUser(scope,"subject-1",profile);
        for(int i=0;i<1002;i++)service.registerCreatedGroup(scope,"g"+i,null);
        service.deleteUser(scope,adopted.id(),adopted.version());
        earlier.enabled=true;
        store.groupScans=0;store.groupLookups.clear();
        var restored=service.createUser(scope,"subject-1",profile);
        assertEquals(adopted.id(),restored.id());
        assertEquals(0,store.groupScans);assertTrue(store.groupLookups.isEmpty());

        service.deleteUser(scope,restored.id(),restored.version());
        earlier.enabled=true;
        for(int i=0;i<1001;i++)earlier.groups.add("g"+i);
        store.groupScans=0;store.groupLookups.clear();
        assertEquals(restored.id(),service.createUser(scope,"subject-1",profile).id());
        assertEquals(0,store.groupScans);
        var checked=new HashSet<String>();
        for(var lookup:store.groupLookups){
            assertFalse(lookup.isEmpty());assertTrue(lookup.size()<=1000);checked.addAll(lookup);
        }
        assertEquals(earlier.groups,checked);
    }
    @Test public void deactivationRequiresTheAdoptedAccountsOriginalBrokerLink() {
        var member=earlierMember();
        var adopted=service.createUser(scope,"subject-1",profile);
        for(String current:Arrays.asList("provider:Subject-1","other-provider:subject-1",null)) {
            member.broker=current;
            assertEquals("membership_conflict",assertThrows(ProvisioningException.class,
                    ()->service.setActive(scope,adopted.id(),false,adopted.version())).getMessage());
            assertTrue(member.enabled);
            assertEquals(Set.of("org"),member.organizations);
            assertEquals(adopted,service.getUser(scope,adopted.id()));
        }
    }
    @Test public void pinnedProfileChangeRequiresTheOriginalBrokerSubject() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        var user=nativeUsers.users.get(created.nativeId());
        user.broker="provider:subject-2";
        var renamed=new ProvisioningUserProfile("renamed",null,null,null);
        assertEquals("profile_not_owned",assertThrows(ProvisioningException.class,
                ()->service.updateProfile(scope,created.id(),renamed,created.version())).getMessage());
        assertEquals("alice",user.username);
        assertEquals(created,service.getUser(scope,created.id()));
    }

    @Test public void deactivationOfReboundCreatedAccountOnlyDetachesOwnedAccess() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        var user=nativeUsers.users.get(created.nativeId());
        user.broker="provider:subject-2";
        assertFalse(service.setActive(scope,created.id(),false,created.version()).active());
        assertTrue(user.enabled);
        assertTrue(user.organizations.isEmpty());
    }

    @Test public void reprovisionRequiresTheOriginalBrokerSubjectAfterAdministratorEnable() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        service.deleteUser(scope,created.id(),created.version());
        var user=nativeUsers.users.get(created.nativeId());
        user.enabled=true;user.broker="provider:subject-2";
        assertEquals("reprovision_conflict",assertThrows(ProvisioningException.class,
                ()->service.createUser(scope,"subject-1",profile)).getMessage());
        assertTrue(store.bindings.get(created.id()).deleted);
        assertTrue(user.organizations.isEmpty());
    }
    @Test public void connectionDisableLeavesAdoptedMembershipAndRemovesOwnedGroups() {
        var earlier=earlierMember();
        var adopted=service.createUser(scope,"subject-1",profile);
        var created=service.createUser(scope,"subject-2",new ProvisioningUserProfile("bob",null,null,null));
        service.createGroup(scope,"g","staff",Set.of(adopted.id(),created.id()));
        store.connection.state="DISABLING";service.deactivateConnectionAccess(scope);
        assertEquals(Set.of("org"),earlier.organizations);assertTrue(earlier.groups.isEmpty());assertTrue(earlier.enabled);
        assertTrue(nativeUsers.users.get(created.nativeId()).organizations.isEmpty());
        assertFalse(store.bindings.get(adopted.id()).active);assertFalse(store.bindings.get(created.id()).active);
    }
    @Test public void enabledAccountWithIndependentOwnershipCannotBeReactivated() {
        brokerPinned();
        var created=service.createUser(scope,"subject-1",profile);
        var suspended=service.setActive(scope,created.id(),false,created.version());
        var user=nativeUsers.users.get(created.nativeId());
        user.enabled=true;
        nativeUsers.exclusive=false;
        assertEquals("membership_conflict",assertThrows(ProvisioningException.class,
                ()->service.setActive(scope,created.id(),true,suspended.version())).getMessage());
        assertTrue(user.enabled);
        assertTrue(user.organizations.isEmpty());
        assertEquals(suspended,service.getUser(scope,created.id()));
    }
    @Test public void adoptedAccountReactivationKeepsNativeMembershipAfterAdministratorEnable() {
        var earlier=earlierMember();
        var adopted=service.createUser(scope,"subject-1",profile);
        var suspended=service.setActive(scope,adopted.id(),false,adopted.version());
        assertEquals("native_account_disabled",assertThrows(ProvisioningException.class,
                ()->service.setActive(scope,adopted.id(),true,suspended.version())).getMessage());
        assertFalse(earlier.enabled);
        assertEquals(Set.of("org"),earlier.organizations);

        earlier.enabled=true;
        assertTrue(service.setActive(scope,adopted.id(),true,suspended.version()).active());
        assertTrue(earlier.managed);
        assertEquals(Set.of("org"),earlier.organizations);
    }
    ProvisioningCredentialService credentials() {return new ProvisioningCredentialService(store,nativeUsers,Clock.fixed(Instant.ofEpochSecond(1000),ZoneOffset.UTC));}

    static final class MemoryStore implements ProvisioningStore {
        final ProvisioningConnectionEntity connection=new ProvisioningConnectionEntity();
        final Map<String,ProvisionedResourceEntity> bindings=new LinkedHashMap<>();
        final Map<String,ProvisioningCredentialEntity> credentials=new LinkedHashMap<>();
        public ProvisioningConnectionEntity lockConnection(ProvisioningScope scope) {return connection;}
        public ProvisioningScope credentialScope(String realmId,String credentialId) {
            var row = credentials.get(credentialId);
            return row != null && Objects.equals(realmId, row.realmId) && Objects.equals(realmId, connection.realmId)
                    && Objects.equals(row.connectionId, connection.id) ? connection.scope() : null;
        }
        public ProvisioningConnectionEntity clientConnection(String realmId,String clientId) {
            return Objects.equals(realmId,connection.realmId)&&Objects.equals(clientId,connection.clientId)?connection:null;
        }
        public ProvisionedResourceEntity lockResource(ProvisioningScope scope,String id) {return bindings.get(id);}
        public ProvisionedResourceEntity findExternal(ProvisioningScope scope,String kind,String hash) {return bindings.values().stream().filter(b->Objects.equals(hash,b.externalIdHash)&&kind.equals(b.kind)).findFirst().orElse(null);}
        public void insert(ProvisionedResourceEntity entity) {bindings.put(entity.id,entity);}
        public void insert(ProvisioningCredentialEntity entity) {credentials.put(entity.id,entity);}
        public ProvisioningCredentialEntity lockedCredential(ProvisioningScope scope, String id) {
            var row = credentials.get(id);
            return row != null && scope.realmId().equals(row.realmId) && scope.connectionId().equals(row.connectionId) ? row : null;
        }
        public long otherUserBindings(ProvisioningScope scope,String userId) {return bindings.values().stream().filter(b->b.nativeId.equals(userId)&&!b.connectionId.equals(scope.connectionId())).count();}
        int groupScans;
        final List<Set<String>> groupLookups=new ArrayList<>();
        public List<ProvisionedResourceEntity> resources(ProvisioningScope scope,String kind) {
            if("GROUP".equals(kind))groupScans++;
            return bindings.values().stream().filter(b->b.kind.equals(kind)).toList();
        }
        public List<ProvisionedResourceEntity> resourcesByNativeIds(ProvisioningScope scope,String kind,Set<String> ids) {
            if("GROUP".equals(kind))groupLookups.add(Set.copyOf(ids));
            return bindings.values().stream().filter(b->scope.connectionId().equals(b.connectionId)
                &&scope.realmId().equals(b.realmId)&&kind.equals(b.kind)&&ids.contains(b.nativeId)).toList();
        }
        public List<CredentialUsage> credentialUsage(ProvisioningScope scope,int max) {
            return credentials.values().stream().filter(c -> scope.realmId().equals(c.realmId)
                    && scope.connectionId().equals(c.connectionId)).limit(max)
                    .map(c -> new CredentialUsage(c.id, c.expiresAt, c.revoked)).toList();
        }
        public void flush() {}
    }
    static final class Native implements ProvisioningNativeAccess {
        boolean bindingsPresent=true;
        public void lockOrganization(ProvisioningScope scope) {}
        public boolean bindingPresent(ProvisioningConnectionEntity connection){return bindingsPresent;}
        final Map<String,User> users=new LinkedHashMap<>();
        static final class User {boolean enabled=true,managed,privileged; String username,email,firstName,lastName,broker; Set<String> organizations=new HashSet<>(),groups=new HashSet<>();}
        final Map<String,String> groupNames=new HashMap<>();
        public void requireOrganization(ProvisioningScope scope) {}
        public String create(ProvisioningUserProfile profile) {if(users.values().stream().anyMatch(u->u.username.equals(profile.username())))throw new ProvisioningException("conflict");String id=UUID.randomUUID().toString();users.put(id,new User());update(id,profile);return id;}
        public UserState lockUser(ProvisioningScope scope,String id) {User u=users.get(id);if(u==null)throw new ProvisioningException("not_found"); return new UserState(u.enabled,true,u.privileged,u.managed,Set.copyOf(u.organizations),Set.copyOf(u.groups));}
        public UserState readLocalUser(ProvisioningScope scope,String id,boolean enabled){return lockUser(scope,id);}
        // Realm-wide scopes have no membership step, exactly like the native adapter.
        public void addMember(ProvisioningScope scope,String id) {if(!scope.realmWide())users.get(id).organizations.add(scope.organizationId());}
        public void removeMember(ProvisioningScope scope,String id) {if(scope.realmWide())return;if(users.get(id).managed)throw new AssertionError("native managed removal deletes user");users.get(id).organizations.remove(scope.organizationId());}
        public void leaveGroup(ProvisioningScope scope,String userId,String groupId) {users.get(userId).groups.remove(groupId);}
        public void update(String id,ProvisioningUserProfile profile) {User u=users.get(id);u.username=profile.username();u.email=profile.email();u.firstName=profile.firstName();u.lastName=profile.lastName();}
        public void validateProfile(String id,ProvisioningUserProfile profile) {}
        public void linkBrokerSubject(ProvisioningScope scope,String userId,String providerId,String subject) {users.get(userId).broker=providerId+":"+subject;}
        public ProvisioningUserProfile userProfile(String id) {User u=users.get(id);return new ProvisioningUserProfile(u.username,u.email,u.firstName,u.lastName);}
        boolean exclusive=true;
        public boolean exclusivelyOwnedIdentity(ProvisioningScope scope,String id,String providerId,String subject) {
            return exclusive&&(subject==null||hasExclusiveBrokerSubject(scope,id,providerId,subject));
        }
        public void disableAccount(String id) {users.get(id).enabled=false;}
        public boolean hasExclusiveBrokerSubject(ProvisioningScope scope,String id,String providerId,String subject) {
            return id.equals(brokerLinkedUser(scope,providerId,subject));
        }
        public String brokerLinkedUser(ProvisioningScope scope,String providerId,String subject) {
            return users.entrySet().stream().filter(e->(providerId+":"+subject).equals(e.getValue().broker)).map(Map.Entry::getKey).findFirst().orElse(null);
        }
        public boolean teardownUserPresent(ProvisioningScope scope,String id,boolean owned,boolean checkGroups){
            var user=users.get(id);if(user==null)return false;
            if((!scope.realmWide()&&owned&&(!user.organizations.contains(scope.organizationId())||user.managed))||(checkGroups&&!user.groups.isEmpty()))
                throw new ProvisioningException("membership_conflict");
            return true;
        }
        public boolean teardownGroupPresent(ProvisioningScope scope,String id){return groupNames.containsKey(id);}
        public Set<String> groupMemberPage(ProvisioningScope scope,String id,int max){
            return groupMembers(scope,id).stream().limit(max).collect(java.util.stream.Collectors.toSet());
        }
        public void requireOwnedOrganizationGroup(ProvisioningScope scope,String groupId) {}
        public String createGroup(ProvisioningScope scope,String name){String id=UUID.randomUUID().toString();groupNames.put(id,name);return id;}
        public String groupName(ProvisioningScope scope,String id){return groupNames.get(id);}
        public void recreateGroup(ProvisioningScope scope,String id,String name){groupNames.put(id,name);}
        public void renameGroup(ProvisioningScope scope,String id,String name){groupNames.put(id,name);}
        public Set<String> groupMembers(ProvisioningScope scope,String id){Set<String> result=new HashSet<>();users.forEach((key,value)->{if(value.groups.contains(id))result.add(key);});return result;}
        public void joinGroup(ProvisioningScope scope,String userId,String groupId){users.get(userId).groups.add(groupId);}
        public void removeGroup(ProvisioningScope scope,String id){groupNames.remove(id);}
        public void rollbackOnly() {}
    }

    public static ProvisioningNativeAccess nativeFixture() {
        return new Native();
    }
}
