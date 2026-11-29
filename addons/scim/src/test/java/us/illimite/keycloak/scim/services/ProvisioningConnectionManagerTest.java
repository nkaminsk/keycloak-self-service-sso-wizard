package us.illimite.keycloak.scim.services;

import static org.junit.Assert.*;

import java.util.*;
import org.junit.Test;

import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningScopes;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.repositories.management.ManagementStore;

public class ProvisioningConnectionManagerTest {
    private final Memory rows = new Memory();
    private final ProvisioningConnectionManager manager = new ProvisioningConnectionManager(rows);
    private final ManagementScope recipient = ManagementScope.owner("realm","org",true);
    @Test public void disableIsVersionedAndBlocksActivationWithStaleRevision() {
        var created=manager.create(recipient,"org",null,false,true,false);
        assertEquals("ACTIVE",manager.activate(recipient,created.id(),0).state());
        var fenced=manager.disable(recipient,created.id(),1);
        assertEquals("DISABLING",fenced.state());
        assertEquals("DISABLED",manager.disable(recipient,created.id(),fenced.version()).state());
        assertFalse(rows.access);
        try {manager.activate(recipient,created.id(),0);fail("expected conflict");}
        catch(ManagementException expected){assertEquals("version_conflict",expected.code());}
    }
    @Test public void failedAccessRemovalKeepsTheFenceAndStaleRequestsDoNotRemoveAccess() {
        var created=manager.create(recipient,"org",null,false,true,false);manager.activate(recipient,created.id(),0);
        var fenced=manager.disable(recipient,created.id(),1);
        rows.conflict=true;
        assertThrows(ProvisioningException.class,()->manager.disable(recipient,created.id(),fenced.version()));
        assertEquals("DISABLING",rows.saved.state);assertTrue(rows.access);assertEquals(fenced.version(),rows.saved.version);
        assertThrows(ManagementException.class,()->manager.disable(recipient,created.id(),0));assertTrue(rows.access);
    }
    @Test public void ownerCreationPinsNativeProviderAndExplicitFeatures(){
        var owner=new ManagementScope("realm","org","provider");
        var created=manager.create(owner,"org",null,true,true,false);
        assertEquals("provider",created.targetProviderId());assertTrue(created.usersAllowed());assertFalse(created.groupsAllowed());assertTrue(created.externalIdIsBrokerSubject());
        assertEquals("DRAFT",created.state());assertEquals(64,rows.saved.clientBindingHash.length());
    }
    @Test public void oauthActivationValidatesThePinnedClientBeforeChangingState() {
        var created = manager.create(recipient, "org", "directory-client", false, true, false);
        assertEquals("invalid_client", assertThrows(ManagementException.class,
                () -> manager.activate(recipient, created.id(), created.version())).code());
        var denied = assertThrows(ManagementException.class,
                () -> manager.activate(recipient, created.id(), created.version(), client -> {
                    assertEquals("directory-client", client);
                    throw new ManagementException("invalid_client");
                }));
        assertEquals("invalid_client", denied.code());
        assertEquals("DRAFT", manager.get(recipient, created.id()).state());
        assertEquals("ACTIVE", manager.activate(recipient, created.id(), created.version(),
                client -> assertEquals("directory-client", client)).state());
    }
    @Test public void groupsRequireUsersWithoutPersistingAnUnusableConnection(){
        var error=assertThrows(ManagementException.class,()->manager.create(recipient,"org",null,false,false,true));
        assertEquals("users_required_for_groups",error.code());
        assertNull(rows.saved);
    }
    @Test public void chosenScopesAreStoredAndDecideWhatTheTokenMayDo(){
        var created=manager.create(recipient,"org",null,false,Set.of("get:users","post:users","get:groups"));
        assertEquals(List.of("get:groups","get:users","post:users"),created.scopes());
        assertTrue(created.usersAllowed());assertTrue(created.groupsAllowed());
        assertTrue(rows.saved.allows("POST","USER"));assertFalse(rows.saved.allows("DELETE","USER"));assertFalse(rows.saved.allows("POST","GROUP"));
        assertEquals("invalid_scopes",assertThrows(ManagementException.class,()->manager.create(recipient,"org",null,false,Set.of("get:users","admin:all"))).code());
        assertEquals("users_scope_required",assertThrows(ManagementException.class,()->manager.create(recipient,"org",null,false,Set.of("get:groups"))).code());
    }
    @Test public void wholeKindGrantsMeanEveryOperation(){
        manager.create(recipient,"org",null,false,true,false);
        assertEquals(ProvisioningScopes.DEFAULT,rows.saved.scopeSet());
    }
    @Test public void usersAndGroupsCreateAUsableDraft(){
        var created=manager.create(recipient,"org",null,false,true,true);
        assertTrue(created.usersAllowed());assertTrue(created.groupsAllowed());assertEquals("DRAFT",created.state());
    }
    @Test public void foreignOrganizationAndRealmAreRejected(){
        var owner=ManagementScope.owner("realm","org",true);
        assertEquals("invalid_request",assertThrows(ManagementException.class,()->manager.create(owner,"foreign",null,false,true,false)).code());
        var created=manager.create(owner,"org",null,false,true,false);
        assertEquals("not_found",assertThrows(ManagementException.class,()->manager.get(ManagementScope.owner("other","org",true),created.id())).code());
        assertEquals("not_found",assertThrows(ManagementException.class,()->manager.get(ManagementScope.owner("realm","foreign",true),created.id())).code());
    }
    private static final class Memory implements ManagementStore {
        ProvisioningConnectionEntity saved; boolean access=true,conflict;
        public boolean hasActiveResources(ProvisioningScope scope){return access;}
        public void advanceRevision(ProvisioningConnectionEntity row){row.version++;}
        public boolean deactivateAccess(ProvisioningScope scope) {if(conflict)throw new ProvisioningException("membership_conflict");access=false;return true;}
        public ProvisioningConnectionEntity find(ManagementScope scope,String id,boolean lock) {return saved!=null&&saved.id.equals(id)?saved:null;}
        public void admit(ManagementScope scope,int limit) {}
        public void lockProvider(String realmId, String providerId) {}
        public void lockProviderForActivation(ProvisioningScope scope) {}
        public void requireUnreservedProvider(String realmId, String providerId, String exceptConnection) {}
        public void retireCredentials(ProvisioningScope scope, long now) {}
        public void insert(ProvisioningConnectionEntity row) {saved=row;}
        public void flush() {if(saved!=null && !"DRAFT".equals(saved.state)) saved.version++;}
    }
}
