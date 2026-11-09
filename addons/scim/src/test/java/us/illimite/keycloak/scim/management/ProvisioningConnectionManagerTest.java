package us.illimite.keycloak.scim.management;

import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;
import us.illimite.keycloak.scim.provisioning.*;

public class ProvisioningConnectionManagerTest {
    private final Memory rows = new Memory();
    private final ProvisioningConnectionManager manager = new ProvisioningConnectionManager(rows);
    private final ManagementScope recipient = ManagementScope.owner("realm","org",true);
    @Test public void disableIsVersionedAndBlocksActivationWithStaleRevision() {
        var created=manager.create(recipient,"org",null,false,true,false);
        assertEquals("ACTIVE",manager.activate(recipient,created.id(),0).state());
        assertEquals("DISABLED",manager.disable(recipient,created.id(),1).state());
        assertFalse(rows.access);
        try {manager.activate(recipient,created.id(),0);fail("expected conflict");}
        catch(ManagementException expected){assertEquals("version_conflict",expected.code());}
    }
    @Test public void failedAccessRemovalLeavesConnectionActiveAndStaleRequestsDoNotRemoveAccess() {
        var created=manager.create(recipient,"org",null,false,true,false);manager.activate(recipient,created.id(),0);
        rows.conflict=true;
        assertThrows(ProvisioningException.class,()->manager.disable(recipient,created.id(),1));
        assertEquals("ACTIVE",rows.saved.state);assertTrue(rows.access);assertEquals(1,rows.saved.version);
        assertThrows(ManagementException.class,()->manager.disable(recipient,created.id(),0));assertTrue(rows.access);
    }
    @Test public void ownerCreationPinsNativeProviderAndExplicitFeatures(){
        var owner=new ManagementScope("realm","org","provider");
        var created=manager.create(owner,"org",null,true,true,false);
        assertEquals("provider",created.targetProviderId());assertTrue(created.usersAllowed());assertFalse(created.groupsAllowed());assertTrue(created.externalIdIsBrokerSubject());
        assertEquals("DRAFT",created.state());assertEquals(64,rows.saved.clientBindingHash.length());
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
    private static final class Memory implements ProvisioningConnectionManager.Store {
        ProvisioningConnectionEntity saved; boolean access=true,conflict;
        public void deactivateAccess(ProvisioningScope scope) {if(conflict)throw new ProvisioningException("membership_conflict");access=false;}
        public ProvisioningConnectionEntity find(ManagementScope scope,String id,boolean lock) {return saved!=null&&saved.id.equals(id)?saved:null;}
        public void admit(ManagementScope scope,int limit) {}
        public void insert(ProvisioningConnectionEntity row) {saved=row;}
        public void flush() {if(saved!=null && !"DRAFT".equals(saved.state)) saved.version++;}
    }
}
