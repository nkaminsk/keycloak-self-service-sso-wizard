package us.illimite.keycloak.idpsetup.services.profiles;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.repositories.profiles.SetupProfileStore;
import us.illimite.keycloak.idpsetup.security.CompletionUrlPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class RealmMappingSettingsTest {
    private final SetupLinkActor owner = new SetupLinkActor("owner", true, org -> false);

    @Test public void settingsApproveExistingFieldsAndOlderWritesPreserveApproval() throws Exception {
        var attributes = new HashMap<String,String>(); var service = service(attributes, false);
        assertEquals(Set.of("department", "employeeId"), service.settings(owner).availableMappingFields());
        service.setSettings(owner, Set.of(), null, null, false, null, false, null, Set.of("employeeId"));
        assertEquals(Set.of("employeeId"), service.settings(owner).approvedMappingFields());
        service.setSettings(owner, Set.of(), null, null, false, null, false, null);
        assertEquals(Set.of("employeeId"), service.settings(owner).approvedMappingFields());
        var before = new HashMap<>(attributes);
        assertThrows(IllegalArgumentException.class, () -> service.setSettings(owner, Set.of("https://new.example"), null, null, false, null, false, null, Set.of("missing")));
        assertEquals(before, attributes);
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.setSettings(new SetupLinkActor("delegate", false, org -> true), Set.of(), null, null, false, null, false, null, Set.of("department")));
    }

    @Test public void authorityIsFrozenAndDoesNotLeakAcrossRealms() throws Exception {
        var a = service(new HashMap<>(), false); var b = service(new HashMap<>(), false);
        a.setSettings(owner, Set.of(), null, null, false, null, false, null, Set.of("employeeId"));
        var frozen = a.resolve(owner, null, null, null, null, null, null).policy();
        assertEquals("employeeId", frozen.additionalMappings().get(0).target());
        assertTrue(b.resolve(owner, null, null, null, null, null, null).policy().additionalMappings().isEmpty());
        a.setSettings(owner, Set.of(), null, null, false, null, false, null, Set.of("department"));
        assertEquals("employeeId", frozen.additionalMappings().get(0).target());
        a.validateSnapshot(frozen, false);
        assertEquals("department", a.resolve(owner, null, null, null, null, null, null).policy().additionalMappings().get(0).target());
    }

    @Test public void instanceSettingsCannotConfigureRealmFields() throws Exception {
        var service = service(new HashMap<>(), true);
        assertNull(service.settings(owner).approvedMappingFields());
        assertNull(service.settings(owner).availableMappingFields());
        var json = org.keycloak.util.JsonSerialization.mapper.valueToTree(service.settings(owner));
        assertFalse(json.has("approvedMappingFields")); assertFalse(json.has("availableMappingFields"));
        assertThrows(IllegalArgumentException.class, () -> service.setSettings(owner, Set.of(), null, null, false, null, false, null, Set.of("employeeId")));
        assertThrows(IllegalArgumentException.class, () -> service.setMappingFields(owner, Set.of("employeeId")));
    }

    private static SetupProfileService service(Map<String,String> attributes, boolean instance) throws Exception {
        var store = InstanceProfileSettingsTest.proxy(SetupProfileStore.class, (p,m,a) -> { throw new AssertionError("Unexpected persistence call " + m.getName()); });
        var service = new SetupProfileService("a", store, () -> Set.of("email", "employeeId", "department", "roles"),
                () -> new CompletionUrlPolicy(Set.of(), false), id -> null, () -> null, () -> 1000L);
        var realm = SetupProfileService.class.getDeclaredField("realm"); realm.setAccessible(true); realm.set(service, InstanceProfileSettingsTest.realm("a", attributes));
        var scope = SetupProfileService.class.getDeclaredField("instanceManagement"); scope.setAccessible(true); scope.set(service, instance);
        var admin = SetupProfileService.class.getDeclaredField("instanceAdmin"); admin.setAccessible(true); admin.set(service, (java.util.function.BooleanSupplier) () -> true);
        if (instance) {
            var registry = SetupProfileService.class.getDeclaredField("instanceRegistry"); registry.setAccessible(true);
            registry.set(service, (java.util.function.Supplier<org.keycloak.models.RealmModel>) () -> InstanceProfileSettingsTest.realm("a", attributes));
        }
        return service;
    }
}
