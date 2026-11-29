package us.illimite.keycloak.scim.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Proxy;
import java.util.Map;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.models.KeycloakSessionFactory;
import org.junit.Test;

import us.illimite.keycloak.scim.providers.adminresource.ScimAdminResourceProvider;
import us.illimite.keycloak.scim.providers.events.ScimMaintenanceFactory;
import us.illimite.keycloak.scim.providers.jpa.ScimJpaEntityProviderFactory;
import us.illimite.keycloak.scim.providers.realmresource.ScimRealmResourceProvider;

public class ProvisioningFeatureTest {
    @Test public void offWhenUnset() {
        assertFalse(ProvisioningFeature.enabled(Map.of()));
    }

    @Test public void onOnlyForTrueIgnoringCase() {
        assertTrue(ProvisioningFeature.enabled(Map.of(ProvisioningFeature.ENV, "true")));
        assertTrue(ProvisioningFeature.enabled(Map.of(ProvisioningFeature.ENV, "TRUE")));
        for (String value : new String[] {"yes", "1", "", "false"})
            assertFalse(value, ProvisioningFeature.enabled(Map.of(ProvisioningFeature.ENV, value)));
    }

    /** Keycloak evaluates isSupported only during kc.sh build, so the core also needs the add-on to be built in. */
    @Test public void availableNeedsTheRuntimeFlagAndTheBuiltInAddOn() {
        var on = Map.of(ProvisioningFeature.ENV, "true");
        assertTrue(ProvisioningFeature.available(on, factory(true)));
        assertFalse("flag set only at runtime on an image built without it", ProvisioningFeature.available(on, factory(false)));
        assertFalse("built in but turned off at runtime", ProvisioningFeature.available(Map.of(), factory(true)));
        assertFalse(ProvisioningFeature.available(on, null));
    }

    @Test public void builtInRoutesAnswerOnlyWhileTurnedOnAtRuntime() {
        assertNull(new ScimRealmResourceProvider(() -> false).create(null).getResource());
        assertNotNull(new ScimRealmResourceProvider(() -> true).create(null).getResource());
        assertNull(new ScimAdminResourceProvider(() -> false).getResource(null, null, null, null));
        assertNotNull(new ScimAdminResourceProvider(() -> true).getResource(null, null, null, null));
    }

    private static KeycloakSessionFactory factory(boolean installed) {
        return (KeycloakSessionFactory) Proxy.newProxyInstance(KeycloakSessionFactory.class.getClassLoader(),
                new Class<?>[] {KeycloakSessionFactory.class}, (proxy, method, args) -> {
                    if (!method.getName().equals("getProviderFactory")) throw new AssertionError(method.getName());
                    return installed && args[0] == EventListenerProvider.class && ScimMaintenanceFactory.ID.equals(args[1])
                            ? new ScimMaintenanceFactory() : null;
                });
    }

    @Test public void everyAddOnFactoryFollowsTheFlag() {
        boolean expected = ProvisioningFeature.enabled();
        assertEquals(expected, new ScimJpaEntityProviderFactory().isSupported(null));
        assertEquals(expected, new ScimMaintenanceFactory().isSupported(null));
        assertEquals(expected, new ScimRealmResourceProvider().isSupported(null));
        assertEquals(expected, new ScimAdminResourceProvider().isSupported(null));
    }
}
