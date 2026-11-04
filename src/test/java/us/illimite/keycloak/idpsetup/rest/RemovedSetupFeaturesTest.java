package us.illimite.keycloak.idpsetup.rest;

import static org.junit.Assert.*;
import java.util.Arrays;
import jakarta.ws.rs.Path;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.jpa.SetupLinkJpaEntityProvider;

/** The extension must not register DNS management authority or an unrelated native login theme. */
public class RemovedSetupFeaturesTest {
    @Test public void removedStaffPolicyInputCannotAcquireAuthority() throws Exception {
        var request = org.keycloak.util.JsonSerialization.readValue("{\"activationPolicy\":{}}",
                us.illimite.keycloak.idpsetup.representations.CreateIdentityProviderSetupLinkRequest.class);
        assertThrows(IllegalArgumentException.class, request::validateNoUnknownFields);
    }

    @Test public void ownerAndRecipientResourcesDoNotRegisterDomainRoutes() {
        for (Class<?> resource : new Class<?>[] {AdminSetupLinksResource.class, SetupAppResource.class}) {
            for (var method : resource.getMethods()) {
                var path = method.getAnnotation(Path.class);
                assertFalse(resource.getSimpleName() + ": " + method.getName(),
                        path != null && Arrays.asList(path.value().split("/")).contains("domains"));
            }
        }
    }

    @Test public void persistenceDoesNotExposeDomainOwnershipEntities() {
        assertFalse(new SetupLinkJpaEntityProvider().getEntities().stream()
                .anyMatch(entity -> entity.getSimpleName().equals("DomainOwnershipEntity")));
    }

    @Test public void providerDoesNotRegisterANativeLoginTheme() {
        assertNull(getClass().getClassLoader().getResource("META-INF/keycloak-themes.json"));
    }

    @Test public void retiredActivationRoutingInputsAreRejectedInsteadOfIgnored() {
        for (String input : new String[] {"{\"domain\":\"example.com\"}", "{\"hideWhenOrgUnknown\":true}"}) {
            assertThrows(java.io.IOException.class, () -> org.keycloak.util.JsonSerialization.readValue(input,
                    us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupActivationRequest.class));
        }
    }
}
