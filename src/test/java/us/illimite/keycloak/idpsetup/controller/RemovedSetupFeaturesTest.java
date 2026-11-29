package us.illimite.keycloak.idpsetup.controller;

import static org.junit.Assert.*;
import org.junit.Test;

/** The extension must not register DNS management authority or an unrelated native login theme. */
public class RemovedSetupFeaturesTest {
    @Test public void removedStaffPolicyInputCannotAcquireAuthority() throws Exception {
        var request = org.keycloak.util.JsonSerialization.readValue("{\"activationPolicy\":{}}",
                us.illimite.keycloak.idpsetup.representations.CreateIdentityProviderSetupLinkRequest.class);
        assertThrows(IllegalArgumentException.class, request::validateNoUnknownFields);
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
