package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

/** The live configuration a create invitation writes when its hidden draft becomes a real connection. */
public class CreateActivationConfigurationTest {
    private static final String HIDE_WHEN_ORGANIZATION_UNKNOWN = "kc.org.broker.login.hide-when-org-unknown";

    private static Map<String, String> draft() {
        var config = new HashMap<String, String>();
        config.put("kc.setup.link.id", "link-1");
        config.put("kc.setup.selected.domain", "acme.example");
        config.put("kc.setup.saml.signing.required", "true");
        config.put("prompt", "login");
        config.put("idp.setup.networkGuard", "true");
        config.put("clientId", "customer-app");
        return config;
    }

    @Test
    public void organizationConnectionIsMarkedSetupEstablishedAndHiddenUntilItsOrganizationIsKnown() {
        var input = draft();
        var live = IdentityProviderSetupService.activatedConfiguration(input, "oidc", true);

        assertEquals("true", live.get("kc.setup.delegated-updates"));
        assertEquals("true", live.get(HIDE_WHEN_ORGANIZATION_UNKNOWN));
        assertEquals("true", live.get("idp.setup.networkGuard"));
        assertEquals("customer-app", live.get("clientId"));
        for (String draftOnly : new String[] {"kc.setup.link.id", "kc.setup.selected.domain",
                "kc.setup.saml.signing.required", "prompt"}) {
            assertFalse(draftOnly, live.containsKey(draftOnly));
        }
        assertEquals("the draft configuration is not mutated", draft(), input);
    }

    @Test
    public void realmConnectionKeepsNativeLoginVisibilityAndSamlPromptIsUntouched() {
        var input = draft();
        input.put("prompt", "consent");
        var live = IdentityProviderSetupService.activatedConfiguration(input, "saml", false);

        assertEquals("true", live.get("kc.setup.delegated-updates"));
        assertFalse(live.containsKey(HIDE_WHEN_ORGANIZATION_UNKNOWN));
        assertEquals("consent", live.get("prompt"));
    }
}
