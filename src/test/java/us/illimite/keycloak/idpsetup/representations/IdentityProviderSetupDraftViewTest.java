package us.illimite.keycloak.idpsetup.representations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.HashMap;
import java.util.Map;

import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;

public class IdentityProviderSetupDraftViewTest {
    @Test public void samlBindingReadbackPreservesTheConfiguredNativeTransportWithoutSecrets() {
        var view=IdentityProviderSetupDraftView.from("saml","Example",Map.of("postBindingAuthnRequest","true", "signingCertificate","private-canary"),1,IdentityProviderSetupStatus.DRAFT_CREATED,SetupLinkPurpose.CREATE);
        assertEquals("true",view.getConfiguration().get("postBindingAuthnRequest"));
        assertFalse(view.getConfiguration().containsKey("signingCertificate"));
    }
    @Test
    public void readbackExposesUsefulFieldsAndOnlyCredentialPresence() throws Exception {
        var provider = new IdentityProviderModel();
        provider.setProviderId("oidc");
        provider.setAlias("hidden-alias");
        provider.setDisplayName("Work SSO");
        provider.setConfig(new HashMap<>(Map.of("issuer", "https://issuer.example", "clientId", "work",
                "clientSecret", "sensitive-value", "clientAuthMethod", "client_secret_basic",
                "kc.setup.link.id", "link-id")));
        var view = IdentityProviderSetupDraftView.from(provider.getProviderId(), provider.getDisplayName(), provider.getConfig(), 7, IdentityProviderSetupStatus.TEST_SUCCEEDED, SetupLinkPurpose.CREATE);
        assertEquals(7L, view.getDraftRevision());
        assertEquals("https://issuer.example", view.getConfiguration().get("issuer"));
        assertTrue(view.getCredentialPresent().get("clientSecret"));
        String json = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(view);
        assertFalse(json.contains("sensitive-value"));
        assertFalse(json.contains("hidden-alias"));
        assertFalse(json.contains("link-id"));
        assertFalse(json.contains("generation"));
        assertFalse(json.contains("digest"));
    }
}
