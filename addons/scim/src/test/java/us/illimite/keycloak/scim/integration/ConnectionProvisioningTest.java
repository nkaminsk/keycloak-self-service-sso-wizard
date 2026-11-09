package us.illimite.keycloak.scim.integration;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;

import java.util.Set;
import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;
import us.illimite.keycloak.scim.provisioning.ProvisioningException;

public class ConnectionProvisioningTest {
    @Test public void expiryAcceptsOneThroughThreeHundredSixtySixDays() {
        assertEquals(1_000L + 86_400L, ConnectionProvisioning.expiresAt(1_000L, 1));
        assertEquals(1_000L + 366L * 86_400L, ConnectionProvisioning.expiresAt(1_000L, 366));
    }

    @Test public void expiryRejectsOutOfRangeLifetimes() {
        for (int days : new int[] {0, 367, -1})
            assertEquals("invalid_expiry",
                    assertThrows(ProvisioningException.class, () -> ConnectionProvisioning.expiresAt(1_000L, days)).getMessage());
    }

    @Test public void issuedNeverPrintsItsToken() {
        var issued = new ConnectionProvisioning.Issued("c1", "https://sso.example/scim/v2", "p1.secret-value", 5L);
        assertFalse(issued.toString().contains("p1.secret-value"));
    }

    @Test public void provisionRejectsSharedOrForeignOrDisabledProvidersBeforeTouchingStorage() {
        var facade = new ConnectionProvisioning(null);
        var shared = provider(true, Set.of("org-a", "org-b"));
        var foreign = provider(true, Set.of("org-b"));
        var disabled = provider(false, Set.of("org-a"));
        for (var candidate : new IdentityProviderModel[] {shared, foreign, disabled, null})
            assertEquals("invalid_provider", assertThrows(ProvisioningException.class,
                    () -> facade.provision("org-a", candidate, us.illimite.keycloak.scim.provisioning.ProvisioningScopes.DEFAULT, 365)).getMessage());
    }

    @Test public void realmWideProvisionNeedsAProviderOutsideEveryOrganization() {
        var facade = new ConnectionProvisioning(null);
        for (var candidate : new IdentityProviderModel[] {provider(true, Set.of("org-a")), provider(false, Set.of()), null})
            assertEquals("invalid_provider", assertThrows(ProvisioningException.class,
                    () -> facade.provision(null, candidate, us.illimite.keycloak.scim.provisioning.ProvisioningScopes.DEFAULT, 365)).getMessage());
    }

    private static IdentityProviderModel provider(boolean enabled, Set<String> organizations) {
        var provider = new IdentityProviderModel();
        provider.setInternalId("idp-1");
        provider.setEnabled(enabled);
        provider.setOrganizationIds(organizations);
        return provider;
    }
}
