package us.illimite.keycloak.scim.rest;

import java.util.Set;
import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;
import us.illimite.keycloak.scim.management.*;
import static org.junit.Assert.*;

/** Realm-wide owner connections are always tied to an SSO connection outside every organization. */
public class RealmScopeOperationsTest {
    private static ProvisioningManagementOperations.CreateConnection request(String organizationId,String provider) {
        return new ProvisioningManagementOperations.CreateConnection(organizationId,null,provider,true,true,false);
    }
    @Test public void realmWideCreateNeedsAProviderAndNoOrganization() {
        var realm=ManagementScope.realmOwner("realm");
        assertEquals("invalid_request",assertThrows(ManagementException.class,()->ProvisioningManagementOperations.requestedOrganization(realm,request(null,null))).code());
        assertEquals("invalid_request",assertThrows(ManagementException.class,()->ProvisioningManagementOperations.requestedOrganization(realm,request("org","provider"))).code());
        assertNull("realm-wide connections have no organization",ProvisioningManagementOperations.requestedOrganization(realm,request(null,"provider")));
        var org=ManagementScope.owner("realm","org",true);
        assertEquals("org",ProvisioningManagementOperations.requestedOrganization(org,request("org",null)));
    }
    @Test public void providersMatchTheirScope() {
        var provider=new IdentityProviderModel();provider.setProviderId("oidc");provider.setEnabled(true);provider.setOrganizationIds(Set.of());
        var realm=ManagementScope.realmOwner("realm");var org=ManagementScope.owner("realm","org",true);
        assertTrue(ProvisioningManagementOperations.providerInScope(realm,provider));
        assertFalse(ProvisioningManagementOperations.providerInScope(org,provider));
        provider.setOrganizationIds(Set.of("org"));
        assertFalse(ProvisioningManagementOperations.providerInScope(realm,provider));
        assertTrue(ProvisioningManagementOperations.providerInScope(org,provider));
        provider.setOrganizationIds(Set.of("org","other"));
        assertFalse(ProvisioningManagementOperations.providerInScope(org,provider));
        provider.setOrganizationIds(Set.of());provider.setEnabled(false);
        assertFalse(ProvisioningManagementOperations.providerInScope(realm,provider));
    }
    /** Only finished OIDC or SAML connections can be pinned; social providers and wizard drafts cannot. */
    @Test public void onlyFinishedEnterpriseProvidersAreTargets() {
        var realm=ManagementScope.realmOwner("realm");
        for(String type:new String[]{"oidc","keycloak-oidc","saml"}){
            var provider=new IdentityProviderModel();provider.setProviderId(type);provider.setEnabled(true);provider.setOrganizationIds(Set.of());
            assertTrue(type,ProvisioningManagementOperations.providerInScope(realm,provider));
        }
        var social=new IdentityProviderModel();social.setProviderId("github");social.setEnabled(true);social.setOrganizationIds(Set.of());
        assertFalse(ProvisioningManagementOperations.providerInScope(realm,social));
        var draft=new IdentityProviderModel();draft.setProviderId("saml");draft.setEnabled(true);draft.setOrganizationIds(Set.of());
        draft.getConfig().put("kc.setup.link.id","link");
        assertFalse(ProvisioningManagementOperations.providerInScope(realm,draft));
    }
}
