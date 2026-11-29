package us.illimite.keycloak.scim.repositories.management;

import static org.junit.Assert.*;
import java.util.List;
import java.util.Set;
import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.OrganizationModel;

import us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture;
import us.illimite.keycloak.scim.security.ProviderScope;

public class ScimOwnerCatalogueTest {
    @Test public void filtersNativeEligibilityAndScopeBeforePaging() {
        var draft = idp("draft", "oidc", Set.of("a"));
        draft.getConfig().put(ProviderScope.SETUP_DRAFT_KEY,"");
        var disabled = idp("disabled","oidc",Set.of("a")); disabled.setEnabled(false);
        var providers = List.of(draft, disabled, idp("alpha","saml",Set.of("a")), idp("zulu","keycloak-oidc",Set.of("a")),
                idp("shared","saml",Set.of("a","b")), idp("social","github",Set.of("a")), idp("realm","oidc",Set.of()));
        try (var fixture = new NativeCatalogueFixture(providers,List.of(org("a"),org("b"),org("c")))) {
            fixture.em().createQuery("update OrganizationEntity o set o.enabled=false where o.id='a'").executeUpdate();
            var catalogue = new ScimOwnerCatalogue(fixture.em(),"realm");
            assertEquals("c", catalogue.organizations(null,1,1).get(0).id());
            assertTrue(catalogue.organizations("%",0,20).isEmpty());
            assertEquals("zulu", catalogue.providers("a",null,1,1).get(0).id());
            assertEquals("zulu", catalogue.providers("a","ZUL",0,1).get(0).id());
            assertEquals("realm", catalogue.providers(null,null,0,1).get(0).id());
            assertTrue(new ScimOwnerCatalogue(fixture.em(),"foreign").providers(null,null,0,20).isEmpty());
        }
    }
    private static IdentityProviderModel idp(String id,String type,Set<String> orgs) {
        var row = new IdentityProviderModel();
        row.setInternalId(id); row.setAlias(id); row.setProviderId(type); row.setEnabled(true); row.setOrganizationIds(orgs);
        return row;
    }
    private static OrganizationModel org(String id) {
        return (OrganizationModel) java.lang.reflect.Proxy.newProxyInstance(OrganizationModel.class.getClassLoader(),
                new Class<?>[]{OrganizationModel.class}, (p,m,a) -> id);
    }
}
