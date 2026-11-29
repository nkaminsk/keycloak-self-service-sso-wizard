package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;

import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.models.RealmModel;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class AdminDiscoveryTest {
    @Test
    public void eligibleTargetsArePaginatedAfterFilteringForBothScopes() {
        for (String scope : new String[] { null, "org" }) {
        List<IdentityProviderModel> providers = new ArrayList<>();
        for (int i = 0; i < 110; i++) {
            IdentityProviderModel excluded = provider("excluded-" + i, "excluded", "oidc");
            if (i % 3 == 0) excluded.setProviderId("github");
            else if (i % 3 == 1) excluded.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY, "draft");
            else excluded.setOrganizationIds(Set.of("org", "other"));
            providers.add(excluded);
        }
        IntStream.range(0, 205).mapToObj(i -> {
            var target = provider(String.format("id-%03d", i), String.format("target-%03d", i), "oidc");
            target.setOrganizationIds(scope == null ? Set.of() : Set.of(scope));
            return target;
        }).forEach(providers::add);
        var foreign = provider("foreign", "aaa-foreign", "oidc");
        foreign.setOrganizationIds(Set.of("other"));
        providers.add(foreign);
        var service = service(providers, List.of(organization("org")));
        var actor = new SetupLinkActor("admin", true, ignored -> true);
            var first = service.listTargets(actor, scope, 0, 100);
            var second = service.listTargets(actor, scope, 100, 100);
            var third = service.listTargets(actor, scope, 200, 100);
            assertEquals(100, first.size());
            assertEquals("id-000", first.get(0).id());
            assertEquals("id-099", first.get(99).id());
            assertEquals(100, second.size());
            assertEquals("id-100", second.get(0).id());
            assertEquals(5, third.size());
            assertEquals("id-204", third.get(4).id());
            assertEquals(second, service.listTargets(actor, scope, "target-", 0, 100, first.get(99).id()));
            assertEquals(List.of(third.get(4)), service.listTargets(actor, scope, "TARGET-204", 0, 20, null));
        }
    }

    @Test
    public void disabledOrganizationFeatureDoesNotExposeStoredOrganizations() {
        var service = service(List.of(), List.of(organization("stored")), false);
        assertTrue(service.listOrganizations(new SetupLinkActor("owner", true, ignored -> true), 0, 100).isEmpty());
    }

    @Test
    public void organizationDelegationNeverGrantsRealmTargetDiscovery() {
        var service = service(List.of(provider("realm-idp", "realm-idp", "oidc")), List.of(organization("org")));
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.listTargets(new SetupLinkActor("delegate", false, ignored -> true), null, 0, 100));
    }

    @Test
    public void aliasTiesHaveADeterministicIdOrderAcrossPages() {
        var providers = new ArrayList<>(List.of(provider("b", "same", "oidc"), provider("a", "same", "saml")));
        var actor = new SetupLinkActor("admin", true, ignored -> true);
        var service = service(providers, List.of());
        assertEquals("a", service.listTargets(actor, null, 0, 1).get(0).id());
        Collections.reverse(providers);
        assertEquals("b", service.listTargets(actor, null, 1, 1).get(0).id());
    }

    @Test
    public void organizationPaginationIncludesAllAuthorizedOrganizationsAndExcludesOthers() {
        List<OrganizationModel> organizations = new ArrayList<>();
        IntStream.range(0, 205).mapToObj(i -> organization(String.format("org-%03d", i))).forEach(organizations::add);
        organizations.add(organization("hidden"));
        var actor = new SetupLinkActor("delegate", false, org -> !org.getId().equals("hidden"));
        var service = service(List.of(), organizations);
        assertEquals(100, service.listOrganizations(actor, 0, 100).size());
        assertEquals("org-100", service.listOrganizations(actor, 100, 100).get(0).id());
        assertEquals(5, service.listOrganizations(actor, 200, 100).size());
        assertEquals("org-204", service.listOrganizations(actor, 200, 100).get(4).id());
        assertTrue(service.listOrganizations(actor, 300, 100).isEmpty());
        assertEquals("org-100", service.listOrganizations(actor, null, 0, 20, "org-099").get(0).id());
        assertTrue(service.listOrganizations(actor, null, 0, 0, null).isEmpty());
    }

    private final java.util.List<us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture> databases = new ArrayList<>();
    @org.junit.After public void closeDatabases() { databases.forEach(us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture::close); }

    private static IdentityProviderModel provider(String id, String alias, String type) {
        var model = new IdentityProviderModel();
        model.setInternalId(id);
        model.setAlias(alias);
        model.setProviderId(type);
        model.setOrganizationIds(Set.of());
        return model;
    }

    private static OrganizationModel organization(String id) {
        return proxy(OrganizationModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId", "getName", "getAlias" -> id;
            case "getDomains" -> java.util.stream.Stream.empty();
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }

    private IdentityProviderSetupService service(List<IdentityProviderModel> providers, List<OrganizationModel> organizations) {
        return service(providers, organizations, true);
    }
    private IdentityProviderSetupService service(List<IdentityProviderModel> providers, List<OrganizationModel> organizations, boolean enabled) {
        var database = new us.illimite.keycloak.idpsetup.repositories.workspace.NativeCatalogueFixture(providers, organizations);
        databases.add(database);
        var jpa = proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class, (p,m,a) -> database.em());
        var storage = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> {
            if (m.getName().equals("getById")) return providers.stream().filter(idp -> idp.getInternalId().equals(a[0])).findFirst().orElse(null);
            if (m.getName().equals("getAllStream") || m.getName().equals("getByOrganization")) {
                int offset = a[1] == null ? 0 : (Integer) a[1];
                int max = a[2] == null ? Integer.MAX_VALUE : (Integer) a[2];
                return providers.stream().filter(idp -> !m.getName().equals("getByOrganization") || idp.getOrganizationIds().contains(a[0])).skip(offset).limit(max);
            }
            throw new UnsupportedOperationException(m.getName());
        });
        var orgProvider = proxy(OrganizationProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getAllStream" -> organizations.stream();
            case "getById" -> organizations.stream().filter(org -> org.getId().equals(a[0])).findFirst().orElse(null);
            case "isEnabled" -> enabled;
            default -> throw new UnsupportedOperationException(m.getName());
        });
        var realm = proxy(RealmModel.class, (p, m, a) -> m.getName().equals("isOrganizationsEnabled") ? enabled : m.getName().equals("isAdminPermissionsEnabled") ? false : "realm");
        var context = proxy(KeycloakContext.class, (p, m, a) -> realm);
        var session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "identityProviders" -> storage;
            case "getProvider" -> a[0] == OrganizationProvider.class ? orgProvider : a[0] == org.keycloak.connections.jpa.JpaConnectionProvider.class ? jpa : null;
            default -> throw new UnsupportedOperationException(m.getName());
        });
        return new IdentityProviderSetupService(session, new DeploymentPolicy(false));
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
