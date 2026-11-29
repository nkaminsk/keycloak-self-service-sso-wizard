package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;
import java.lang.reflect.*;
import java.util.*;
import java.util.stream.Stream;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.models.jpa.entities.IdentityProviderEntity;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.services.connections.ConnectionAccessService;

/** Exercises all-scope authority before writes, native additive behavior and immutable update scope. */
public class MultiOrganizationSupportTest {
    private final Map<String, OrganizationModel> organizations = new HashMap<>();
    private final List<String> added = new ArrayList<>();
    private final IdentityProviderModel provider = new IdentityProviderModel();
    private final SetupLinkActor owner = new SetupLinkActor("owner", true, org -> true);
    private final SetupLinkActor onlyA = new SetupLinkActor("delegate", false, org -> org.getId().equals("a"));
    private final SetupLinkActor both = new SetupLinkActor("delegate", false, org -> Set.of("a", "b", "c").contains(org.getId()));
    private boolean rollbackOnly;
    private boolean foreignProvider;
    private String failureAt;
    private boolean returnFalse;
    private boolean organizationsEnabled = true;
    private final IdentityProviderSetupService service;
    private final ConnectionAccessService connections;

    public MultiOrganizationSupportTest() {
        provider.setInternalId("provider"); provider.setAlias("provider"); provider.setProviderId("oidc");
        provider.setEnabled(true); provider.setOrganizationIds(Set.of("a"));
        for (String id : List.of("a", "b", "c")) organizations.put(id, organization(id, true));
        var realm = proxy(RealmModel.class, (p,m,a) -> switch (m.getName()) {
            case "getId", "getName" -> "realm"; case "isOrganizationsEnabled" -> organizationsEnabled;
            default -> throw new AssertionError(m.getName());
        });
        var context = proxy(KeycloakContext.class, (p,m,a) -> realm);
        var query = proxy(TypedQuery.class, (p,m,a) -> m.getName().equals("getResultList") ? List.of() : p);
        var em = proxy(EntityManager.class, (p,m,a) -> switch (m.getName()) {
            case "find" -> {
                var row = new IdentityProviderEntity(); row.setInternalId((String)a[1]); row.setAlias("provider");
                row.setRealmId(foreignProvider ? "foreign" : "realm"); yield row;
            }
            case "refresh" -> null; case "createQuery" -> query;
            default -> throw new AssertionError("Unexpected persistence: " + m.getName());
        });
        var jpa = proxy(JpaConnectionProvider.class, (p,m,a) -> em);
        var storage = proxy(IdentityProviderStorageProvider.class, (p,m,a) -> switch (m.getName()) {
            case "getById" -> provider.getInternalId().equals(a[0]) ? provider : null;
            case "getMappersByAliasStream" -> Stream.empty();
            default -> throw new AssertionError("Must not replace a provider or its settings: " + m.getName());
        });
        var orgProvider = proxy(OrganizationProvider.class, (p,m,a) -> switch (m.getName()) {
            case "getById" -> {
                if ("foreign".equals(a[0])) throw new ModelException("Native realm mismatch");
                yield organizations.get(a[0]);
            }
            case "addIdentityProvider" -> {
                assertEquals("Use the native defaults overload", 2, a.length);
                String id = ((OrganizationModel)a[0]).getId();
                if (id.equals(failureAt)) {
                    if (returnFalse) yield false;
                    throw new ModelValidationException("Native association failure");
                }
                assertFalse("Existing associations must never be written", provider.getOrganizationIds().contains(id));
                added.add(id);
                Set<String> ids = new HashSet<>(provider.getOrganizationIds()); ids.add(id); provider.setOrganizationIds(ids);
                yield true;
            }
            default -> throw new AssertionError("Must not alter native membership settings: " + m.getName());
        });
        var tx = proxy(KeycloakTransactionManager.class, (p,m,a) -> {
            if (m.getName().equals("setRollbackOnly")) rollbackOnly = true;
            return null;
        });
        var session = proxy(KeycloakSession.class, (p,m,a) -> switch (m.getName()) {
            case "getContext" -> context; case "identityProviders" -> storage; case "getTransactionManager" -> tx;
            case "getProvider" -> a[0] == JpaConnectionProvider.class ? jpa
                    : a[0] == OrganizationProvider.class ? orgProvider : a[0] == IdentityProviderStorageProvider.class ? storage : null;
            default -> throw new AssertionError(m.getName());
        });
        var policy = new DeploymentPolicy(true);
        service = new IdentityProviderSetupService(session, policy);
        connections = new ConnectionAccessService(session, policy);
    }

    @Test public void createFreezesEverySelectedOrganizationAndLegacyInputStillWorks() {
        var link = configure(create(List.of("b", "a")), both);
        assertEquals(Set.of("a", "b"), link.getOrganizationIds()); assertTrue(link.isShared());
        assertNull(link.getOrganizationId()); assertTrue(link.getAllowedDomains().isEmpty());
        var request = new CreateIdentityProviderSetupLinkRequest(); request.setOrganizationId("a");
        var legacy = configure(request, onlyA);
        assertEquals(Set.of("a"), legacy.getOrganizationIds()); assertEquals("a", legacy.getOrganizationId());
    }

    @Test public void createRejectsMissingForeignDisabledOrUnauthorizedSecondOrganizationBeforeAnyWrite() {
        for (String id : List.of("missing", "foreign"))
            assertThrows(IdentityProviderSetupException.class, () -> service.createSetupLink(create(List.of("a", id)), owner));
        organizations.put("b", organization("b", false));
        assertThrows(IdentityProviderSetupException.class, () -> service.createSetupLink(create(List.of("a", "b")), owner));
        organizations.put("b", organization("b", true));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.createSetupLink(create(List.of("a", "b")), onlyA));
        assertTrue(added.isEmpty());
    }

    @Test public void sharedCreateRejectsDomainOverridesAndStaffActivation() {
        var request = create(List.of("a", "b")); request.captureUnknown("allowedDomains", List.of("example.com"));
        assertEquals("bad_request", assertThrows(IdentityProviderSetupException.class,
                () -> service.createSetupLink(request, owner)).getError());
        var staffRequest = create(List.of("a", "b")); staffRequest.captureUnknown("activationPolicy", Map.of());
        assertEquals("bad_request", assertThrows(IdentityProviderSetupException.class,
                () -> service.createSetupLink(staffRequest, owner)).getError());
    }

    @Test public void createRejectsAmbiguousDuplicateEmptyAndOversizedSelections() {
        var ambiguous = create(List.of("a")); ambiguous.setOrganizationId("a");
        assertThrows(IdentityProviderSetupException.class, () -> service.createSetupLink(ambiguous, owner));
        for (List<String> ids : List.of(List.<String>of(), List.of("a", "a"), List.of(" "),
                java.util.stream.IntStream.range(0,51).mapToObj(i -> "org-" + i).toList()))
            assertThrows(IdentityProviderSetupException.class, () -> service.createSetupLink(create(ids), owner));
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.createSetupLink(new CreateIdentityProviderSetupLinkRequest(), onlyA));
    }

    @Test public void additionsAuthorizeCurrentAndAddedOrganizationsBeforeWriting() {
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.addConnectionOrganizations("provider", List.of("b"), onlyA));
        provider.setOrganizationIds(Set.of("a", "b"));
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.addConnectionOrganizations("provider", List.of("a"), onlyA));
        assertTrue(added.isEmpty());
    }

    @Test public void additiveSelectionChecksTheCombinedDistinctSetUnderLock() {
        var current = new HashSet<String>();
        for (int i = 1; i <= 51; i++) {
            String id = "org-" + i;
            organizations.put(id, organization(id, true));
            if (i < 50) current.add(id);
        }
        provider.setOrganizationIds(current);
        assertEquals(50, service.addConnectionOrganizations("provider", List.of("org-50"), owner).organizationIds().size());
        assertEquals(50, service.addConnectionOrganizations("provider", List.of("org-50"), owner).organizationIds().size());
        assertThrows(IdentityProviderSetupException.class, () -> service.addConnectionOrganizations("provider", List.of("org-51"), owner));
        assertEquals(List.of("org-50"), added);
    }

    @Test public void additionsAreIdempotentAndPreserveExistingNativeSettings() {
        provider.getConfig().put("existing-routing-setting", "unchanged");
        // Organization issuers may extend only connections a setup link established.
        provider.getConfig().put(IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY, "true");
        var result = service.addConnectionOrganizations("provider", List.of("a", "b", "c"), both);
        assertEquals(List.of("b", "c"), added);
        assertEquals(List.of("a", "b", "c"), result.organizationIds());
        assertTrue(result.updateAllowed()); assertTrue(result.linkOrganizationsAllowed());
        service.addConnectionOrganizations("provider", List.of("b", "c"), both);
        assertEquals(List.of("b", "c"), added);
        assertEquals("unchanged", provider.getConfig().get("existing-routing-setting"));
    }

    @Test public void unassociatedConnectionRequiresOwnerBeforeAnyAddition() {
        provider.setOrganizationIds(Set.of());
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.addConnectionOrganizations("provider", List.of("a", "b"), both));
        assertTrue(added.isEmpty());
        assertEquals(List.of("a", "b"), service.addConnectionOrganizations("provider", List.of("a", "b"), owner).organizationIds());
    }

    @Test public void missingForeignDisabledOrDraftInputsCannotPartiallyAssociate() {
        for (String id : List.of("missing", "foreign"))
            assertThrows(IdentityProviderSetupException.class,
                    () -> service.addConnectionOrganizations("provider", List.of("b", id), owner));
        organizations.put("c", organization("c", false));
        assertThrows(IdentityProviderSetupException.class, () -> service.addConnectionOrganizations("provider", List.of("b", "c"), owner));
        provider.setEnabled(false);
        assertThrows(IdentityProviderSetupException.class, () -> service.addConnectionOrganizations("provider", List.of("b"), owner));
        provider.setEnabled(true); provider.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY, "draft");
        assertThrows(IdentityProviderSetupException.class, () -> service.addConnectionOrganizations("provider", List.of("b"), owner));
        provider.getConfig().clear(); foreignProvider = true;
        assertThrows(IdentityProviderSetupException.class, () -> service.addConnectionOrganizations("provider", List.of("b"), owner));
        assertTrue(added.isEmpty());
    }

    @Test public void nativeFailureAfterFirstAdditionMarksWholeTransactionForRollback() {
        failureAt = "c";
        assertThrows(IdentityProviderSetupException.class, () -> service.addConnectionOrganizations("provider", List.of("b", "c"), owner));
        assertEquals(List.of("b"), added); assertTrue(rollbackOnly);
    }

    @Test public void nativeFalseAfterFirstAdditionAlsoMarksWholeTransactionForRollback() {
        failureAt = "c"; returnFalse = true;
        assertThrows(IdentityProviderSetupException.class, () -> service.addConnectionOrganizations("provider", List.of("b", "c"), owner));
        assertEquals(List.of("b"), added); assertTrue(rollbackOnly);
    }

    @Test public void revalidationFailsWhenAnyFrozenOrganizationDisappearsOrIsDisabled() {
        var link = configure(create(List.of("a", "b")), owner);
        organizations.remove("b");
        assertThrows(IdentityProviderSetupException.class, () -> connections.requireOrganizations(link.getOrganizationIds()));
        organizations.put("b", organization("b", false));
        assertThrows(IdentityProviderSetupException.class, () -> connections.requireOrganizations(link.getOrganizationIds()));
    }

    @Test public void sharedUpdateSnapshotRejectsAssociationAdditionsAndRemovals() {
        provider.setOrganizationIds(Set.of("a", "b"));
        var link = new IdentityProviderSetupLink(); link.setPurpose(SetupLinkPurpose.ROTATE_CREDENTIALS);
        link.setTargetProviderInternalId("provider"); link.setOrganizationIds(Set.of("a", "b"));
        link.setTargetProviderFingerprint((String)invoke("targetFingerprint", new Class<?>[]{IdentityProviderModel.class}, provider));
        assertSame(provider, invoke("requireTargetProvider", new Class<?>[]{IdentityProviderSetupLink.class}, link));
        provider.setOrganizationIds(Set.of("a"));
        assertThrows(IdentityProviderSetupException.class, () -> invoke("requireTargetProvider", new Class<?>[]{IdentityProviderSetupLink.class}, link));
        provider.setOrganizationIds(Set.of("a", "b", "c"));
        assertThrows(IdentityProviderSetupException.class, () -> invoke("requireTargetProvider", new Class<?>[]{IdentityProviderSetupLink.class}, link));
    }

    private IdentityProviderSetupLink configure(CreateIdentityProviderSetupLinkRequest request, SetupLinkActor actor) {
        var link = new IdentityProviderSetupLink();
        invoke("configureCreateLink", new Class<?>[]{CreateIdentityProviderSetupLinkRequest.class, IdentityProviderSetupLink.class, SetupLinkActor.class}, request, link, actor);
        return link;
    }
    private Object invoke(String name, Class<?>[] types, Object... args) {
        try { var method = IdentityProviderSetupService.class.getDeclaredMethod(name, types); method.setAccessible(true); return method.invoke(service,args); }
        catch (InvocationTargetException e) { if (e.getCause() instanceof RuntimeException runtime) throw runtime; throw new AssertionError(e.getCause()); }
        catch (ReflectiveOperationException e) { throw new AssertionError(e); }
    }
    private static CreateIdentityProviderSetupLinkRequest create(List<String> ids) {
        var request = new CreateIdentityProviderSetupLinkRequest(); request.setOrganizationIds(ids); return request;
    }
    private OrganizationModel organization(String id, boolean enabled) {
        return proxy(OrganizationModel.class, (p,m,a) -> switch (m.getName()) {
            case "getId", "getName", "getAlias" -> id; case "isEnabled" -> enabled;
            case "getDomains" -> Stream.of(new OrganizationDomainModel(id + ".example.com")); case "getIdentityProviders" -> Stream.of(provider);
            default -> throw new AssertionError(m.getName());
        });
    }
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
