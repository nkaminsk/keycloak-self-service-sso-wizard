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
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderConnectionSummary;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.db.TargetUpdateGuardEntity;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.services.connections.ConnectionAccessService;

/**
 * Update invitations replace a live connection's trust material, so they require the same native authority as
 * editing that identity provider, unless the connection was itself established through a setup link.
 */
public class DelegatedUpdateAuthorityTest {
    /** manage-idp-setup-links plus organization management (e.g. manage-organizations), but no native IdP authority. */
    private final SetupLinkActor organizationIssuer = new SetupLinkActor("issuer", false, false, org -> true);
    private final SetupLinkActor identityProviderAdministrator = new SetupLinkActor("idp-admin", false, true, org -> true);

    private final IdentityProviderModel target = new IdentityProviderModel();
    private final List<String> associationWrites = new ArrayList<>();
    private final IdentityProviderSetupService service;
    private final ConnectionAccessService connections;

    public DelegatedUpdateAuthorityTest() {
        target.setInternalId("corp-saml-id"); target.setAlias("corp-saml"); target.setProviderId("saml");
        target.setEnabled(true); target.setOrganizationIds(Set.of("a"));
        target.setConfig(new HashMap<>(Map.of("idpEntityId", "https://idp.corp.example/saml",
                "singleSignOnServiceUrl", "https://idp.corp.example/sso", "validateSignature", "true")));
        var session = session();
        var policy = new DeploymentPolicy(true);
        service = new IdentityProviderSetupService(session, policy);
        connections = new ConnectionAccessService(session, policy);
    }

    @Test
    public void organizationIssuerCannotIssueUpdateForNativelyAdministeredConnection() {
        for (SetupLinkPurpose purpose : List.of(SetupLinkPurpose.ROTATE_CREDENTIALS, SetupLinkPurpose.MAINTAIN)) {
            assertThrows(purpose.name(), SetupLinkActor.AccessDeniedException.class,
                    () -> configureUpdate(purpose, organizationIssuer));
        }
    }

    @Test
    public void organizationIssuerMayUpdateConnectionEstablishedThroughSetupLink() {
        target.getConfig().put(IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY, "true");
        var link = configureUpdate(SetupLinkPurpose.ROTATE_CREDENTIALS, organizationIssuer);
        assertEquals("corp-saml-id", link.getTargetProviderInternalId());
        assertEquals(Set.of("a"), link.getOrganizationIds());
    }

    @Test
    public void rotationInvitationRequiresStaticSamlVerificationButMaintenanceCanChangeOtherFields() {
        target.getConfig().put("useMetadataDescriptorUrl", "true");
        target.setMetadataDescriptorUrl("https://idp.corp.example/metadata");
        assertThrows(IdentityProviderSetupException.class,
                () -> configureUpdate(SetupLinkPurpose.ROTATE_CREDENTIALS, identityProviderAdministrator));
        assertEquals("corp-saml-id",
                configureUpdate(SetupLinkPurpose.MAINTAIN, identityProviderAdministrator).getTargetProviderInternalId());
    }

    @Test
    public void nativeIdentityProviderAdministratorMayUpdateNativeConnection() {
        var link = configureUpdate(SetupLinkPurpose.ROTATE_CREDENTIALS, identityProviderAdministrator);
        assertEquals("corp-saml", link.getTargetProviderAliasSnapshot());
    }

    @Test
    public void legacyUpdateCapabilitiesMustBeReissuedUnderCurrentAuthorityChecks() {
        for (SetupLinkPurpose purpose : List.of(SetupLinkPurpose.ROTATE_CREDENTIALS, SetupLinkPurpose.MAINTAIN)) {
            var link = configureUpdate(purpose, identityProviderAdministrator);
            assertSame(target, invoke("requireTargetProvider", new Class<?>[] {IdentityProviderSetupLink.class}, link));
            // Pre-upgrade persisted links used the same digest without an authority-version prefix.
            link.setTargetProviderFingerprint(link.getTargetProviderFingerprint().replaceFirst("^v2:", ""));
            assertThrows(IdentityProviderSetupException.class,
                    () -> invoke("requireTargetProvider", new Class<?>[] {IdentityProviderSetupLink.class}, link));
        }
    }

    @Test
    public void removingDelegatedUpdateOptInInvalidatesAnIssuedInvitation() {
        target.getConfig().put(IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY, "true");
        var link = configureUpdate(SetupLinkPurpose.ROTATE_CREDENTIALS, organizationIssuer);
        target.getConfig().remove(IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY);
        assertThrows(IdentityProviderSetupException.class,
                () -> invoke("requireTargetProvider", new Class<?>[] {IdentityProviderSetupLink.class}, link));
    }

    @Test
    public void organizationIssuerCannotAssociateNativeConnectionWithMoreOrganizations() {
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.addConnectionOrganizations("corp-saml-id", List.of("b"), organizationIssuer));
        assertEquals(List.of(), associationWrites);
        assertEquals(Set.of("a"), target.getOrganizationIds());
    }

    @Test
    public void connectionSummaryOffersUpdatesOnlyWhereTheIssuerHasAuthority() {
        var nativeView = summary(organizationIssuer);
        assertFalse(nativeView.updateAllowed());
        assertFalse(nativeView.linkOrganizationsAllowed());
        assertTrue(summary(identityProviderAdministrator).updateAllowed());

        target.getConfig().put(IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY, "true");
        var established = summary(organizationIssuer);
        assertTrue(established.updateAllowed());
        assertTrue(established.linkOrganizationsAllowed());
    }

    private IdentityProviderSetupLink configureUpdate(SetupLinkPurpose purpose, SetupLinkActor actor) {
        var request = new CreateIdentityProviderSetupLinkRequest();
        request.setPurpose(purpose.name());
        request.setTargetIdentityProviderId("corp-saml-id");
        var link = new IdentityProviderSetupLink(); link.setPurpose(purpose);
        invoke("configureSecurityUpdateLink", new Class<?>[] {CreateIdentityProviderSetupLinkRequest.class,
                IdentityProviderSetupLink.class, SetupLinkActor.class}, request, link, actor);
        return link;
    }

    private IdentityProviderConnectionSummary summary(SetupLinkActor actor) {
        return connections.summary(target, actor, null);
    }

    private KeycloakSession session() {
        var realm = proxy(RealmModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId", "getName" -> "realm"; case "isOrganizationsEnabled" -> true;
            default -> throw new AssertionError(m.getName()); });
        var context = proxy(KeycloakContext.class, (p, m, a) -> realm);
        var query = proxy(TypedQuery.class, (p, m, a) -> m.getName().equals("getResultList") ? List.of() : p);
        var guard = new TargetUpdateGuardEntity(); guard.setTargetId("corp-saml-id"); guard.setRealmId("realm");
        var em = proxy(EntityManager.class, (p, m, a) -> switch (m.getName()) {
            case "find" -> {
                if (a[0] == TargetUpdateGuardEntity.class) yield guard;
                var row = new IdentityProviderEntity(); row.setInternalId((String) a[1]); row.setAlias("corp-saml");
                row.setRealmId("realm"); yield row;
            }
            case "refresh" -> null; case "createQuery" -> query;
            default -> throw new AssertionError("Unexpected persistence: " + m.getName()); });
        var jpa = proxy(JpaConnectionProvider.class, (p, m, a) -> em);
        var storage = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getById" -> target.getInternalId().equals(a[0]) ? target : null;
            case "getMappersByAliasStream" -> Stream.empty();
            default -> throw new AssertionError("Unexpected identity-provider write: " + m.getName()); });
        Map<String, OrganizationModel> organizations = Map.of("a", organization("a"), "b", organization("b"));
        var orgProvider = proxy(OrganizationProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getById" -> organizations.get(a[0]);
            case "addIdentityProvider" -> { associationWrites.add(((OrganizationModel) a[0]).getId()); yield true; }
            default -> throw new AssertionError(m.getName()); });
        var tx = proxy(KeycloakTransactionManager.class, (p, m, a) -> null);
        return proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context; case "identityProviders" -> storage; case "getTransactionManager" -> tx;
            case "getProvider" -> a[0] == JpaConnectionProvider.class ? jpa
                    : a[0] == OrganizationProvider.class ? orgProvider
                    : a[0] == IdentityProviderStorageProvider.class ? storage : null;
            default -> throw new AssertionError(m.getName()); });
    }

    private OrganizationModel organization(String id) {
        return proxy(OrganizationModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId", "getName", "getAlias" -> id; case "isEnabled" -> true;
            case "getDomains" -> Stream.<OrganizationDomainModel>empty();
            case "getIdentityProviders" -> target.getOrganizationIds().contains(id) ? Stream.of(target) : Stream.empty();
            default -> throw new AssertionError(m.getName()); });
    }

    private Object invoke(String name, Class<?>[] types, Object... args) {
        try { var method = IdentityProviderSetupService.class.getDeclaredMethod(name, types); method.setAccessible(true); return method.invoke(service, args); }
        catch (InvocationTargetException e) { if (e.getCause() instanceof RuntimeException r) throw r; throw new AssertionError(e.getCause()); }
        catch (ReflectiveOperationException e) { throw new AssertionError(e); }
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler));
    }
}
