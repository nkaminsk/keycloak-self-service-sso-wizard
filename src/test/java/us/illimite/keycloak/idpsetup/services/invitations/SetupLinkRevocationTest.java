package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import jakarta.persistence.EntityManager;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistry;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.storage.StorageId;
import org.keycloak.userprofile.UserProfileProvider;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.probes.ProbePayload;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.repositories.probes.ProbeStore;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class SetupLinkRevocationTest {
    private StandardServiceRegistry registry;
    private SessionFactory factory;
    private EntityManager em;
    private KeycloakSession session;
    private IdentityProviderSetupService service;
    private SetupLinkRepository links;
    private final Map<String, IdentityProviderModel> providers = new HashMap<>();
    private final Map<String, Map<String, String>> values = new HashMap<>();
    private int nativeReads;
    private final SetupLinkActor owner = new SetupLinkActor("owner", true, ignored -> true);
    private final ProbeScope scope = new ProbeScope("realm", "link", 1, "generation", "provider", "a".repeat(64));

    @Before public void database() {
        registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class", "org.h2.Driver",
                "hibernate.connection.url", "jdbc:h2:mem:revocation-" + UUID.randomUUID(),
                "hibernate.hbm2ddl.auto", "create-drop")).build();
        factory = new MetadataSources(registry).addAnnotatedClass(IdentityProviderSetupLinkEntity.class)
                .addAnnotatedClass(SetupAuditEventEntity.class).addAnnotatedClass(IntegrationEventEntity.class)
                .addAnnotatedClass(WebhookTargetEntity.class).addAnnotatedClass(WebhookDeliveryEntity.class)
                .buildMetadata().buildSessionFactory();
        em = factory.createEntityManager(); em.getTransaction().begin();
        var jpa = proxy(JpaConnectionProvider.class, (p, m, a) -> {
            if (m.getName().equals("getEntityManager")) return em;
            throw new AssertionError(m.getName());
        });
        var nativeProviders = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getByAlias" -> { nativeReads++; yield providers.get(a[0]); }
            case "getMappersByAliasStream" -> Stream.empty();
            case "remove" -> providers.remove(a[0]) != null;
            default -> throw new AssertionError(m.getName());
        });
        var memory = proxy(SingleUseObjectProvider.class, (p, m, a) -> switch (m.getName()) {
            case "get" -> values.get(a[0]);
            case "remove" -> values.remove(a[0]);
            case "contains" -> values.containsKey(a[0]);
            case "putIfAbsent" -> values.putIfAbsent((String) a[0], Map.of()) == null;
            case "put" -> { values.put((String) a[0], new HashMap<>((Map<String, String>) a[2])); yield null; }
            default -> throw new AssertionError(m.getName());
        });
        var firstLogin = new AuthenticationFlowModel();
        firstLogin.setId("first-login");
        var realm = proxy(RealmModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId", "getName" -> "realm";
            case "getAttribute" -> null;
            case "getFirstBrokerLoginFlow" -> firstLogin;
            case "getAuthenticationExecutionsStream" -> Stream.empty();
            default -> throw new AssertionError(m.getName());
        });
        var context = proxy(KeycloakContext.class, (p, m, a) -> m.getName().equals("getRealm") ? realm : null);
        var maintenance = new IdpSetupMaintenanceListenerFactory();
        var keycloakFactory = proxy(KeycloakSessionFactory.class, (p, m, a) -> maintenance);
        var users = proxy(UserProvider.class, (p, m, a) -> {
            if (m.getName().equals("preRemove") || m.getName().equals("getUserById")) return null;
            throw new AssertionError(m.getName());
        });
        session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "identityProviders" -> nativeProviders;
            case "users" -> users;
            case "realms" -> null;
            case "getKeycloakSessionFactory" -> keycloakFactory;
            case "getProvider" -> a[0] == JpaConnectionProvider.class ? jpa : a[0] == UserProfileProvider.class ? null : memory;
            default -> throw new AssertionError(m.getName());
        });
        links = new SetupLinkRepository(session);
        service = new IdentityProviderSetupService(session, new DeploymentPolicy(false));
    }

    @Test public void federatedIssuerIdSurvivesIssuanceRevocationAndAudit() {
        String id = new StorageId(UUID.randomUUID().toString(), "é".repeat(216)).getId();
        assertEquals(255, id.length());
        var issuer = new SetupLinkActor(id, true, ignored -> true);
        var issuingService = new IdentityProviderSetupService(session, new DeploymentPolicy(true));
        var invitation = issuingService.createSetupLink(new CreateIdentityProviderSetupLinkRequest(), issuer);
        em.getTransaction().commit();
        em.clear();
        em.getTransaction().begin();
        assertEquals(id, invitation.getCreatedByUserId());
        assertEquals(id, links.getById(invitation.getId()).getCreatedByUserId());
        issuingService.revokeSetupLink(invitation.getId(), issuer);
        em.flush(); em.clear();
        assertEquals(IdentityProviderSetupStatus.REVOKED, links.getById(invitation.getId()).getStatus());
        assertEquals(List.of("LINK_ISSUED", "LINK_REVOKED"), em.createQuery(
                "select e.eventType from SetupAuditEventEntity e where e.setupLinkId = :link and e.actorId = :actor order by e.eventType",
                String.class).setParameter("link", invitation.getId()).setParameter("actor", id).getResultList());
    }

    @After public void closeDatabase() {
        if (em != null) { if (em.getTransaction().isActive()) em.getTransaction().rollback(); em.close(); }
        if (factory != null) factory.close();
        if (registry != null) StandardServiceRegistryBuilder.destroy(registry);
    }

    @Test public void terminalInvitationsRetainStateProviderProofAndHistoryWhenRevokedAgain() {
        for (var status : new IdentityProviderSetupStatus[] { IdentityProviderSetupStatus.ACTIVATED,
                IdentityProviderSetupStatus.REVOKED, IdentityProviderSetupStatus.EXPIRED, IdentityProviderSetupStatus.FAILED }) {
            seed(status);
            long version = links.getById("link").getVersion();

            service.revokeSetupLink("link", owner);

            em.flush(); em.clear();
            var unchanged = links.getById("link");
            assertEquals(status, unchanged.getStatus());
            assertEquals(Integer.valueOf(123), unchanged.getRevokedAt());
            assertEquals("completion", unchanged.getCompletionResult());
            assertEquals(version, unchanged.getVersion());
            assertEquals(0, nativeReads);
            assertTrue(providers.containsKey("draft"));
            assertTrue(new ProbeStore(session).read(scope).isAvailable());
            assertEquals(0, count("SetupAuditEventEntity"));
            assertEquals(0, count("IntegrationEventEntity"));
            em.remove(em.find(IdentityProviderSetupLinkEntity.class, "link")); em.flush();
        }
    }

    @Test public void terminalInvitationsStillRequireAuthorityBeforeReturning() {
        seed(IdentityProviderSetupStatus.ACTIVATED);
        var denied = new SetupLinkActor("denied", false, ignored -> false);
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.revokeSetupLink("link", denied));
        assertEquals(IdentityProviderSetupStatus.ACTIVATED, links.getById("link").getStatus());
        assertEquals(0, nativeReads);
        assertEquals(0, count("SetupAuditEventEntity"));
        assertEquals(0, count("IntegrationEventEntity"));
    }

    @Test public void activeInvitationStillRemovesOwnedDraftProofAndRecordsRevocation() {
        seed(IdentityProviderSetupStatus.ACTIVE);
        service.revokeSetupLink("link", owner);
        em.flush(); em.clear();
        assertEquals(IdentityProviderSetupStatus.REVOKED, links.getById("link").getStatus());
        assertTrue(links.getById("link").getRevokedAt() > 123);
        assertFalse(providers.containsKey("draft"));
        assertFalse(new ProbeStore(session).read(scope).isAvailable());
        assertEquals(1, count("SetupAuditEventEntity"));
        assertEquals(1, count("IntegrationEventEntity"));
    }

    private void seed(IdentityProviderSetupStatus status) {
        var link = new IdentityProviderSetupLink();
        link.setId("link"); link.setRealmId("realm"); link.setStatus(status);
        link.setCreatedAt(10); link.setExpiresAt(Time.currentTime() + 3600);
        link.setRevokedAt(123); link.setCompletionResult("completion");
        link.setPendingIdentityProviderAlias("draft"); link.setPendingProviderInternalId("provider");
        link.setDraftRevision(1); link.setProbeGeneration("generation"); link.setTestConfigurationDigest("a".repeat(64));
        links.create(link);
        var provider = new IdentityProviderModel(); provider.setAlias("draft"); provider.setInternalId("provider");
        provider.setEnabled(true); provider.setHideOnLogin(true);
        provider.getConfig().put(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY, "link");
        providers.put("draft", provider);
        new ProbeStore(session).recordScoped(scope, 1, "oidc", null,
                new ProbePayload("subject", "person@acme.example", null, true), true);
    }

    private long count(String entity) { return em.createQuery("select count(e) from " + entity + " e", Long.class).getSingleResult(); }
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
