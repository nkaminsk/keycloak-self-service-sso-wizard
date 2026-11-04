package us.illimite.keycloak.idpsetup.service;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import java.net.URI;
import jakarta.persistence.Query;
import jakarta.ws.rs.core.UriInfo;

import jakarta.persistence.EntityManager;
import org.junit.Test;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.urls.HostnameProvider;
import org.keycloak.urls.UrlType;
import us.illimite.keycloak.idpsetup.probe.ProbeScope;
import us.illimite.keycloak.idpsetup.probe.ProbeConfigurationFingerprint;

import us.illimite.keycloak.idpsetup.jpa.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.probe.ProbeActivationPolicy;
import us.illimite.keycloak.idpsetup.probe.ProbePayload;
import us.illimite.keycloak.idpsetup.probe.ProbeStore;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.security.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.profile.SetupPolicy;

public class IdentityProviderSetupRestartTest {
    @Test
    public void obsoleteOrUnknownPurposeIsARequestErrorBeforePersistence() {
        var service = new IdentityProviderSetupService(session(new IdentityProviderSetupLinkEntity()),
                new DeploymentPolicy(false));
        for (String purpose : java.util.List.of("UPDATE_SECURITY", "unknown")) {
            var request = new us.illimite.keycloak.idpsetup.representations.CreateIdentityProviderSetupLinkRequest();
            request.setPurpose(purpose);
            var failure = org.junit.Assert.assertThrows(IdentityProviderSetupException.class,
                    () -> service.createSetupLink(request, null));
            assertEquals(jakarta.ws.rs.core.Response.Status.BAD_REQUEST, failure.getStatus());
        }
    }

    @Test
    public void draftOrganizationDriftCannotBeCorrectedOrTested() {
        for (Set<String> organizations : java.util.List.of(Set.of("same-org"), Set.of("foreign-org"), Set.of("same-org", "foreign-org"))) {
            var entity = new IdentityProviderSetupLinkEntity();
            entity.setId("link"); entity.setRealmId("realm"); entity.setStatus("TEST_SUCCEEDED");
            entity.setExpiresAt(Time.currentTime()+3600); entity.setPendingIdentityProviderAlias("draft");
            var session = session(entity);
            var draft = session.identityProviders().getByAlias("draft");
            String digest = entity.getTestConfigurationDigest();
            draft.setOrganizationIds(organizations);
            var request = new us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupDraftCorrectionRequest();
            request.setExpectedDraftRevision(1L); request.setCredentialAction("KEEP");
            var input = new us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupDraftRequest();
            input.setProviderType("oidc"); request.setDraft(input);
            var service = new IdentityProviderSetupService(session,new DeploymentPolicy(false));
            var failure = org.junit.Assert.assertThrows(IdentityProviderSetupException.class, () -> service.correctDraftById("link",request));
            assertEquals(jakarta.ws.rs.core.Response.Status.CONFLICT,failure.getStatus());
            org.junit.Assert.assertThrows(IdentityProviderSetupException.class, () -> service.startTestForLink("link"));
            assertEquals(1,entity.getDraftRevision()); assertEquals("old-generation",entity.getProbeGeneration());
            assertEquals(digest,entity.getTestConfigurationDigest()); assertEquals("TEST_SUCCEEDED",entity.getStatus());
            assertEquals("valid-secret",draft.getConfig().get("clientSecret"));
        }
    }
    @Test
    public void staleCorrectionCannotChangeNativeDraftOrProofScope() {
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        entity.setId("link");
        entity.setRealmId("realm");
        entity.setStatus("TEST_SUCCEEDED");
        entity.setExpiresAt(Time.currentTime() + 3600);
        entity.setPendingIdentityProviderAlias("draft");
        KeycloakSession session = session(entity);
        long revision = entity.getDraftRevision();
        String generation = entity.getProbeGeneration();
        var edit = new us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupDraftCorrectionRequest();
        edit.setExpectedDraftRevision(revision + 1);
        edit.setCredentialAction("KEEP");
        edit.setDraft(new us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupDraftRequest());
        var error = org.junit.Assert.assertThrows(IdentityProviderSetupException.class,
                () -> new IdentityProviderSetupService(session, new DeploymentPolicy(false))
                        .correctDraftById("link", edit));
        assertEquals(jakarta.ws.rs.core.Response.Status.CONFLICT, error.getStatus());
        assertEquals(revision, entity.getDraftRevision());
        assertEquals(generation, entity.getProbeGeneration());
        assertEquals("TEST_SUCCEEDED", entity.getStatus());
    }

    @Test
    public void privateJwtCannotBePublishedWithoutActiveRealmSigningKey() {
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        entity.setId("link"); entity.setRealmId("realm");
        KeycloakSession session = session(entity);
        SetupPolicy generic = SetupPolicy.generic();
        SetupPolicy privatePolicy = new SetupPolicy(generic.schemaVersion(), generic.allowedProtocols(),
                generic.allowedProviderIds(), Set.of(SetupPolicy.OidcAuthMethod.private_key_jwt),
                generic.defaultTtlSeconds(), generic.maxTtlSeconds(), generic.requireTwoSuccessfulTests(),
                generic.allowDraftCorrections(), generic.mappings(), generic.branding(), generic.completion(),
                generic.maintenanceCapabilities(), generic.domains());
        var config = Map.of("clientAuthMethod", "private_key_jwt", "clientAssertionSigningAlg", "RS256",
                "issuer", "https://issuer.example", "clientAssertionAudience", "https://issuer.example");
        var error = org.junit.Assert.assertThrows(IdentityProviderSetupException.class,
                () -> new IdentityProviderSetupService(session, new DeploymentPolicy(false))
                        .requireOidcAuthentication(privatePolicy, config, jakarta.ws.rs.core.Response.Status.CONFLICT));
        assertEquals(jakarta.ws.rs.core.Response.Status.CONFLICT, error.getStatus());
    }

    @Test
    public void persistedVaultExpressionCannotRestartTesting() {
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        entity.setId("link");
        entity.setRealmId("realm");
        entity.setStatus("DRAFT_CREATED");
        entity.setExpiresAt(Time.currentTime() + 3600);
        entity.setPendingIdentityProviderAlias("draft");
        KeycloakSession session = session(entity, "${vault.older_untrusted_input}");
        org.junit.Assert.assertThrows(us.illimite.keycloak.idpsetup.protocol.ProtocolValidationException.class,
                () -> new IdentityProviderSetupService(session, new DeploymentPolicy(false)).startTestForLink("link"));
        assertEquals("DRAFT_CREATED", entity.getStatus());
    }
    @Test
    public void completedSessionContextCanBeRestoredWithoutAllowingAnotherDraft() {
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        entity.setId("link");
        entity.setRealmId("realm");
        entity.setStatus("ACTIVATED");
        entity.setExpiresAt(Time.currentTime() + 3600);
        var service = new IdentityProviderSetupService(session(entity), new DeploymentPolicy(false));

        var context = service.getContextForLink("link");

        assertEquals(IdentityProviderSetupStatus.ACTIVATED, context.getStatus());
        assertFalse(context.isDraftCreated());
        org.junit.Assert.assertThrows(IdentityProviderSetupException.class,
                () -> service.createDraftForLink("link", null));
    }

    @Test
    public void explicitRestartClearsAPartialOrSuccessfulPairAndReturnsToTestStarted() {
        for (IdentityProviderSetupStatus previous : new IdentityProviderSetupStatus[] {
                IdentityProviderSetupStatus.TEST_STARTED, IdentityProviderSetupStatus.TEST_SUCCEEDED }) {
            IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
            entity.setId("link");
            entity.setRealmId("realm");
            entity.setStatus(previous.name());
            entity.setExpiresAt(Time.currentTime() + 3600);
            entity.setPendingIdentityProviderAlias("draft");
            entity.setRequireTwoSuccessfulTests(true);
            KeycloakSession session = session(entity);
            ProbeStore probes = new ProbeStore(session);
            ProbePayload proof = new ProbePayload("subject", "same@example.test", null, true);
            ProbeScope old = new ProbeScope("realm", "link", entity.getDraftRevision(), entity.getProbeGeneration(),
                    entity.getPendingProviderInternalId(), entity.getTestConfigurationDigest());
            probes.recordScoped(old, 1, "oidc", null, proof, true);
            if (previous == IdentityProviderSetupStatus.TEST_SUCCEEDED) {
                assertTrue(ProbeActivationPolicy.isSuccessful(
                        probes.recordScoped(old, 2, "oidc", null, proof, true), true));
            }
            assertTrue(probes.read(old).isAvailable());

            var restarted = new IdentityProviderSetupService(session, new DeploymentPolicy(false))
                    .startTestForLink("link");

            assertEquals(IdentityProviderSetupStatus.TEST_STARTED, restarted.getStatus());
            assertEquals("TEST_STARTED", entity.getStatus());
            assertEquals(1, restarted.getRevision());
            assertTrue(restarted.getTestUrl().contains("state="));
            assertTrue(restarted.getTestReauthUrl().contains("state="));
            assertFalse(restarted.getTestUrl().equals(restarted.getTestReauthUrl()));
            ProbeScope current = new ProbeScope("realm", "link", entity.getDraftRevision(), entity.getProbeGeneration(),
                    entity.getPendingProviderInternalId(), entity.getTestConfigurationDigest());
            assertFalse(old.equals(current));
            assertFalse(probes.read(current).isAvailable());
            var first = probes.recordScoped(current, 1, "oidc", null, proof, true);
            assertEquals(1, first.getRun());
            assertFalse(ProbeActivationPolicy.isSuccessful(first, true));
        }
    }

    private static KeycloakSession session(IdentityProviderSetupLinkEntity entity) {
        return session(entity, null);
    }

    private static KeycloakSession session(IdentityProviderSetupLinkEntity entity, String oidcSecret) {
        SetupPolicy policy = SetupPolicy.generic();
        entity.setPolicySnapshotJson(policy.canonicalJson());
        entity.setPolicyHash(policy.hash());
        Map<String, Map<String, String>> values = new HashMap<>();
        SingleUseObjectProvider memory = proxy(SingleUseObjectProvider.class, (p, m, a) -> switch (m.getName()) {
            case "get" -> values.get(a[0]);
            case "contains" -> values.containsKey(a[0]);
            case "remove" -> values.remove(a[0]);
            case "put" -> { values.put((String) a[0], new HashMap<>((Map<String, String>) a[2])); yield null; }
            case "putIfAbsent" -> values.putIfAbsent((String) a[0], Map.of()) == null;
            default -> throw new UnsupportedOperationException(m.getName());
        });
        var flow = new AuthenticationFlowModel();
        flow.setId("flow-id"); flow.setAlias("idp-setup-probe"); flow.setProviderId("basic-flow");
        flow.setTopLevel(true); flow.setBuiltIn(false);
        var execution = new AuthenticationExecutionModel();
        execution.setAuthenticator("idp-setup-probe-authenticator");
        execution.setAuthenticatorFlow(false);
        execution.setRequirement(AuthenticationExecutionModel.Requirement.REQUIRED);
        var browserFlow = new AuthenticationFlowModel();
        browserFlow.setId("browser-flow-id"); browserFlow.setAlias("idp-setup-probe-browser"); browserFlow.setProviderId("basic-flow");
        browserFlow.setTopLevel(true); browserFlow.setBuiltIn(false);
        var redirector = new AuthenticationExecutionModel();
        redirector.setAuthenticator("identity-provider-redirector");
        redirector.setAuthenticatorFlow(false);
        redirector.setRequirement(AuthenticationExecutionModel.Requirement.REQUIRED);
        URI base = URI.create("https://example.test/");
        ClientModel client = proxy(ClientModel.class, (p, m, a) -> switch (m.getName()) {
            case "getClientId" -> "idp-setup-probe-v2";
            case "getAttribute" -> "pkce.code.challenge.method".equals(a[0]) ? "S256" : "v2";
            case "getAuthenticationFlowBindingOverride" -> "browser-flow-id";
            case "getProtocol" -> "openid-connect";
            case "isEnabled", "isPublicClient", "isStandardFlowEnabled" -> true;
            case "isImplicitFlowEnabled", "isDirectAccessGrantsEnabled", "isServiceAccountsEnabled", "isFullScopeAllowed" -> false;
            case "getRedirectUris" -> Set.of("https://example.test/realms/realm/idp-setup");
            case "getWebOrigins" -> Set.of();
            case "getProtocolMappersStream" -> Stream.empty();
            default -> throw new UnsupportedOperationException(m.getName());
        });
        Map<String, Object> parameters = new HashMap<>();
        Query update = proxy(Query.class, (p, m, a) -> switch (m.getName()) {
            case "setParameter" -> { parameters.put((String) a[0], a[1]); yield p; }
            case "executeUpdate" -> {
                if (entity.getDraftRevision() != (Long) parameters.get("revision")
                        || !entity.getProbeGeneration().equals(parameters.get("expected"))) yield 0;
                entity.setProbeGeneration((String) parameters.get("next"));
                entity.setStatus((String) parameters.get("started"));
                yield 1;
            }
            default -> throw new UnsupportedOperationException(m.getName());
        });
        EntityManager em = proxy(EntityManager.class, (p, m, a) -> switch (m.getName()) {
            case "find" -> a[0] == IdentityProviderSetupLinkEntity.class && "link".equals(a[1]) ? entity : null;
            case "persist", "flush", "clear" -> null;
            case "createQuery" -> ((String)a[0]).contains("WebhookTargetEntity")
                    ? proxy(jakarta.persistence.TypedQuery.class, (q, method, args) -> switch(method.getName()) {
                        case "setParameter", "setLockMode", "setMaxResults" -> q;
                        case "getResultList" -> java.util.List.of();
                        default -> throw new UnsupportedOperationException(method.getName());
                    }) : update;
            default -> throw new UnsupportedOperationException(m.getName());
        });
        JpaConnectionProvider jpa = proxy(JpaConnectionProvider.class, (p, m, a) -> {
            if (m.getName().equals("getEntityManager")) return em;
            throw new UnsupportedOperationException(m.getName());
        });
        IdentityProviderModel draft = new IdentityProviderModel();
        draft.setAlias("draft");
        draft.setInternalId("provider-id");
        draft.setProviderId("oidc");
        draft.setEnabled(true);
        draft.setHideOnLogin(true);
        draft.setFirstBrokerLoginFlowId("flow-id");
        draft.getConfig().put("clientSecret", oidcSecret == null ? "valid-secret" : oidcSecret);
        draft.getConfig().put(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY, "link");
        entity.setDraftRevision(1);
        entity.setProbeGeneration("old-generation");
        entity.setPendingProviderInternalId("provider-id");
        entity.setTestConfigurationDigest(ProbeConfigurationFingerprint.compute(draft, Stream.empty()));
        IdentityProviderStorageProvider providers = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> {
            if (m.getName().equals("getByAlias") && "draft".equals(a[0])) return draft;
            if (m.getName().equals("getMappersByAliasStream")) return Stream.empty();
            throw new UnsupportedOperationException(m.getName());
        });
        RealmModel realm = proxy(RealmModel.class, (p, m, a) -> {
            if (m.getName().equals("getId")) return "realm";
            if (m.getName().equals("getName")) return "realm";
            if (m.getName().equals("getFlowByAlias")) return "idp-setup-probe-browser".equals(a[0]) ? browserFlow : flow;
            if (m.getName().equals("getAuthenticationExecutionsStream"))
                return "browser-flow-id".equals(a[0]) ? Stream.of(redirector) : Stream.of(execution);
            if (m.getName().equals("getClientByClientId")) return client;
            throw new UnsupportedOperationException(m.getName());
        });
        UriInfo nativeUri = proxy(UriInfo.class, (p, m, a) -> {
            if (m.getName().equals("getBaseUri")) return base;
            throw new UnsupportedOperationException(m.getName());
        });
        HostnameProvider hostname = proxy(HostnameProvider.class, (p, m, a) -> {
            if (m.getName().equals("getBaseUri")) return base;
            throw new UnsupportedOperationException(m.getName());
        });
        KeycloakSession[] holder = new KeycloakSession[1];
        KeycloakContext context = proxy(KeycloakContext.class, (p, m, a) -> {
            if (m.getName().equals("getRealm")) return realm;
            if (m.getName().equals("getUri")) return new KeycloakUriInfo(holder[0], UrlType.FRONTEND, nativeUri);
            throw new UnsupportedOperationException(m.getName());
        });
        holder[0] = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "getKeycloakSessionFactory" -> proxy(org.keycloak.models.KeycloakSessionFactory.class,
                    (factory, method, args) -> new us.illimite.keycloak.idpsetup.maintenance.IdpSetupMaintenanceListenerFactory());
            case "identityProviders" -> providers;
            case "getProvider" -> {
                if (a[0] == SingleUseObjectProvider.class) yield memory;
                if (a[0] == JpaConnectionProvider.class) yield jpa;
                if (a[0] == HostnameProvider.class) yield hostname;
                throw new UnsupportedOperationException(a[0].toString());
            }
            default -> throw new UnsupportedOperationException(m.getName());
        });
        return holder[0];
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
