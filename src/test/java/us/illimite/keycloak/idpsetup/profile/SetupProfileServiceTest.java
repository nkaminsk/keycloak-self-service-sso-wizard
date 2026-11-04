package us.illimite.keycloak.idpsetup.profile;

import static org.junit.Assert.*;
import java.util.*;
import java.lang.reflect.*;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class SetupProfileServiceTest {
    private final SetupLinkActor owner = new SetupLinkActor("owner", true, org -> false);
    private final SetupLinkActor issuer = new SetupLinkActor("issuer", false, org -> true);

    @Test public void retiredDomainRulesCannotBePublishedOrSelectedForNewInvitations() {
        for (boolean routing : List.of(false, true)) {
            var policy = SetupPolicy.parse(SetupPolicy.generic().canonicalJson()
                    .replace("\"verificationRequired\":false", "\"verificationRequired\":true")
                    .replace("\"routingPublicationAllowed\":false", "\"routingPublicationAllowed\":" + routing));
            MemoryStore store = new MemoryStore();
            SetupProfileService service = service(store, "realm-a");
            assertThrows(IllegalArgumentException.class, () -> service.create(owner, "Retired", policy.canonicalJson()));
            assertTrue(store.profiles.isEmpty());

            var shell = new SetupProfileEntity("retired", "realm-a", "Retired", 1);
            store.insert(shell, new SetupProfileRevisionEntity("rev", "realm-a", "retired", 1, policy, "owner", 1));
            assertEquals(policy, service.getOwner(owner, "retired").policy());
            assertThrows(IllegalArgumentException.class,
                    () -> service.resolve(owner, null, "retired", null, null, null, null));
            service.update(owner, "retired", 0L, "Revised", true, SetupPolicy.generic().canonicalJson());
            assertEquals(SetupPolicy.generic(), service.resolve(owner, null, "retired", null, null, null, null).policy());
        }
    }

    @Test public void realmSigningPolicyCannotBePublishedOrResolvedFromStorage() {
        var base = SetupPolicy.generic();
        var policy = new SetupPolicy(base.schemaVersion(), base.allowedProtocols(), base.allowedProviderIds(),
                Set.of(SetupPolicy.OidcAuthMethod.private_key_jwt), base.defaultTtlSeconds(), base.maxTtlSeconds(),
                base.requireTwoSuccessfulTests(), base.allowDraftCorrections(), base.mappings(), base.branding(),
                base.completion(), base.maintenanceCapabilities(), base.domains());
        var store = new MemoryStore(); var service = service(store, "realm-a");
        assertThrows(IllegalArgumentException.class, () -> service.create(owner, "Unsafe", policy.canonicalJson()));
        var shell = new SetupProfileEntity("old", "realm-a", "Old", 1);
        store.insert(shell, new SetupProfileRevisionEntity("rev", "realm-a", "old", 1, policy, "owner", 1));
        assertThrows(IllegalArgumentException.class, () -> service.resolve(owner, null, "old", null, null, null, null));
    }

    @Test public void sharedPreviewRequiresEveryOrganizationBeforeResolvingRealmOwnedPolicy() {
        var organizations = new HashMap<String, org.keycloak.models.OrganizationModel>();
        for (String id : List.of("a", "b")) organizations.put(id, proxy(org.keycloak.models.OrganizationModel.class,
                (p,m,a) -> m.getName().equals("isEnabled") ? true : id));
        var service = new SetupProfileService("realm-a", new MemoryStore(), Set::of,
                () -> new CompletionUrlPolicy(Set.of(), false), organizations::get, () -> null, () -> 1000L);
        var all = new SetupLinkActor("delegate", false, org -> true);
        var onlyA = new SetupLinkActor("delegate", false, org -> "a".equals(org.getId()));
        assertEquals(SetupPolicy.generic(), service.resolveOrganizations(all, Set.of("a", "b"), null, null, null, null, null).policy());
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.resolveOrganizations(onlyA, Set.of("a", "b"), null, null, null, null, null));
        organizations.remove("b");
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.resolveOrganizations(all, Set.of("a", "b"), null, null, null, null, null));
        assertThrows(SetupLinkActor.AccessDeniedException.class,
                () -> service.resolveOrganizations(all, Set.of(), null, null, null, null, null));
    }

    @Test public void settingsReauthorizeBeforeNativeReadsAndReturnCurrentRealmValuesWithoutGlobalConfiguration() {
        var attributes = new HashMap<String,String>(); int[] reads = {0};
        var realm = proxy(org.keycloak.models.RealmModel.class, (p,m,a) -> switch(m.getName()) {
            case "getId" -> "realm";
            case "getAttribute" -> { reads[0]++; yield attributes.get(a[0]); }
            default -> throw new AssertionError(m.getName());
        });
        var query = proxy(jakarta.persistence.TypedQuery.class, (p,m,a) -> switch(m.getName()) {
            case "setParameter" -> p; case "getResultList" -> List.of();
            default -> throw new AssertionError(m.getName());
        });
        var em = proxy(jakarta.persistence.EntityManager.class, (p,m,a) -> {
            assertEquals("createQuery",m.getName()); return query;
        });
        var jpa = proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class, (p,m,a) -> em);
        var session = proxy(org.keycloak.models.KeycloakSession.class, (p,m,a) -> {
            if (m.getName().equals("realms")) return null;
            if (m.getName().equals("getProvider") && a[0] == org.keycloak.userprofile.UserProfileProvider.class) return null;
            assertEquals("getProvider",m.getName()); assertEquals(org.keycloak.connections.jpa.JpaConnectionProvider.class,a[0]); return jpa;
        });
        var service = new SetupProfileService(session,realm);
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.settings(issuer));
        assertEquals(0,reads[0]);
        var initial = service.settings(owner);
        assertEquals(Set.of(),initial.completionOrigins()); assertNull(initial.defaultProfileId()); assertNull(initial.defaultProfileRevision());
        attributes.put(SetupProfileService.COMPLETION_ORIGINS_ATTRIBUTE,"https://b.example\nhttps://a.example");
        attributes.put(SetupProfileService.DEFAULT_PROFILE_ATTRIBUTE,"profile");
        attributes.put(SetupProfileService.DEFAULT_REVISION_ATTRIBUTE,"3");
        var current = service.settings(owner);
        assertEquals(List.of("https://a.example","https://b.example"),new ArrayList<>(current.completionOrigins()));
        assertEquals("profile",current.defaultProfileId()); assertEquals(Integer.valueOf(3),current.defaultProfileRevision());
    }

    @Test public void onlyOwnerPublishesAndUpdatesRequireCurrentVersion() {
        MemoryStore store = new MemoryStore();
        SetupProfileService service = service(store, "realm-a");
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.create(issuer, "Acme", SetupPolicy.generic().canonicalJson()));
        assertTrue(store.profiles.isEmpty());
        var initial = service.create(owner, "Acme", SetupPolicy.generic().canonicalJson());
        assertEquals(1, initial.revision());
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.update(issuer, initial.id(), initial.version(), "Changed", false, initial.policy().canonicalJson()));
        var next = service.update(owner, initial.id(), initial.version(), "Changed", true, initial.policy().canonicalJson());
        assertEquals(2, next.revision());
        assertEquals(1, store.revision("realm-a", initial.id(), 1).getRevision());
        assertEquals(initial.policy().hash(), store.revision("realm-a", initial.id(), 1).getPolicyHash());
        assertThrows(SetupProfileService.StaleProfileException.class, () -> service.update(owner, initial.id(), initial.version(), "Stale", false, initial.policy().canonicalJson()));
        assertEquals(2, store.revisions.size());
        assertThrows(SetupProfileService.ProfileNotFoundException.class, () -> service(store, "realm-b").getOwner(owner, initial.id()));
    }

    @Test public void disabledProfileDoesNotIssueAndFrozenSnapshotSurvivesUpdate() {
        MemoryStore store = new MemoryStore();
        SetupProfileService service = service(store, "realm-a");
        var initial = service.create(owner, "Acme", SetupPolicy.generic().canonicalJson());
        var frozen = service.resolve(owner, null, initial.id(), 1, null, null, null);
        service.update(owner, initial.id(), initial.version(), "Disabled", false, initial.policy().canonicalJson());
        assertEquals(initial.policy().hash(), frozen.policyHash());
        assertThrows(SetupProfileService.ProfileNotFoundException.class, () -> service.resolve(owner, null, initial.id(), 1, null, null, null));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.resolve(issuer, null, null, null, null, null, null));
        assertFalse(service.resolve(owner, null, null, null, null, null, null).policy().requireTwoSuccessfulTests());
    }

    @Test public void newIssueCannotSelectAnOlderRevisionAfterOwnerUpdate() {
        MemoryStore store = new MemoryStore();
        SetupProfileService service = service(store, "realm-a");
        var initial = service.create(owner, "Acme", SetupPolicy.generic().canonicalJson());
        var existingLinkSnapshot = service.resolve(owner, null, initial.id(), initial.revision(), null, null, null);
        service.update(owner, initial.id(), initial.version(), "Acme", true,
                SetupPolicy.generic().narrow(Set.of(SetupPolicy.Protocol.oidc), 3600, true).canonicalJson());
        assertEquals(1, existingLinkSnapshot.profileRevision());
        assertThrows(SetupProfileService.ProfileNotFoundException.class,
                () -> service.resolve(owner, null, initial.id(), 1, null, null, null));
        assertEquals(2, service.resolve(owner, null, initial.id(), null, null, null, null).profileRevision());
    }
    @Test public void genericIssueWithoutCompletionLinksDoesNotNeedOriginConfiguration() {
        SetupProfileService service = new SetupProfileService("realm-a", new MemoryStore(), Set::of,
                () -> { throw new AssertionError("No completion origin lookup needed"); }, ignored -> null,
                () -> null, () -> 1000L);
        assertEquals(5, service.resolve(owner, null, null, null, null, 5, null).ttlSeconds());
    }

    private SetupProfileService service(MemoryStore store, String realm) {
        return new SetupProfileService(realm, store, Set::of,
                () -> new CompletionUrlPolicy(Set.of(), false), ignored -> null, () -> null, () -> 1000L);
    }
    @SuppressWarnings("unchecked") private static <T> T proxy(Class<T> type,InvocationHandler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }

    private static class MemoryStore implements SetupProfileStore {
        final Map<String, SetupProfileEntity> profiles = new HashMap<>();
        final Map<String, SetupProfileRevisionEntity> revisions = new HashMap<>();
        public SetupProfileEntity find(String realm, String id, boolean lock) {
            var row = profiles.get(id);
            return row != null && realm.equals(row.getRealmId()) ? row : null;
        }
        public SetupProfileRevisionEntity revision(String realm, String id, int revision) {
            var row = revisions.get(id + ":" + revision);
            return row != null && realm.equals(row.getRealmId()) ? row : null;
        }
        public List<SetupProfileEntity> list(String realm, boolean disabled, int first, int max) {
            return profiles.values().stream().filter(p -> realm.equals(p.getRealmId()) && (disabled || p.isEnabled())).skip(first).limit(max).toList();
        }
        public void insert(SetupProfileEntity row, SetupProfileRevisionEntity revision) { profiles.put(row.getId(), row); revisions.put(row.getId() + ":1", revision); }
        public void append(SetupProfileEntity row, SetupProfileRevisionEntity revision) { row.setVersion(row.getVersion() + 1); revisions.put(row.getId() + ":" + revision.getRevision(), revision); }
        public void asset(SetupBrandAssetEntity asset) { throw new UnsupportedOperationException(); }
        public SetupBrandAssetEntity asset(String realm, String id) { return null; }
    }
}
