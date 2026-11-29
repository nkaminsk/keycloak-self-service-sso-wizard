package us.illimite.keycloak.idpsetup.repositories.probes;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.junit.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult.Verdict;
import us.illimite.keycloak.idpsetup.models.probes.ProbeDetails;
import us.illimite.keycloak.idpsetup.models.probes.ProbePayload;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.models.profiles.RequiredClaimResult;
import us.illimite.keycloak.idpsetup.services.probes.ProbeActivationPolicy;

public class ProbeStoreTest {
    @Test
    public void acceptedRunPublishesSeparateDetailsWithoutChangingOrLeakingIntoProof() {
        Map<String, Map<String, String>> values = new HashMap<>();
        var session = ProbeDetailsStoreTest.session(values);
        var probes = new ProbeStore(session);
        var detailsStore = new ProbeDetailsStore(session);
        var scope = scope("details");
        var details = new ProbeDetails(1, org.keycloak.common.util.Time.currentTime(), "OIDC subject (sub)",
                "raw-person-123", java.util.List.of(), false, null, null);
        var first = probes.recordScoped(scope, 1, "oidc", null,
                new ProbePayload("raw-person-123", "raw-email@example.test", null, true), true, null, details);
        assertEquals(Verdict.STABLE_LIKELY, first.getVerdict());
        assertNull(probes.read(scope).getDetails());
        assertEquals("raw-person-123", detailsStore.read(scope).get(0).userId());
        assertEquals("STABLE_LIKELY", detailsStore.read(scope).get(0).verdict());
        assertNull(probes.recordScoped(scope, 1, "oidc", null,
                new ProbePayload("different-person", null), true, null, details));
        assertEquals(1, detailsStore.read(scope).size());
        values.forEach((key, notes) -> {
            if (!key.startsWith("idp-setup-probe-details:")) {
                assertFalse(notes.toString().contains("raw-person-123"));
                assertFalse(notes.toString().contains("raw-email@example.test"));
            }
        });
        probes.remove(scope);
        assertTrue(detailsStore.read(scope).isEmpty()); assertTrue(values.isEmpty());
    }
    private static final String TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
    private static final String PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    @Test
    public void duplicateCallbacksCannotBecomeAnotherRunOrReplaceAConsumedPair() {
        ProbeStore probes = store();
        ProbeScope scope = scope("current");
        assertFalse(ProbeActivationPolicy.isSuccessful(record(probes, scope, 1, "oidc", null, true, true), true));
        assertNull(record(probes, scope, 1, "oidc", null, true, true));
        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        assertTrue(ProbeActivationPolicy.isSuccessful(record(probes, scope, 2, "oidc", null, true, true), true));
        assertNull(record(probes, scope, 1, "oidc", null, true, true));
        assertNull(record(probes, scope, 2, "oidc", null, true, true));
        assertEquals("stable_confirmed", probes.read(scope).getMessageCode());
        assertTrue(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
    }

    @Test
    public void secondRunCannotConsumeProofFromAnotherScope() {
        ProbeStore probes = store();
        ProbeScope original = scope("original");
        record(probes, original, 1, "oidc", null, true, true);
        for (ProbeScope other : new ProbeScope[] {
                scope("current"),
                new ProbeScope("realm", "link", 2, "original", "provider", "a".repeat(64)),
                new ProbeScope("realm", "link", 1, "original", "other-provider", "a".repeat(64)),
                new ProbeScope("realm", "link", 1, "original", "provider", "b".repeat(64)),
                new ProbeScope("other-realm", "link", 1, "original", "provider", "a".repeat(64)),
                new ProbeScope("realm", "other-link", 1, "original", "provider", "a".repeat(64)) }) {
            assertNull(record(probes, other, 2, "oidc", null, true, true));
            assertFalse(probes.read(other).isAvailable());
        }
        assertTrue(ProbeActivationPolicy.isSuccessful(record(probes, original, 2, "oidc", null, true, true), true));
    }

    @Test
    public void secondRunCannotCreateFirstOrReviveExpiredProof() {
        Map<String, Map<String, String>> values = new ConcurrentHashMap<>();
        ProbeStore probes = store(values);
        ProbeScope scope = scope("current");
        assertNull(record(probes, scope, 2, "oidc", null, true, true));
        assertFalse(probes.read(scope).isAvailable());
        record(probes, scope, 1, "oidc", null, true, true);
        values.remove("idp-setup-probe-first:" + scope.storageKey());
        assertNull(record(probes, scope, 2, "oidc", null, true, true));
        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        assertNull(record(probes, scope, 1, "oidc", null, true, true));
    }

    @Test
    public void missingIdentifierOnEitherRunNeverPassesOrLeavesAReusablePair() {
        for (String type : new String[] { "saml", "oidc" }) {
            for (boolean strict : new boolean[] { false, true }) {
                for (int invalidRun : new int[] { 1, 2 }) {
                    for (String missing : new String[] { null, "", " " }) {
                        ProbeStore probes = store();
                        ProbeScope scope = scope("invalid");
                        if (invalidRun == 2) record(probes, scope, 1, type, PERSISTENT, true, strict);
                        var invalid = probes.recordScoped(scope, invalidRun, type, PERSISTENT,
                                new ProbePayload(missing, "same@example.test", PERSISTENT, true), strict);
                        assertEquals(Verdict.SUSPECT, invalid.getVerdict());
                        assertEquals("invalid_identifier", invalid.getMessageCode());
                        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), strict));
                        assertNull(record(probes, scope, 1, type, PERSISTENT, true, strict));
                        assertNull(record(probes, scope, 2, type, PERSISTENT, true, strict));
                        ProbeScope restarted = scope("restarted");
                        record(probes, restarted, 1, type, PERSISTENT, true, strict);
                        assertTrue(ProbeActivationPolicy.isSuccessful(
                                record(probes, restarted, 2, type, PERSISTENT, true, strict), strict));
                    }
                }
            }
        }
    }

    @Test
    public void sameStableIdentityPassesTheScopedStrictPair() {
        for (String type : new String[] { "saml", "oidc" }) {
            ProbeStore probes = store();
            ProbeScope scope = scope("stable");
            record(probes, scope, 1, type, PERSISTENT, true, true);
            assertEquals(Verdict.STABLE_CONFIRMED, record(probes, scope, 2, type, PERSISTENT, true, true).getVerdict());
            assertTrue(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void changedSubjectForSameUserCannotPassTheScopedPair() {
        for (String type : new String[] { "saml", "oidc" }) {
            ProbeStore probes = store();
            ProbeScope scope = scope("changed");
            record(probes, scope, 1, type, PERSISTENT, true, true);
            var second = probes.recordScoped(scope, 2, type, PERSISTENT,
                    new ProbePayload("changed-subject", "same@example.test", PERSISTENT, true), true);
            assertEquals(Verdict.TRANSIENT_CONFIRMED, second.getVerdict());
            assertEquals("transient_confirmed", second.getMessageCode());
            assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void differentUserCannotPassWithTheSameSubject() {
        ProbeStore probes = store();
        ProbeScope scope = scope("different-user");
        record(probes, scope, 1, "oidc", null, true, true);
        var second = probes.recordScoped(scope, 2, "oidc", null,
                new ProbePayload("stable-subject", "other@example.test", null, true), true);
        assertEquals(Verdict.DIFFERENT_USER, second.getVerdict());
        assertEquals("different_user", second.getMessageCode());
        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
    }

    @Test
    public void stableSubjectWithoutEmailCanPassButChangedSubjectCannot() {
        for (String secondSubject : new String[] { "stable-subject", "changed-subject" }) {
            ProbeStore probes = store();
            ProbeScope scope = scope("without-email");
            probes.recordScoped(scope, 1, "oidc", null, new ProbePayload("stable-subject", null, null, true), true);
            var second = probes.recordScoped(scope, 2, "oidc", null, new ProbePayload(secondSubject, null, null, true), true);
            assertEquals("stable-subject".equals(secondSubject)
                    ? Verdict.STABLE_CONFIRMED : Verdict.TRANSIENT_CONFIRMED, second.getVerdict());
            assertEquals("stable-subject".equals(secondSubject), ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void strictPairRequiresFreshAuthenticationRequestOnBothRuns() {
        for (int unforcedRun : new int[] { 1, 2 }) {
            ProbeStore probes = store();
            ProbeScope scope = scope("unforced");
            record(probes, scope, 1, "oidc", null, unforcedRun != 1, true);
            var second = record(probes, scope, 2, "oidc", null, unforcedRun != 2, true);
            assertEquals(Verdict.SUSPECT, second.getVerdict());
            assertEquals(unforcedRun == 1 ? "first_login_reauthentication_required"
                    : "second_login_reauthentication_required", second.getMessageCode());
            assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
            assertNull(record(probes, scope, 2, "oidc", null, true, true));
            ProbeScope restarted = scope("forced-restart");
            record(probes, restarted, 1, "oidc", null, true, true);
            assertTrue(ProbeActivationPolicy.isSuccessful(record(probes, restarted, 2, "oidc", null, true, true), true));
        }
    }

    @Test
    public void explicitRestartDropsAnOldPartialPairAndItsVerdict() {
        ProbeStore probes = store();
        ProbeScope old = scope("old");
        record(probes, old, 1, "oidc", null, true, true);
        probes.remove(old);
        assertFalse(probes.read(old).isAvailable());
        assertNull(record(probes, old, 2, "oidc", null, true, true));
        ProbeScope current = scope("current");
        assertFalse(ProbeActivationPolicy.isSuccessful(record(probes, current, 1, "oidc", null, true, true), true));
        assertTrue(ProbeActivationPolicy.isSuccessful(record(probes, current, 2, "oidc", null, true, true), true));
        assertFalse(probes.read(old).isAvailable());
    }

    @Test
    public void actualTransientAssertionOnEitherRunCannotBecomeStable() {
        for (int transientRun : new int[] { 1, 2 }) {
            ProbeStore probes = store();
            ProbeScope scope = scope("transient");
            var first = record(probes, scope, 1, "saml", transientRun == 1 ? TRANSIENT : PERSISTENT, true, true);
            if (transientRun == 1) assertEquals(Verdict.TRANSIENT_FORMAT, first.getVerdict());
            var second = record(probes, scope, 2, "saml", transientRun == 2 ? TRANSIENT : PERSISTENT, true, true);
            assertEquals(Verdict.TRANSIENT_FORMAT, second.getVerdict());
            assertEquals("transient_format", second.getMessageCode());
            assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void optionalLinksAllowStableCallbacksWithoutForcedLogin() {
        ProbeStore probes = store();
        ProbeScope scope = scope("optional");
        assertTrue(ProbeActivationPolicy.isSuccessful(record(probes, scope, 1, "oidc", null, false, false), false));
        assertEquals(Verdict.STABLE_CONFIRMED, record(probes, scope, 2, "oidc", null, false, false).getVerdict());
        assertTrue(ProbeActivationPolicy.isSuccessful(probes.read(scope), false));
    }

    @Test
    public void missingRequiredClaimOnEitherRunCannotBecomePassingScopedProbe() {
        var missing = new RequiredClaimResult(false,
                java.util.List.of(new RequiredClaimResult.Diagnostic("mail", "Work email", true, false, "missing_or_empty")));
        var present = new RequiredClaimResult(true,
                java.util.List.of(new RequiredClaimResult.Diagnostic("mail", "Work email", true, true, "present")));
        for (int missingRun : new int[] { 1, 2 }) {
            ProbeStore probes = store();
            ProbeScope scope = scope("required-claims");
            ProbePayload payload = new ProbePayload("subject", "same@example.test", null, true);
            probes.recordScoped(scope, 1, "oidc", null, payload, true, missingRun == 1 ? missing : present);
            var second = probes.recordScoped(scope, 2, "oidc", null, payload, true, missingRun == 2 ? missing : present);
            assertEquals("required_claims_missing", second.getMessageCode());
            assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void parallelScopedFirstCallbacksHaveOneWinnerAndOneUsablePair() throws Exception {
        ProbeStore probes = store();
        ProbeScope scope = scope("parallel");
        var workers = java.util.concurrent.Executors.newFixedThreadPool(8);
        try {
            var calls = new java.util.ArrayList<java.util.concurrent.Callable<Boolean>>();
            for (int i = 0; i < 24; i++) calls.add(() -> record(probes, scope, 1, "oidc", null, true, true) != null);
            int winners = 0;
            for (var result : workers.invokeAll(calls)) if (result.get()) winners++;
            assertEquals(1, winners);
            assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
            assertTrue(ProbeActivationPolicy.isSuccessful(record(probes, scope, 2, "oidc", null, true, true), true));
            assertNull(record(probes, scope, 2, "oidc", null, true, true));
        } finally {
            workers.shutdownNow();
        }
    }

    @Test
    public void overlappingCallbacksCannotReplaceSecondRunVerdictWithFirstRun() throws Exception {
        for (boolean strict : new boolean[] {false, true}) {
            for (boolean sameUser : new boolean[] {false, true}) {
                ProbeScope scope = scope("overlap");
                String proofKey = "idp-setup-probe-first:" + scope.storageKey();
                var published = new java.util.concurrent.CountDownLatch(1);
                var resumeFirst = new java.util.concurrent.CountDownLatch(1);
                Map<String, Map<String, String>> values = new ConcurrentHashMap<>() {
                    @Override public Map<String, String> put(String key, Map<String, String> value) {
                        var previous = super.put(key, value);
                        if (key.equals(proofKey)) {
                            published.countDown();
                            try {
                                if (!resumeFirst.await(5, java.util.concurrent.TimeUnit.SECONDS))
                                    throw new AssertionError("Second callback did not complete");
                            } catch (InterruptedException interrupted) {
                                Thread.currentThread().interrupt(); throw new AssertionError(interrupted);
                            }
                        }
                        return previous;
                    }
                };
                ProbeStore probes = store(values);
                var worker = java.util.concurrent.Executors.newSingleThreadExecutor();
                var first = worker.submit(() -> record(probes, scope, 1, "oidc", null, true, strict));
                try {
                    assertTrue("First proof was not published", published.await(5, java.util.concurrent.TimeUnit.SECONDS));
                    var second = probes.recordScoped(scope, 2, "oidc", null,
                            new ProbePayload("stable-subject", sameUser ? "same@example.test" : "other@example.test", null, true), strict);
                    assertEquals(sameUser ? Verdict.STABLE_CONFIRMED : Verdict.DIFFERENT_USER, second.getVerdict());
                    resumeFirst.countDown();
                    first.get(5, java.util.concurrent.TimeUnit.SECONDS);
                    assertEquals("The completed second run must survive the first callback's return",
                            sameUser ? Verdict.STABLE_CONFIRMED : Verdict.DIFFERENT_USER, probes.read(scope).getVerdict());
                    assertEquals(sameUser, ProbeActivationPolicy.isSuccessful(probes.read(scope), strict));
                    assertNull(record(probes, scope, 1, "oidc", null, true, strict));
                    assertNull(record(probes, scope, 2, "oidc", null, true, strict));
                } finally {
                    resumeFirst.countDown(); worker.shutdownNow();
                }
            }
        }
    }

    private static ProbeScope scope(String generation) {
        return new ProbeScope("realm", "link", 1, generation, "provider", "a".repeat(64));
    }

    private static IdentityProviderSetupProbeResult record(ProbeStore store, ProbeScope scope, int run,
            String type, String actualFormat, boolean forced, boolean strict) {
        return store.recordScoped(scope, run, type, PERSISTENT,
                new ProbePayload("stable-subject", "same@example.test", actualFormat, forced), strict);
    }

    private static ProbeStore store() {
        return store(new ConcurrentHashMap<>());
    }

    private static ProbeStore store(Map<String, Map<String, String>> values) {
        SingleUseObjectProvider memory = (SingleUseObjectProvider) Proxy.newProxyInstance(
                SingleUseObjectProvider.class.getClassLoader(), new Class<?>[] { SingleUseObjectProvider.class },
                (proxy, method, args) -> switch (method.getName()) {
                    case "get" -> values.get(args[0]);
                    case "contains" -> values.containsKey(args[0]);
                    case "putIfAbsent" -> values.putIfAbsent((String) args[0], Map.of()) == null;
                    case "remove" -> values.remove(args[0]);
                    case "put" -> { values.put((String) args[0], new HashMap<>((Map<String, String>) args[2])); yield null; }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        KeycloakSession session = (KeycloakSession) Proxy.newProxyInstance(
                KeycloakSession.class.getClassLoader(), new Class<?>[] { KeycloakSession.class },
                (proxy, method, args) -> {
                    if (method.getName().equals("getProvider") && args[0] == SingleUseObjectProvider.class) return memory;
                    throw new UnsupportedOperationException(method.getName());
                });
        return new ProbeStore(session);
    }
}
