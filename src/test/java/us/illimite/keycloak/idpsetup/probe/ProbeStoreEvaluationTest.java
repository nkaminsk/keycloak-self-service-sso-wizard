/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.probe;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupProbeResult.Verdict;

/**
 * Unit tests for the pure transient-identifier verdict logic ({@link ProbeStore#evaluateFirstLogin} /
 * {@link ProbeStore#evaluateSecondLogin}). No Keycloak session or store is involved.
 */
public class ProbeStoreEvaluationTest {

    private static final String SAML = "saml";
    private static final String OIDC = "oidc";
    private static final String TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
    private static final String PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    // ---- Layer 1: single login ----------------------------------------------------------------------------

    @Test
    public void samlTransientFormatIsRejectedFromASingleLogin() {
        assertEquals(Verdict.TRANSIENT_FORMAT, firstLogin(SAML, TRANSIENT).getVerdict());
    }

    @Test
    public void oidcIsStableLikelyFromASingleLogin() {
        // OIDC sub is stable by spec, so a single login is enough to call it likely-stable.
        assertEquals(Verdict.STABLE_LIKELY, firstLogin(OIDC, null).getVerdict());
    }

    @Test
    public void samlPersistentCannotBeConfirmedFromASingleLogin() {
        assertEquals(Verdict.SUSPECT, firstLogin(SAML, PERSISTENT).getVerdict());
    }

    @Test
    public void samlWithoutADeclaredFormatIsSuspect() {
        assertEquals(Verdict.SUSPECT, firstLogin(SAML, null).getVerdict());
    }

    // ---- Layer 3: two logins compared ---------------------------------------------------------------------

    @Test
    public void sameSubjectAndSameEmailIsStableConfirmed() {
        IdentityProviderSetupProbeResult r = secondLogin("subject-A", "alice@corp.example", "subject-A", "alice@corp.example");
        assertEquals(Verdict.STABLE_CONFIRMED, r.getVerdict());
        assertEquals(Boolean.TRUE, r.getSubjectStable());
        assertEquals(Boolean.TRUE, r.getSameUser());
    }

    @Test
    public void changedSubjectForSameEmailIsTransientConfirmed() {
        IdentityProviderSetupProbeResult r = secondLogin("subject-A", "alice@corp.example", "subject-B", "alice@corp.example");
        assertEquals(Verdict.TRANSIENT_CONFIRMED, r.getVerdict());
        assertEquals(Boolean.FALSE, r.getSubjectStable());
        assertEquals(Boolean.TRUE, r.getSameUser());
    }

    @Test
    public void differentEmailMeansDifferentUser() {
        IdentityProviderSetupProbeResult r = secondLogin("subject-A", "alice@corp.example", "subject-A", "bob@corp.example");
        assertEquals(Verdict.DIFFERENT_USER, r.getVerdict());
        assertEquals(Boolean.FALSE, r.getSameUser());
    }

    @Test
    public void sameSubjectWithNoEmailIsStableButUserUnconfirmed() {
        IdentityProviderSetupProbeResult r = secondLogin("subject-A", null, "subject-A", null);
        assertEquals(Verdict.STABLE_CONFIRMED, r.getVerdict());
        assertEquals(Boolean.TRUE, r.getSubjectStable());
        assertNull(r.getSameUser());
    }

    @Test
    public void changedSubjectWithNoEmailIsTransientConfirmed() {
        IdentityProviderSetupProbeResult r = secondLogin("subject-A", null, "subject-B", null);
        assertEquals(Verdict.TRANSIENT_CONFIRMED, r.getVerdict());
        assertEquals(Boolean.FALSE, r.getSubjectStable());
        assertNull(r.getSameUser());
    }

    @Test
    public void verdictMessageCodeIsAlwaysPopulated() {
        // Each verdict carries human guidance for the wizard - never leave it blank.
        assertEquals(true, firstLogin(SAML, TRANSIENT).getMessageCode() != null);
        assertEquals(true, secondLogin("a", "a@a", "a", "a@a").getMessageCode() != null);
    }

    @Test
    public void probePersistenceContainsNoIdentityPayload() {
        IdentityProviderSetupProbeResult result = secondLogin(
                "subject-A", "alice@corp.example", "subject-A", "alice@corp.example");
        Map<String, String> persisted = ProbeStore.toPersistedResult(result, 123);
        assertFalse(persisted.containsKey("subject"));
        assertFalse(persisted.containsKey("username"));
        assertFalse(persisted.containsKey("email"));
        assertFalse(persisted.containsKey("firstName"));
        assertFalse(persisted.containsKey("lastName"));
        assertFalse(persisted.containsKey("attributes"));
    }

    @Test
    public void requiredClaimVerdictPersistsOnlySafeLabelsAndCodes() {
        IdentityProviderSetupProbeResult result = firstLogin(OIDC, null);
        result.setRequiredClaimsPassed(false);
        result.setRequiredClaimDiagnostics(java.util.List.of(
                new us.illimite.keycloak.idpsetup.profile.RequiredClaimEvaluator.Diagnostic(
                        "mail", "Work email", true, false, "missing_or_empty")));
        Map<String, String> persisted = ProbeStore.toPersistedResult(result, 123);
        assertEquals("false", persisted.get("requiredClaimsPassed"));
        assertEquals("Work email", persisted.get("requiredClaim.0.label"));
        assertFalse(persisted.toString().contains("person-secret@example.invalid"));
    }

    @Test
    public void activationWithoutSuccessfulProbeRequiresAcknowledgement() {
        IdentityProviderSetupProbeResult untested = new IdentityProviderSetupProbeResult();
        untested.setVerdict(Verdict.NONE);
        assertThrows(ProbeActivationPolicy.UntestedRiskRequiredException.class,
                () -> ProbeActivationPolicy.requireSafeOrAcknowledged(untested, false));
        ProbeActivationPolicy.requireSafeOrAcknowledged(untested, true);

        IdentityProviderSetupProbeResult stable = new IdentityProviderSetupProbeResult();
        stable.setVerdict(Verdict.STABLE_CONFIRMED);
        assertTrue(ProbeActivationPolicy.isSuccessful(stable));
        ProbeActivationPolicy.requireSafeOrAcknowledged(stable, false);
    }

    // ---- helpers ------------------------------------------------------------------------------------------

    private static IdentityProviderSetupProbeResult firstLogin(String providerType, String configNameIdFormat) {
        IdentityProviderSetupProbeResult result = new IdentityProviderSetupProbeResult();
        ProbeStore.evaluateFirstLogin(result, providerType, configNameIdFormat);
        return result;
    }

    private static IdentityProviderSetupProbeResult secondLogin(String firstSubject, String firstEmail,
            String secondSubject, String secondEmail) {
        // The first login persists only hashes; build that proof the same way the production code does.
        Map<String, String> firstProof = new HashMap<>();
        if (ProbeStore.hashValue(firstSubject) != null) {
            firstProof.put("subject", ProbeStore.hashValue(firstSubject));
        }
        if (ProbeStore.hashValue(firstEmail) != null) {
            firstProof.put("email", ProbeStore.hashValue(firstEmail));
        }
        IdentityProviderSetupProbeResult result = new IdentityProviderSetupProbeResult();
        ProbeStore.evaluateSecondLogin(result, firstProof, secondSubject, secondEmail);
        return result;
    }
}
