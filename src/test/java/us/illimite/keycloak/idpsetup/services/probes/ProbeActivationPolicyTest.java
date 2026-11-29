package us.illimite.keycloak.idpsetup.services.probes;

import static org.junit.Assert.assertThrows;

import org.junit.Test;
import org.keycloak.common.util.Time;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult.Verdict;

public class ProbeActivationPolicyTest {
    @Test
    public void strictLinkRejectsRiskBypassWithoutTwoSuccessfulTests() {
        for (Verdict verdict : Verdict.values()) {
            IdentityProviderSetupProbeResult result = confirmed();
            result.setVerdict(verdict);
            if (verdict != Verdict.STABLE_CONFIRMED) reject(result);
        }
        reject(null);
        IdentityProviderSetupProbeResult first = confirmed();
        first.setRun(1);
        reject(first);
        IdentityProviderSetupProbeResult unexpectedRun = confirmed();
        unexpectedRun.setRun(3);
        reject(unexpectedRun);
    }

    @Test
    public void strictLinkRequiresFreshAvailableMatchingSubjects() {
        IdentityProviderSetupProbeResult unavailable = confirmed();
        unavailable.setAvailable(false);
        reject(unavailable);
        IdentityProviderSetupProbeResult stale = confirmed();
        stale.setRecordedAt(Time.currentTime() - 901);
        reject(stale);
        IdentityProviderSetupProbeResult undated = confirmed();
        undated.setRecordedAt(null);
        reject(undated);
        IdentityProviderSetupProbeResult future = confirmed();
        future.setRecordedAt(Time.currentTime() + 60);
        reject(future);
        IdentityProviderSetupProbeResult mismatch = confirmed();
        mismatch.setSubjectStable(false);
        reject(mismatch);
        IdentityProviderSetupProbeResult differentUser = confirmed();
        differentUser.setSameUser(false);
        reject(differentUser);
    }

    @Test
    public void strictLinkAcceptsStablePairWithoutTreatingMissingEmailAsDifferentUser() {
        ProbeActivationPolicy.requireSafeOrAcknowledged(confirmed(), false, true);
    }

    @Test
    public void optionalLinkStillAllowsExplicitRiskAndSingleOidcTest() {
        ProbeActivationPolicy.requireSafeOrAcknowledged(null, true, false);
        IdentityProviderSetupProbeResult first = confirmed();
        first.setVerdict(Verdict.STABLE_LIKELY);
        first.setRun(1);
        ProbeActivationPolicy.requireSafeOrAcknowledged(first, false, false);
    }

    @Test
    public void updateLinksIgnoreRiskAcknowledgementAndRequireASuccessfulTest() {
        IdentityProviderSetupProbeResult suspect = confirmed();
        suspect.setVerdict(Verdict.SUSPECT);
        for (IdentityProviderSetupProbeResult untested : java.util.Arrays.asList(null, suspect)) {
            assertThrows(ProbeActivationPolicy.UpdateTestRequiredException.class,
                    () -> ProbeActivationPolicy.requireActivationProof(untested, true, false, true));
        }
        IdentityProviderSetupProbeResult oidcFirst = confirmed();
        oidcFirst.setVerdict(Verdict.STABLE_LIKELY);
        oidcFirst.setRun(1);
        ProbeActivationPolicy.requireActivationProof(oidcFirst, false, false, true);
        // Strict update links keep the stronger two-test requirement.
        assertThrows(ProbeActivationPolicy.TwoSuccessfulTestsRequiredException.class,
                () -> ProbeActivationPolicy.requireActivationProof(oidcFirst, true, true, true));
        // Create links keep the explicit-risk path.
        ProbeActivationPolicy.requireActivationProof(null, true, false, false);
    }

    private static void reject(IdentityProviderSetupProbeResult result) {
        assertThrows(ProbeActivationPolicy.TwoSuccessfulTestsRequiredException.class,
                () -> ProbeActivationPolicy.requireSafeOrAcknowledged(result, true, true));
    }

    private static IdentityProviderSetupProbeResult confirmed() {
        IdentityProviderSetupProbeResult result = new IdentityProviderSetupProbeResult();
        result.setAvailable(true);
        result.setRun(2);
        result.setVerdict(Verdict.STABLE_CONFIRMED);
        result.setSubjectStable(true);
        result.setRecordedAt(Time.currentTime());
        return result;
    }
}
