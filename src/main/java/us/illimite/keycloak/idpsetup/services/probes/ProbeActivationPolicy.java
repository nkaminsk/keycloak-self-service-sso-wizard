/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.services.probes;

import jakarta.ws.rs.core.Response.Status;
import org.keycloak.common.util.Time;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;

/** Requires either a successful stability verdict or an explicit untested-risk acknowledgement. */
public final class ProbeActivationPolicy {
    private ProbeActivationPolicy() {
    }

    public static boolean isSuccessful(IdentityProviderSetupProbeResult result) {
        return result != null && (result.getVerdict() == IdentityProviderSetupProbeResult.Verdict.STABLE_CONFIRMED
                || result.getVerdict() == IdentityProviderSetupProbeResult.Verdict.STABLE_LIKELY);
    }

    public static void requireSafeOrAcknowledged(IdentityProviderSetupProbeResult result, boolean acknowledged) {
        requireSafeOrAcknowledged(result, acknowledged, false);
    }

    public static boolean isSuccessful(IdentityProviderSetupProbeResult result, boolean requireTwoSuccessfulTests) {
        if (!requireTwoSuccessfulTests) return isSuccessful(result);
        int now = Time.currentTime();
        return result != null && result.isAvailable() && result.getRun() == 2
                && result.getVerdict() == IdentityProviderSetupProbeResult.Verdict.STABLE_CONFIRMED
                && Boolean.TRUE.equals(result.getSubjectStable())
                && !Boolean.FALSE.equals(result.getSameUser())
                && result.getRecordedAt() != null && result.getRecordedAt() <= now
                && (long) now - result.getRecordedAt() < 900;
    }

    public static void requireSafeOrAcknowledged(
            IdentityProviderSetupProbeResult result, boolean acknowledged, boolean requireTwoSuccessfulTests) {
        if (requireTwoSuccessfulTests) {
            if (!isSuccessful(result, true)) throw new TwoSuccessfulTestsRequiredException();
        } else if (!isSuccessful(result) && !acknowledged) {
            throw new UntestedRiskRequiredException();
        }
    }

    /**
     * Update links replace a live connection's trust material for every user already linked to it, so they never
     * accept an untested-risk acknowledgement. Create links keep the explicit acknowledgement path.
     */
    public static void requireActivationProof(IdentityProviderSetupProbeResult result, boolean acknowledged,
            boolean requireTwoSuccessfulTests, boolean securityUpdate) {
        if (securityUpdate && !requireTwoSuccessfulTests && !isSuccessful(result)) {
            throw new UpdateTestRequiredException();
        }
        requireSafeOrAcknowledged(result, acknowledged && !securityUpdate, requireTwoSuccessfulTests);
    }

    public static final class UpdateTestRequiredException extends IdentityProviderSetupException {
        public UpdateTestRequiredException() {
            super("update_test_required",
                    "Updating an existing connection requires a current successful sign-in test", Status.CONFLICT);
        }
    }

    public static final class TwoSuccessfulTestsRequiredException extends IdentityProviderSetupException {
        public TwoSuccessfulTestsRequiredException() {
            super("two_successful_tests_required",
                    "This setup link requires two current successful sign-in tests as the same user", Status.CONFLICT);
        }
    }

    public static final class UntestedRiskRequiredException extends IdentityProviderSetupException {
        public UntestedRiskRequiredException() {
            super("untested_risk_acknowledgement_required",
                    "Activation without a successful test requires explicit risk acknowledgement", Status.CONFLICT);
        }
    }
}
