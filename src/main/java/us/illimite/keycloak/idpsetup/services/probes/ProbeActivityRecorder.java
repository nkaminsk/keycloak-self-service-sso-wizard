package us.illimite.keycloak.idpsetup.services.probes;

import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService;

/** Record a consumed probe verdict without retaining any subject, email, or claim values. */
public final class ProbeActivityRecorder {
    private final KeycloakSession session;
    public ProbeActivityRecorder(KeycloakSession session) { this.session = session; }

    public void record(IdentityProviderSetupLink link, ProbeScope scope, IdentityProviderSetupProbeResult result) {
        if (result == null || !result.isAvailable() || "second_login_required".equals(result.getMessageCode())) return;
        boolean passed = ProbeActivationPolicy.isSuccessful(result, link.isRequireTwoSuccessfulTests());
        // A valid first OIDC sign-in is intermediate for a two-sign-in policy.
        if (!passed && result.getRun() == 1 && ProbeActivationPolicy.isSuccessful(result)) return;
        String category = passed ? null : failureCategory(result);
        var links = new SetupLinkRepository(session);
        if (!links.tryRecordProbeFeedback(scope, passed ? null : "probe_" + category)) return;
        if (passed && !links.tryMarkProbeSucceeded(scope)) return;
        new SetupAuditService(session).recordForLink(link,
                passed ? SetupAuditEventType.TEST_SUCCEEDED : SetupAuditEventType.TEST_FAILED, null,
                passed ? SetupAuditService.Outcome.SUCCESS : SetupAuditService.Outcome.FAILED, category);
    }

    private static String failureCategory(IdentityProviderSetupProbeResult result) {
        if (result.getMessageCode() == null) return "test_failed";
        return switch (result.getMessageCode()) {
            case "invalid_identifier", "transient_format", "first_login_reauthentication_required",
                    "second_login_reauthentication_required", "required_claims_missing", "transient_confirmed", "different_user" -> result.getMessageCode();
            default -> "test_failed";
        };
    }
}
