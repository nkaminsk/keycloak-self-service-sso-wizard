package us.illimite.keycloak.idpsetup.models.probes;

import java.util.List;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;

/** Bounded recipient-only preview; never used as a test proof or an audit payload. */
public record ProbeDetails(int run, int recordedAt, String identitySource, String userId,
        List<Source> sources, boolean truncated, String verdict, String messageCode) {
    public ProbeDetails { sources = List.copyOf(sources); }
    public record Claim(String name, String friendlyName, String valueJson) {}
    public record Source(String label, List<Claim> claims) { public Source { claims = List.copyOf(claims); } }
    public static final int MAX_BYTES = 65536;

    public ProbeDetails withResult(IdentityProviderSetupProbeResult result) {
        return new ProbeDetails(run, result.getRecordedAt(), identitySource, userId, sources, truncated,
                result.getVerdict().name(), result.getMessageCode());
    }
}
