package us.illimite.keycloak.idpsetup.models.profiles;

import java.nio.charset.StandardCharsets;

/** Frozen profile rules and realm-approved extras copied into an invitation. */
public record EffectiveSetupPolicy(String profileId, int profileRevision, SetupPolicy policy,
        String policySnapshotJson, String policyHash, int ttlSeconds) {
    public EffectiveSetupPolicy {
        if (policy == null || policySnapshotJson == null || policySnapshotJson.getBytes(StandardCharsets.UTF_8).length > SetupPolicy.MAX_JSON_BYTES
                || !policy.canonicalJson().equals(policySnapshotJson) || !policy.hash().equals(policyHash)
                || ttlSeconds < 1 || ttlSeconds > policy.maxTtlSeconds()) throw SetupPolicy.invalid();
    }
    public static EffectiveSetupPolicy of(String id, int revision, SetupPolicy policy, int ttl) {
        return new EffectiveSetupPolicy(id, revision, policy, policy.canonicalJson(), policy.hash(), ttl);
    }

}
