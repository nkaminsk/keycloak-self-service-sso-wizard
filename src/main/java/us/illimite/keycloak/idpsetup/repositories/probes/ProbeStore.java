/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.repositories.probes;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.keycloak.broker.saml.SAMLIdentityProviderFactory;
import org.keycloak.common.util.Base64Url;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.models.probes.ProbeDetails;
import us.illimite.keycloak.idpsetup.models.probes.ProbePayload;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.models.profiles.RequiredClaimResult;

/** Stores equality hashes only until comparison, then a PII-free verdict for at most fifteen minutes. */
public class ProbeStore {
    private static final String PROBE_FIRST_KEY_PREFIX = "idp-setup-probe-first:";
    private static final String PROBE_RESULT_KEY_PREFIX = "idp-setup-probe-result:";
    private static final int PROBE_TTL_SECONDS = 15 * 60;

    private final KeycloakSession session;

    public ProbeStore(KeycloakSession session) {
        this.session = session;
    }

    /** Records only the run named by the consumed original OAuth state. */
    public IdentityProviderSetupProbeResult recordScoped(ProbeScope scope, int run, String providerType,
            String configNameIdFormat, ProbePayload payload, boolean strict) {
        return recordScoped(scope, run, providerType, configNameIdFormat, payload, strict, null);
    }

    public IdentityProviderSetupProbeResult recordScoped(ProbeScope scope, int run, String providerType,
            String configNameIdFormat, ProbePayload payload, boolean strict,
            RequiredClaimResult requiredClaims) {
        return recordScoped(scope, run, providerType, configNameIdFormat, payload, strict, requiredClaims, null);
    }

    public IdentityProviderSetupProbeResult recordScoped(ProbeScope scope, int run, String providerType,
            String configNameIdFormat, ProbePayload payload, boolean strict,
            RequiredClaimResult requiredClaims, ProbeDetails details) {
        if (run != 1 && run != 2) throw new IllegalArgumentException("Invalid probe run");
        SingleUseObjectProvider values = singleUseStore();
        String key = scope.storageKey();
        String claim = PROBE_FIRST_KEY_PREFIX + key + ":claim";
        String proofKey = PROBE_FIRST_KEY_PREFIX + key;
        Map<String, String> first;
        Map<String, String> proof = null;
        if (run == 1) {
            if (!values.putIfAbsent(claim, PROBE_TTL_SECONDS)) return null;
            first = null;
        } else {
            if (!values.contains(claim)) return null;
            first = values.remove(proofKey);
            if (first == null) return null;
        }
        IdentityProviderSetupProbeResult result = new IdentityProviderSetupProbeResult();
        result.setAvailable(true);
        result.setProviderType(providerType);
        result.setRun(run);
        result.setRecordedAt(Time.currentTime());
        if (payload.subject() == null || payload.subject().isBlank()) {
            result.setVerdict(IdentityProviderSetupProbeResult.Verdict.SUSPECT);
            result.setMessageCode("invalid_identifier");
        } else {
            boolean transientFormat = SAMLIdentityProviderFactory.PROVIDER_ID.equals(providerType)
                    && payload.samlNameIdPrincipal()
                    && (JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get().equals(configNameIdFormat)
                        || JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get().equals(payload.actualNameIdFormat()));
            if (run == 1) {
                evaluateFirstLogin(result, providerType, !payload.samlNameIdPrincipal() ? null : transientFormat
                        ? JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get() : configNameIdFormat);
                proof = new HashMap<>();
                putIfPresent(proof, "subject", hashValue(payload.subject()));
                putIfPresent(proof, "email", hashValue(payload.email()));
                proof.put("transientFormat", Boolean.toString(transientFormat));
                proof.put("forcedReauthentication", Boolean.toString(payload.forcedReauthentication()));
                if (requiredClaims != null) proof.put("requiredClaimsPassed", Boolean.toString(requiredClaims.passed()));
            } else if (transientFormat || Boolean.parseBoolean(first.get("transientFormat"))) {
                result.setVerdict(IdentityProviderSetupProbeResult.Verdict.TRANSIENT_FORMAT);
                result.setMessageCode("transient_format");
            } else if (strict && !Boolean.parseBoolean(first.get("forcedReauthentication"))) {
                result.setVerdict(IdentityProviderSetupProbeResult.Verdict.SUSPECT);
                result.setMessageCode("first_login_reauthentication_required");
            } else if (strict && !payload.forcedReauthentication()) {
                result.setVerdict(IdentityProviderSetupProbeResult.Verdict.SUSPECT);
                result.setMessageCode("second_login_reauthentication_required");
            } else {
                evaluateSecondLogin(result, first, payload.subject(), payload.email());
            }
        }
        if (requiredClaims != null) {
            boolean passed = requiredClaims.passed() && (run != 2
                    || Boolean.parseBoolean(first.get("requiredClaimsPassed")));
            result.setRequiredClaimsPassed(passed);
            result.setRequiredClaimDiagnostics(requiredClaims.diagnostics());
            if (!passed) {
                result.setVerdict(IdentityProviderSetupProbeResult.Verdict.SUSPECT);
                result.setMessageCode("required_claims_missing");
            }
        }
        if (details != null && details.run() == run) {
            try { new ProbeDetailsStore(session).record(scope, details.withResult(result)); }
            catch (RuntimeException ignored) { /* Preview availability cannot change the proof verdict. */ }
        }
        storeResult(key, result);
        // Publish run-one proof last: consuming it permits run two to replace the result permanently.
        if (proof != null) values.put(proofKey, PROBE_TTL_SECONDS, proof);
        return result;
    }

    public IdentityProviderSetupProbeResult read(ProbeScope scope) { return readResult(scope.storageKey()); }

    public void remove(ProbeScope scope) {
        new ProbeDetailsStore(session).remove(scope);
        SingleUseObjectProvider values = singleUseStore();
        String key = scope.storageKey();
        values.remove(PROBE_FIRST_KEY_PREFIX + key);
        values.remove(PROBE_FIRST_KEY_PREFIX + key + ":claim");
        values.remove(PROBE_RESULT_KEY_PREFIX + key);
    }

    private IdentityProviderSetupProbeResult readResult(String scopeKey) {
        Map<String, String> stored = singleUseStore().get(PROBE_RESULT_KEY_PREFIX + scopeKey);
        if (stored == null) {
            IdentityProviderSetupProbeResult empty = new IdentityProviderSetupProbeResult();
            empty.setVerdict(IdentityProviderSetupProbeResult.Verdict.NONE);
            return empty;
        }
        IdentityProviderSetupProbeResult result = new IdentityProviderSetupProbeResult();
        result.setAvailable(true);
        result.setRun(parseInt(stored.get("run")));
        result.setProviderType(stored.get("providerType"));
        result.setVerdict(IdentityProviderSetupProbeResult.Verdict.valueOf(
                Optional.ofNullable(stored.get("verdict"))
                        .orElse(IdentityProviderSetupProbeResult.Verdict.NONE.name())));
        result.setSubjectStable(parseBoolean(stored.get("subjectStable")));
        result.setSameUser(parseBoolean(stored.get("sameUser")));
        result.setMessageCode(stored.get("messageCode"));
        result.setRecordedAt(parseNullableInt(stored.get("recordedAt")));
        result.setRequiredClaimsPassed(parseBoolean(stored.get("requiredClaimsPassed")));
        int diagnosticCount = Math.min(32, parseInt(stored.get("requiredClaimCount")));
        if (diagnosticCount > 0) {
            java.util.List<RequiredClaimResult.Diagnostic> diagnostics = new java.util.ArrayList<>();
            for (int i = 0; i < diagnosticCount; i++) {
                String prefix = "requiredClaim." + i + ".";
                diagnostics.add(new RequiredClaimResult.Diagnostic(stored.get(prefix + "id"),
                        stored.get(prefix + "label"), Boolean.parseBoolean(stored.get(prefix + "required")),
                        Boolean.parseBoolean(stored.get(prefix + "present")), stored.get(prefix + "code")));
            }
            result.setRequiredClaimDiagnostics(java.util.List.copyOf(diagnostics));
        }
        return result;
    }

    static void evaluateFirstLogin(IdentityProviderSetupProbeResult result,
            String providerType, String configNameIdFormat) {
        boolean saml = SAMLIdentityProviderFactory.PROVIDER_ID.equals(providerType);
        if (saml && JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get().equals(configNameIdFormat)) {
            result.setVerdict(IdentityProviderSetupProbeResult.Verdict.TRANSIENT_FORMAT);
            result.setMessageCode("transient_format");
        } else if (!saml) {
            result.setVerdict(IdentityProviderSetupProbeResult.Verdict.STABLE_LIKELY);
            result.setMessageCode("oidc_stable_likely");
        } else {
            result.setVerdict(IdentityProviderSetupProbeResult.Verdict.SUSPECT);
            result.setMessageCode("second_login_required");
        }
    }

    static void evaluateSecondLogin(IdentityProviderSetupProbeResult result, Map<String, String> first,
            String subject, String email) {
        String firstSubjectHash = first.get("subject");
        String firstEmailHash = first.get("email");
        String secondSubjectHash = hashValue(subject);
        String secondEmailHash = hashValue(email);
        Boolean sameUser = firstEmailHash != null && secondEmailHash != null
                ? firstEmailHash.equals(secondEmailHash) : null;
        result.setSameUser(sameUser);
        if (Boolean.FALSE.equals(sameUser)) {
            result.setVerdict(IdentityProviderSetupProbeResult.Verdict.DIFFERENT_USER);
            result.setMessageCode("different_user");
            return;
        }
        boolean stable = firstSubjectHash != null && firstSubjectHash.equals(secondSubjectHash);
        result.setSubjectStable(stable);
        result.setVerdict(stable ? IdentityProviderSetupProbeResult.Verdict.STABLE_CONFIRMED
                : IdentityProviderSetupProbeResult.Verdict.TRANSIENT_CONFIRMED);
        result.setMessageCode(stable ? "stable_confirmed" : "transient_confirmed");
    }

    static Map<String, String> toPersistedResult(IdentityProviderSetupProbeResult result, int recordedAt) {
        Map<String, String> notes = new HashMap<>();
        notes.put("run", Integer.toString(result.getRun()));
        notes.put("recordedAt", Integer.toString(recordedAt));
        putIfPresent(notes, "providerType", result.getProviderType());
        putIfPresent(notes, "verdict", result.getVerdict() == null ? null : result.getVerdict().name());
        if (result.getSubjectStable() != null) notes.put("subjectStable", result.getSubjectStable().toString());
        if (result.getSameUser() != null) notes.put("sameUser", result.getSameUser().toString());
        putIfPresent(notes, "messageCode", result.getMessageCode());
        if (result.getRequiredClaimsPassed() != null)
            notes.put("requiredClaimsPassed", result.getRequiredClaimsPassed().toString());
        if (result.getRequiredClaimDiagnostics() != null) {
            notes.put("requiredClaimCount", Integer.toString(result.getRequiredClaimDiagnostics().size()));
            for (int i = 0; i < result.getRequiredClaimDiagnostics().size(); i++) {
                var diagnostic = result.getRequiredClaimDiagnostics().get(i);
                String prefix = "requiredClaim." + i + ".";
                notes.put(prefix + "id", diagnostic.id());
                notes.put(prefix + "label", diagnostic.label());
                notes.put(prefix + "required", Boolean.toString(diagnostic.required()));
                notes.put(prefix + "present", Boolean.toString(diagnostic.present()));
                notes.put(prefix + "code", diagnostic.code());
            }
        }
        return notes;
    }

    private void storeResult(String scopeKey, IdentityProviderSetupProbeResult result) {
        SingleUseObjectProvider singleUse = singleUseStore();
        String key = PROBE_RESULT_KEY_PREFIX + scopeKey;
        singleUse.remove(key);
        singleUse.put(key, PROBE_TTL_SECONDS, toPersistedResult(result, result.getRecordedAt()));
    }

    private SingleUseObjectProvider singleUseStore() {
        return session.getProvider(SingleUseObjectProvider.class);
    }

    static String hashValue(String value) {
        if (value == null || value.isEmpty()) return null;
        try {
            return Base64Url.encode(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private static void putIfPresent(Map<String, String> map, String key, String value) {
        if (value != null && !value.isEmpty()) map.put(key, value);
    }

    private static int parseInt(String value) {
        Integer parsed = parseNullableInt(value);
        return parsed == null ? 0 : parsed;
    }

    private static Integer parseNullableInt(String value) {
        try { return value == null ? null : Integer.valueOf(value); }
        catch (NumberFormatException e) { return null; }
    }

    private static Boolean parseBoolean(String value) {
        return value == null ? null : Boolean.valueOf(value);
    }
}
