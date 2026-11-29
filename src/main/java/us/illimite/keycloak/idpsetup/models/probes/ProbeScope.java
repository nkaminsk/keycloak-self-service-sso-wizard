/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.models.probes;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/** The exact configuration revision authorized to receive one pair of test results. */
public record ProbeScope(String realmId, String linkId, long draftRevision, String generation,
        String providerInternalId, String configurationDigest) {
    public ProbeScope {
        if (!identifier(realmId) || !identifier(linkId) || draftRevision < 1 || !identifier(generation)
                || !identifier(providerInternalId) || configurationDigest == null
                || !configurationDigest.matches("[a-f0-9]{64}")) {
            throw new IllegalArgumentException("Invalid setup probe scope");
        }
    }

    public String storageKey() {
        return digest(realmId + "\0" + linkId + "\0" + draftRevision + "\0" + generation + "\0"
                + providerInternalId + "\0" + configurationDigest);
    }

    public static String digest(String value) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException unavailable) { throw new IllegalStateException(unavailable); }
    }

    private static boolean identifier(String value) { return value != null && value.matches("[A-Za-z0-9_-]{1,128}"); }
}
