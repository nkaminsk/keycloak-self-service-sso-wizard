/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import org.keycloak.common.util.Base64Url;

/** Domain-separated, versioned hashes for public capabilities and browser-session secrets. */
public final class TokenHasher {

    private TokenHasher() {
    }

    public static String capability(String raw) {
        return hash("cap-v1", raw);
    }

    public static String session(String raw) {
        return hash("session-v1", raw);
    }

    public static String csrf(String raw) {
        return hash("csrf-v1", raw);
    }

    public static String hash(String domain, String raw) {
        if (domain == null || raw == null) {
            throw new IllegalArgumentException("Hash domain and value are required");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain.getBytes(StandardCharsets.US_ASCII));
            digest.update((byte) 0);
            return Base64Url.encode(digest.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
