/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.config;

import java.util.Base64;
import java.util.Set;

import us.illimite.keycloak.idpsetup.services.integrations.WebhookTargets;

/** Operator-supplied settings for realm notification webhooks. */
public final class WebhookConfiguration {
    private static final String ENCRYPTION_KEY = "KC_IDP_SETUP_WEBHOOK_ENCRYPTION_KEY";
    private static final String ORIGINS = "KC_IDP_SETUP_WEBHOOK_ORIGINS";

    private WebhookConfiguration() {}

    public static boolean hasEncryptionKeySetting() {
        return System.getenv(ENCRYPTION_KEY) != null;
    }

    public static byte[] encryptionKey() {
        return decodeEncryptionKey(System.getenv(ENCRYPTION_KEY));
    }

    static byte[] decodeEncryptionKey(String configured) {
        if (configured == null) throw new IllegalStateException("Webhook encryption key required");
        byte[] key;
        try {
            key = Base64.getDecoder().decode(configured);
        } catch (IllegalArgumentException invalid) {
            throw new IllegalStateException("Invalid webhook encryption key");
        }
        if (key.length != 32) throw new IllegalStateException("Invalid webhook encryption key");
        return key;
    }

    public static Set<String> approvedOrigins(boolean developmentMode) {
        return WebhookTargets.parseApprovedOrigins(System.getenv(ORIGINS), developmentMode);
    }
}
