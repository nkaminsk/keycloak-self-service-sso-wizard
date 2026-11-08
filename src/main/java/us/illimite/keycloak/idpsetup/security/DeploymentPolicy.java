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
package us.illimite.keycloak.idpsetup.security;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/** Fail-closed deployment switches for security-sensitive setup-link features. */
public record DeploymentPolicy(
        boolean allowRealmWideLinks,
        Set<String> allowedHosts,
        List<String> allowedNetworks,
        boolean developmentMode,
        int setupSessionTtlSeconds) {

    public static final String ALLOW_REALM_WIDE_LINKS = "KC_IDP_SETUP_ALLOW_REALM_WIDE_LINKS";
    public static final String ALLOWED_HOSTS = "KC_IDP_SETUP_ALLOWED_HOSTS";
    public static final String ALLOWED_NETWORKS = "KC_IDP_SETUP_ALLOWED_NETWORKS";
    public static final String DEVELOPMENT_MODE = "KC_IDP_SETUP_DEVELOPMENT_MODE";
    public static final String SETUP_SESSION_TTL_SECONDS = "KC_IDP_SETUP_SESSION_TTL_SECONDS";
    public static final String RATE_LIMIT_HMAC_KEY = "KC_IDP_SETUP_RATE_LIMIT_HMAC_KEY";
    public static final String EXPIRED_RETENTION_DAYS = "KC_IDP_SETUP_EXPIRED_RETENTION_DAYS";
    public int expiredRetentionDays() { return boundedDays(EXPIRED_RETENTION_DAYS, 14); }

    public static final String TERMINAL_RETENTION_DAYS = "KC_IDP_SETUP_TERMINAL_RETENTION_DAYS";
    public static final String AUDIT_RETENTION_DAYS = "KC_IDP_SETUP_AUDIT_RETENTION_DAYS";
    public static final String EXCHANGE_RATE_LIMIT = "KC_IDP_SETUP_EXCHANGE_RATE_LIMIT";
    public static final String SESSION_RATE_LIMIT = "KC_IDP_SETUP_SESSION_RATE_LIMIT";
    public static final String SESSION_ADDRESS_RATE_LIMIT = "KC_IDP_SETUP_SESSION_ADDRESS_RATE_LIMIT";

    private static final int DEFAULT_SESSION_TTL_SECONDS = 1_800;
    private static final int MAX_SESSION_TTL_SECONDS = 3_600;
    private static final byte[] DEVELOPMENT_HMAC_KEY = developmentHmacKey();

    public DeploymentPolicy {
        allowedHosts = allowedHosts == null ? Set.of() : Set.copyOf(allowedHosts);
        allowedNetworks = allowedNetworks == null ? List.of() : List.copyOf(allowedNetworks);
        setupSessionTtlSeconds = Math.max(60, Math.min(setupSessionTtlSeconds, MAX_SESSION_TTL_SECONDS));
    }

    public DeploymentPolicy(boolean allowRealmWideLinks) {
        this(allowRealmWideLinks, Set.of(), List.of(), false, DEFAULT_SESSION_TTL_SECONDS);
    }

    public DeploymentPolicy(boolean allowRealmWideLinks, Set<String> allowedHosts,
            List<String> allowedNetworks, boolean developmentMode) {
        this(allowRealmWideLinks, allowedHosts, allowedNetworks, developmentMode,
                DEFAULT_SESSION_TTL_SECONDS);
    }

    public static DeploymentPolicy fromEnvironment() {
        return new DeploymentPolicy(
                Boolean.parseBoolean(System.getenv().getOrDefault(ALLOW_REALM_WIDE_LINKS, "true")),
                csv(System.getenv(ALLOWED_HOSTS)).stream()
                        .map(value -> value.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet()),
                csv(System.getenv(ALLOWED_NETWORKS)),
                Boolean.parseBoolean(System.getenv().getOrDefault(DEVELOPMENT_MODE, "false")),
                integerEnvironment(SETUP_SESSION_TTL_SECONDS, DEFAULT_SESSION_TTL_SECONDS));
    }

    public boolean permitsRealmWide(SetupLinkActor actor) {
        return allowRealmWideLinks && actor != null && actor.platformAdmin();
    }

    public byte[] rateLimitHmacKey() {
        return requireRateLimitHmacKey(System.getenv(RATE_LIMIT_HMAC_KEY), developmentMode);
    }

    static byte[] requireRateLimitHmacKey(String configured, boolean developmentMode) {
        if (isValidRateLimitHmacKey(configured)) {
            return configured.getBytes(StandardCharsets.UTF_8);
        }
        if (developmentMode) return DEVELOPMENT_HMAC_KEY.clone();
        throw new IllegalStateException(RATE_LIMIT_HMAC_KEY
                + " must contain at least 32 random bytes in production");
    }

    /** Shared admission and status check; operators must still generate a random key. */
    public static boolean isValidRateLimitHmacKey(String configured) {
        return configured != null && configured.getBytes(StandardCharsets.UTF_8).length >= 32
                && configured.chars().distinct().count() >= 8;
    }

    public int terminalRetentionDays() {
        return boundedDays(TERMINAL_RETENTION_DAYS, 90);
    }

    public int auditRetentionDays() {
        return boundedDays(AUDIT_RETENTION_DAYS, 365);
    }

    public int exchangeRateLimit() {
        return boundedLimit(EXCHANGE_RATE_LIMIT, 10);
    }

    /** Requests per minute for one setup session. */
    public int sessionRateLimit() {
        return boundedLimit(SESSION_RATE_LIMIT, 60);
    }

    /** Aggregate setup-session requests per minute from one source address (shared NATs host several setups). */
    public int sessionAddressRateLimit() {
        return boundedLimit(SESSION_ADDRESS_RATE_LIMIT, 600);
    }

    private static List<String> csv(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        return Arrays.stream(value.split(",")).map(String::trim).filter(part -> !part.isEmpty()).toList();
    }

    private static int integerEnvironment(String name, int defaultValue) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private static int boundedDays(String name, int defaultValue) {
        return Math.max(1, Math.min(3650, integerEnvironment(name, defaultValue)));
    }

    private static int boundedLimit(String name, int defaultValue) {
        return Math.max(1, Math.min(10_000, integerEnvironment(name, defaultValue)));
    }

    private static byte[] developmentHmacKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }
}
