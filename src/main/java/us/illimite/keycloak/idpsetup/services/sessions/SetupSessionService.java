/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.services.sessions;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.GeneralSecurityException;
import java.util.function.IntSupplier;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import jakarta.ws.rs.core.Response.Status;

import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Base64Url;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.sessions.SetupSession;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.security.TokenHasher;

/** Invitation exchange and validation for idle-limited setup browser sessions. */
public final class SetupSessionService {

    private static final int MIN_TOKEN_LENGTH = 43;

    public interface Store {
        IdentityProviderSetupLink exchangeCapability(String realmId, String capabilityHash,
                String sessionHash, String csrfHash, int now, int requestedExpiresAt);

        IdentityProviderSetupLink getBySessionTokenHash(String realmId, String sessionHash);

        IdentityProviderSetupLink renewSessionExpiry(String realmId, String sessionHash, int now, int requestedExpiresAt);
    }

    @FunctionalInterface
    public interface TokenGenerator {
        String generate();
    }

    public record ExchangeResult(String sessionToken, String csrfToken, int expiresAt, String contextId) {
    }

    public record RecoveryResult(String csrfToken, int expiresAt, String contextId) {
    }

    public static final class InvalidCapabilityException extends IdentityProviderSetupException {
        public InvalidCapabilityException() {
            super("invalid_setup_session", "Setup session is invalid", Status.NOT_FOUND);
        }
    }

    private final String realmId;
    private final Store store;
    private final TokenGenerator tokens;
    private final int ttlSeconds;

    public SetupSessionService(KeycloakSession session) {
        this(session.getContext().getRealm().getId(), repositoryStore(new SetupLinkRepository(session)),
                () -> SecretGenerator.getInstance().generateBase64SecureId(32).replace("=", ""),
                DeploymentPolicy.fromEnvironment().setupSessionTtlSeconds());
    }

    SetupSessionService(String realmId, Store store, TokenGenerator tokens, int ttlSeconds) {
        this.realmId = realmId;
        this.store = store;
        this.tokens = tokens;
        this.ttlSeconds = ttlSeconds;
    }

    public ExchangeResult exchange(String rawCapability, int now) {
        requireToken(rawCapability);
        String sessionToken = tokens.generate();
        String csrfToken = tokens.generate();
        requireToken(sessionToken);
        requireToken(csrfToken);
        IdentityProviderSetupLink link = store.exchangeCapability(realmId,
                TokenHasher.capability(rawCapability), TokenHasher.session(sessionToken), TokenHasher.csrf(csrfToken),
                now, safeExpiry(now, ttlSeconds));
        if (link == null || link.getSessionExpiresAt() == null) {
            throw new InvalidCapabilityException();
        }
        return new ExchangeResult(sessionToken, csrfToken, link.getSessionExpiresAt(), link.getId());
    }

    public static String capabilityHash(String rawCapability) {
        requireToken(rawCapability);
        return TokenHasher.capability(rawCapability);
    }

    public SetupSession require(String rawSession, int now) {
        return require(rawSession, () -> now);
    }

    public SetupSession require(String rawSession, IntSupplier clock) {
        requireToken(rawSession);
        IdentityProviderSetupLink link = store.getBySessionTokenHash(realmId, TokenHasher.session(rawSession));
        if (!valid(link, clock.getAsInt())) {
            throw new InvalidCapabilityException();
        }
        return new SetupSession(link.getId(), link.getCsrfTokenHash(), link.getSessionExpiresAt());
    }

    public SetupSession requireCsrf(String rawSession, String rawCsrf, int now) {
        return requireCsrf(rawSession, rawCsrf, () -> now);
    }

    public SetupSession requireCsrf(String rawSession, String rawCsrf, IntSupplier clock) {
        SetupSession resolved = require(rawSession, clock);
        if (rawCsrf == null) {
            throw new InvalidCapabilityException();
        }
        byte[] supplied = TokenHasher.csrf(rawCsrf).getBytes(StandardCharsets.US_ASCII);
        boolean original = MessageDigest.isEqual(resolved.csrfHash().getBytes(StandardCharsets.US_ASCII), supplied);
        boolean recovered = MessageDigest.isEqual(
                TokenHasher.csrf(recoveryCsrf(rawSession)).getBytes(StandardCharsets.US_ASCII), supplied);
        if (!original && !recovered) throw new InvalidCapabilityException();
        return resolved;
    }

    /** Recover CSRF without changing the cookie, existing tabs, stored state, or either expiry. */
    public RecoveryResult recover(String rawSession, int now) {
        return recover(rawSession, () -> now);
    }

    public RecoveryResult recover(String rawSession, IntSupplier clock) {
        SetupSession resolved = require(rawSession, clock);
        return new RecoveryResult(recoveryCsrf(rawSession), resolved.expiresAt(), resolved.linkId());
    }

    public SetupSession activity(String rawSession, String rawCsrf, IntSupplier clock) {
        SetupSession resolved = requireCsrf(rawSession, rawCsrf, clock);
        int now = clock.getAsInt();
        var renewed = store.renewSessionExpiry(realmId, TokenHasher.session(rawSession), now, safeExpiry(now, ttlSeconds));
        if (!valid(renewed, clock.getAsInt())) throw new InvalidCapabilityException();
        return new SetupSession(renewed.getId(), resolved.csrfHash(), renewed.getSessionExpiresAt());
    }

    private String recoveryCsrf(String rawSession) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(rawSession.getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
            return Base64Url.encode(mac.doFinal(
                    ("idp-setup-recovery-csrf-v1:" + realmId).getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 not available", e);
        }
    }

    private static boolean valid(IdentityProviderSetupLink link, int now) {
        return link != null && link.getSessionExpiresAt() != null && link.getSessionExpiresAt() > now
                && link.getExpiresAt() > now && link.getStatus() != null
                && link.getStatus() != us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.REVOKED
                && link.getStatus() != us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.EXPIRED
                && link.getStatus() != us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus.FAILED;
    }

    private static void requireToken(String token) {
        if (token == null || token.length() < MIN_TOKEN_LENGTH || !token.matches("[A-Za-z0-9_-]+")) {
            throw new InvalidCapabilityException();
        }
    }

    private static int safeExpiry(int now, int ttl) {
        return (int) Math.min(Integer.MAX_VALUE, (long) now + ttl);
    }

    private static Store repositoryStore(SetupLinkRepository repository) {
        return new Store() {
            @Override
            public IdentityProviderSetupLink exchangeCapability(String realmId, String capabilityHash,
                    String sessionHash, String csrfHash, int now, int requestedExpiresAt) {
                return repository.exchangeCapability(realmId, capabilityHash, sessionHash, csrfHash, now,
                        requestedExpiresAt);
            }

            @Override
            public IdentityProviderSetupLink getBySessionTokenHash(String realmId, String sessionHash) {
                return repository.getBySessionTokenHash(realmId, sessionHash);
            }

            @Override
            public IdentityProviderSetupLink renewSessionExpiry(String realmId, String sessionHash, int now, int requestedExpiresAt) {
                return repository.renewSessionExpiry(realmId, sessionHash, now, requestedExpiresAt);
            }
        };
    }
}
