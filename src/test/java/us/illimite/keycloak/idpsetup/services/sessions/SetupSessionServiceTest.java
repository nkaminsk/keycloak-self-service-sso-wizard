/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.services.sessions;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;

import java.util.ArrayDeque;
import java.util.Queue;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.security.TokenHasher;

public class SetupSessionServiceTest {

    private static final String REALM = "realm-id";
    private static final String RAW_CAPABILITY = "A".repeat(43);

    @Test
    public void exchangeAndRecoveryExposeTheSameNonsecretLinkSelector() throws Exception {
        var sessions = service(new FakeStore(link(1_000)));
        var exchanged = sessions.exchange(RAW_CAPABILITY, 100);
        var exchangeJson = org.keycloak.util.JsonSerialization.readValue(
                org.keycloak.util.JsonSerialization.writeValueAsString(exchanged), java.util.Map.class);
        assertEquals("link-id", exchangeJson.get("contextId"));
        var recoveryJson = org.keycloak.util.JsonSerialization.readValue(
                org.keycloak.util.JsonSerialization.writeValueAsString(sessions.recover(exchanged.sessionToken(), 101)), java.util.Map.class);
        assertEquals("link-id", recoveryJson.get("contextId"));
        assertNotEquals(exchanged.sessionToken(), exchangeJson.get("contextId"));
    }

    @Test
    public void exchangeInvalidatesRawCapabilityAndCreatesIndependentSession() {
        FakeStore store = new FakeStore(link(1_000));
        SetupSessionService sessions = service(store);

        SetupSessionService.ExchangeResult first = sessions.exchange(RAW_CAPABILITY, 100);

        assertNotNull(first.sessionToken());
        assertNotNull(first.csrfToken());
        assertNotEquals(RAW_CAPABILITY, first.sessionToken());
        assertNotEquals(first.sessionToken(), first.csrfToken());
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.exchange(RAW_CAPABILITY, 101));
        assertEquals("link-id", sessions.require(first.sessionToken(), 101).linkId());
        sessions.requireCsrf(first.sessionToken(), first.csrfToken(), 101);
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.requireCsrf(first.sessionToken(), "wrong", 101));
    }

    @Test
    public void sessionCannotOutliveLink() {
        FakeStore store = new FakeStore(link(1_000));
        SetupSessionService sessions = service(store);

        SetupSessionService.ExchangeResult result = sessions.exchange(RAW_CAPABILITY, 990);

        assertEquals(1_000, result.expiresAt());
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.require(result.sessionToken(), 1_001));
    }

    @Test
    public void recoveryCsrfIsCookieBoundAndKeepsTheOriginalTabUsable() {
        IdentityProviderSetupLink link = link(1_000);
        SetupSessionService sessions = service(new FakeStore(link));
        SetupSessionService.ExchangeResult first = sessions.exchange(RAW_CAPABILITY, 100);
        // Independent HMAC-SHA256 test vector: key S repeated 43 times, realm-id recovery context.
        String recovered = "WpWYEYWGY9Wy_Qb1OYMORxYyx33in3Xxbv5KFRfULLg";
        assertEquals(recovered, sessions.recover(first.sessionToken(), 101).csrfToken());
        assertEquals(recovered, sessions.recover(first.sessionToken(), 102).csrfToken());
        assertEquals(first.expiresAt(), sessions.recover(first.sessionToken(), 103).expiresAt());
        sessions.requireCsrf(first.sessionToken(), recovered, 101);
        sessions.requireCsrf(first.sessionToken(), first.csrfToken(), 101);
        assertEquals(1_000, link.getSessionExpiresAt().intValue());
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.requireCsrf(first.sessionToken(), recovered.substring(1) + "x", 101));
        link.setStatus(IdentityProviderSetupStatus.REVOKED);
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.requireCsrf(first.sessionToken(), recovered, 101));
    }

    @Test
    public void recoveryRejectsMissingExpiredForeignAndInvalidatedSessions() {
        IdentityProviderSetupLink link = link(1_000);
        FakeStore store = new FakeStore(link);
        SetupSessionService sessions = service(store);
        SetupSessionService.ExchangeResult first = sessions.exchange(RAW_CAPABILITY, 100);
        assertThrows(SetupSessionService.InvalidCapabilityException.class, () -> sessions.recover(null, 101));
        assertThrows(SetupSessionService.InvalidCapabilityException.class, () -> sessions.recover("T".repeat(43), 101));
        assertThrows(SetupSessionService.InvalidCapabilityException.class, () -> sessions.recover(first.sessionToken(), 1_001));
        SetupSessionService foreignRealm = new SetupSessionService("another-realm", store, () -> "unused", 1_800);
        assertThrows(SetupSessionService.InvalidCapabilityException.class, () -> foreignRealm.recover(first.sessionToken(), 101));
        for (IdentityProviderSetupStatus status : new IdentityProviderSetupStatus[] {
                IdentityProviderSetupStatus.REVOKED, IdentityProviderSetupStatus.EXPIRED, IdentityProviderSetupStatus.FAILED }) {
            link.setStatus(status);
            assertThrows(SetupSessionService.InvalidCapabilityException.class, () -> sessions.recover(first.sessionToken(), 101));
        }
    }

    private static SetupSessionService service(FakeStore store) {
        Queue<String> tokens = new ArrayDeque<>();
        tokens.add("S".repeat(43));
        tokens.add("C".repeat(43));
        // A rejected reuse still creates throwaway candidate secrets before the atomic store claim.
        tokens.add("T".repeat(43));
        tokens.add("U".repeat(43));
        return new SetupSessionService(REALM, store, tokens::remove, 1_800);
    }

    @Test
    public void activityExtendsIdleTimeButReadRecoveryDoesNotAndTheInvitationIsTheHardDeadline() {
        var link = link(10_000); var sessions = service(new FakeStore(link));
        var first = sessions.exchange(RAW_CAPABILITY, 100);
        assertEquals(1_900, first.expiresAt());
        assertEquals(3_300, sessions.activity(first.sessionToken(), first.csrfToken(), () -> 1_500).expiresAt());
        sessions.require(first.sessionToken(), 2_500);
        assertEquals(3_300, sessions.recover(first.sessionToken(), 2_600).expiresAt());
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.activity(first.sessionToken(), "wrong", () -> 2_700));
        assertEquals(3_300, link.getSessionExpiresAt().intValue());
        assertEquals(5_000, sessions.activity(first.sessionToken(), first.csrfToken(), () -> 3_200).expiresAt());
        link.setSessionExpiresAt(9_900);
        assertEquals(10_000, sessions.activity(first.sessionToken(), first.csrfToken(), () -> 9_800).expiresAt());
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.activity(first.sessionToken(), first.csrfToken(), () -> 10_001));
    }

    @Test
    public void expiredSessionsCannotRenewAndAuthorizationSamplesTimeAfterTheLockWait() {
        var link = link(10_000); var store = new FakeStore(link); var sessions = service(store);
        var first = sessions.exchange(RAW_CAPABILITY, 100);
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.activity(first.sessionToken(), first.csrfToken(), () -> 1_900));
        var clock = new java.util.concurrent.atomic.AtomicInteger(101);
        store.afterRead = () -> clock.set(1_901);
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.require(first.sessionToken(), clock::get));
        assertEquals(1_900, link.getSessionExpiresAt().intValue());
    }

    @Test
    public void aFreshSessionInvalidatesOldCookiesAndCsrf() {
        var link = link(10_000); var sessions = service(new FakeStore(link));
        var old = sessions.exchange(RAW_CAPABILITY, 100);
        link.setExchangedAt(null);
        var fresh = sessions.exchange(RAW_CAPABILITY, 1_901);
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.require(old.sessionToken(), 1_902));
        assertThrows(SetupSessionService.InvalidCapabilityException.class,
                () -> sessions.requireCsrf(fresh.sessionToken(), old.csrfToken(), 1_902));
        sessions.requireCsrf(fresh.sessionToken(), fresh.csrfToken(), 1_902);
    }

    private static IdentityProviderSetupLink link(int expiresAt) {
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setId("link-id");
        link.setRealmId(REALM);
        link.setTokenHash(TokenHasher.capability(RAW_CAPABILITY));
        link.setExpiresAt(expiresAt);
        link.setStatus(IdentityProviderSetupStatus.ACTIVE);
        return link;
    }

    private static final class FakeStore implements SetupSessionService.Store {
        private final IdentityProviderSetupLink link;
        private Runnable afterRead;

        private FakeStore(IdentityProviderSetupLink link) {
            this.link = link;
        }

        @Override
        public IdentityProviderSetupLink exchangeCapability(
                String realmId, String capabilityHash, String sessionHash, String csrfHash,
                int now, int requestedExpiresAt) {
            if (!realmId.equals(link.getRealmId()) || !capabilityHash.equals(link.getTokenHash())
                    || link.getExchangedAt() != null || link.getExpiresAt() <= now
                    || link.getStatus() != IdentityProviderSetupStatus.ACTIVE) {
                return null;
            }
            link.setSessionTokenHash(sessionHash);
            link.setCsrfTokenHash(csrfHash);
            link.setExchangedAt(now);
            link.setSessionExpiresAt(Math.min(link.getExpiresAt(), requestedExpiresAt));
            return link;
        }

        @Override
        public IdentityProviderSetupLink getBySessionTokenHash(String realmId, String sessionHash) {
            if (afterRead != null) afterRead.run();
            return realmId.equals(link.getRealmId()) && sessionHash.equals(link.getSessionTokenHash()) ? link : null;
        }

        @Override
        public IdentityProviderSetupLink renewSessionExpiry(String realmId, String sessionHash, int now, int requestedExpiresAt) {
            var current = getBySessionTokenHash(realmId, sessionHash);
            if (current == null || current.getSessionExpiresAt() <= now) return null;
            current.setSessionExpiresAt(Math.min(current.getExpiresAt(), Math.max(current.getSessionExpiresAt(), requestedExpiresAt)));
            return current;
        }
    }
}
