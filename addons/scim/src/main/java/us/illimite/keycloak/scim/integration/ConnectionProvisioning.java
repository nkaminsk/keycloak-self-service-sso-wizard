/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.scim.integration;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.TypedQuery;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import us.illimite.keycloak.scim.management.JpaManagementStore;
import us.illimite.keycloak.scim.management.ManagementException;
import us.illimite.keycloak.scim.management.ManagementScope;
import us.illimite.keycloak.scim.management.ProvisioningConnectionManager;
import us.illimite.keycloak.scim.provisioning.JpaProvisioningStore;
import us.illimite.keycloak.scim.provisioning.KeycloakProvisioningNativeAccess;
import us.illimite.keycloak.scim.provisioning.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.provisioning.ProvisioningCredentialService;
import us.illimite.keycloak.scim.provisioning.ProvisioningException;
import us.illimite.keycloak.scim.provisioning.ProvisioningPolicy;
import us.illimite.keycloak.scim.provisioning.ProvisioningScope;
import us.illimite.keycloak.scim.provisioning.ProvisioningService;
import us.illimite.keycloak.scim.provisioning.scim.OrgScimAuthentication;

/**
 * The SSO setup wizard's only entry point into provisioning. Callers must already have authorized the request
 * (an activated setup link offering provisioning, or a realm owner with user management).
 */
public final class ConnectionProvisioning {
    private static final long DAY_SECONDS = 86_400L;

    /** One-time reveal of a new connection's static bearer token. */
    public record Issued(String connectionId, String scimBaseUrl, String token, long expiresAt) {
        @Override public String toString() {
            return "Issued[connectionId=" + connectionId + ", scimBaseUrl=" + scimBaseUrl + ", token=redacted, expiresAt=" + expiresAt + "]";
        }
    }

    public record Status(String connectionId, String state, Long tokenExpiresAt) {}

    private final KeycloakSession session;

    public ConnectionProvisioning(KeycloakSession session) {
        this.session = session;
    }

    public static long expiresAt(long nowEpochSeconds, int days) {
        if (days < 1 || days > 366) throw new ProvisioningException("invalid_expiry");
        return nowEpochSeconds + days * DAY_SECONDS;
    }

    /**
     * Creates an active connection pinned to the provider, then issues one token. A null organization means a
     * realm-wide connection, whose provider must be outside every organization; otherwise the provider must belong to
     * exactly that organization. The setup service holds the native provider lock while issuing credentials.
     */
    public Issued provision(String organizationId, IdentityProviderModel provider, java.util.Set<String> scopes, int tokenLifetimeDays) {
        boolean realmWide = organizationId == null;
        Set<String> organizations = provider == null || provider.getOrganizationIds() == null ? Set.of() : provider.getOrganizationIds();
        if (provider == null || !provider.isEnabled()
                || (realmWide ? !organizations.isEmpty() : !organizations.equals(Set.of(organizationId))))
            throw new ProvisioningException("invalid_provider");
        long expires = expiresAt(Instant.now().getEpochSecond(), tokenLifetimeDays);
        String realmId = session.getContext().getRealm().getId();
        var manager = manager();
        var created = manager.create(new ManagementScope(realmId, organizationId, provider.getInternalId()),
                organizationId, null, true, scopes);
        var owner = new ManagementScope(realmId, organizationId, null);
        manager.activate(owner, created.id(), created.version());
        var revealed = credentials().issue(new ProvisioningScope(realmId, organizationId, created.id()), expires);
        return new Issued(created.id(), OrgScimAuthentication.audience(session, created.id()), revealed.secret(), revealed.expiresAt());
    }

    /** A null organization addresses a realm-wide connection. */
    public Optional<Status> status(String organizationId, String connectionId) {
        if (connectionId == null) return Optional.empty();
        var owner = new ManagementScope(session.getContext().getRealm().getId(), organizationId, null);
        var row = store().find(owner, connectionId, false);
        if (row == null) return Optional.empty();
        Long expires = store().credentials(owner, connectionId).stream()
                .filter(credential -> !credential.revoked)
                .map(credential -> credential.expiresAt)
                .max(Long::compare).orElse(null);
        return Optional.of(new Status(row.id, row.state, expires));
    }

    /** True while any connection still reserves this provider in the current realm. */
    public boolean activeForProvider(String providerInternalId) {
        if (providerInternalId == null) return false;
        return !reservations(providerInternalId).setMaxResults(1).getResultList().isEmpty();
    }

    /** Read current reservations after acquiring the native provider lock, including on repeatable-read databases. */
    public boolean lockActiveForProvider(String providerInternalId) {
        return !reservations(providerInternalId).setLockMode(LockModeType.PESSIMISTIC_READ)
                .setMaxResults(1).getResultList().isEmpty();
    }

    private TypedQuery<ProvisioningConnectionEntity> reservations(String providerInternalId) {
        return JpaManagementStore.reservations(em(), session.getContext().getRealm().getId(), providerInternalId, null);
    }

    /** A current reservation takes precedence over retained disabled connections. */
    public Optional<Status> statusForProvider(String providerInternalId) {
        if (providerInternalId == null) return Optional.empty();
        var row = em().createQuery("select c from ProvisioningConnectionEntity c where c.realmId=:realm "
                        + "and c.targetProviderId=:provider order by case when c.state='DISABLED' then 1 else 0 end,"
                        + " c.stateChangedAt desc, c.id",
                        us.illimite.keycloak.scim.provisioning.ProvisioningConnectionEntity.class)
                .setParameter("realm", session.getContext().getRealm().getId())
                .setParameter("provider", providerInternalId).setMaxResults(1)
                .getResultStream().findFirst().orElse(null);
        return row == null ? Optional.empty() : status(row.organizationId, row.id);
    }

    public record DisableProgress(String connectionId, String state) {}

    /** A continuation carries the original directory ID across requests, even if a new directory is enrolled. */
    public Optional<DisableProgress> disableForProvider(String providerInternalId, String expectedConnectionId, AdminEventBuilder events) {
        var manager = new ProvisioningConnectionManager(store(java.util.Objects.requireNonNull(events)), ProvisioningPolicy.forSession(session));
        var pending = JpaManagementStore.reservationForDisable(em(), session.getContext().getRealm().getId(),
                providerInternalId, expectedConnectionId).setLockMode(LockModeType.PESSIMISTIC_READ)
                .setMaxResults(1).getResultList();
        if (pending.isEmpty()) return Optional.empty();
        var row = pending.get(0);
        var owner = new ManagementScope(row.realmId, row.organizationId, null);
        var current = manager.get(owner, row.id);
        var next = manager.disable(owner, row.id, current.version());
        return "DISABLED".equals(next.state()) ? Optional.empty() : Optional.of(new DisableProgress(next.id(), next.state()));
    }

    private ProvisioningConnectionManager manager() {
        return new ProvisioningConnectionManager(store(), ProvisioningPolicy.forSession(session));
    }

    private JpaManagementStore store() {
        return store(null);
    }

    private JpaManagementStore store(AdminEventBuilder events) {
        var nativeAccess = new KeycloakProvisioningNativeAccess(session);
        return new JpaManagementStore(em(), scope -> {
            if (events == null) throw new ManagementException("deactivation_unavailable");
            var auditedAccess = new KeycloakProvisioningNativeAccess(session, events.clone(session));
            return new ProvisioningService(new JpaProvisioningStore(session), auditedAccess).deactivateConnectionAccess(scope);
        }, nativeAccess::lockOrganization, nativeAccess::bindingPresent);
    }

    private ProvisioningCredentialService credentials() {
        return new ProvisioningCredentialService(new JpaProvisioningStore(session), new KeycloakProvisioningNativeAccess(session),
                Clock.systemUTC(), ProvisioningPolicy.forSession(session));
    }

    private EntityManager em() {
        return session.getProvider(JpaConnectionProvider.class).getEntityManager();
    }
}
