/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.services.audit;

import java.util.Objects;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.KeycloakModelUtils;

import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity;
import us.illimite.keycloak.idpsetup.repositories.audit.SetupAuditRepository;

/** Transactional writer for bounded, PII-free setup security events. */
public final class SetupAuditService {
    public enum Outcome { SUCCESS, DENIED, FAILED }

    public record AuditEvent(String realmId, String organizationId, String setupLinkId,
            String targetProviderId, String actorId, SetupAuditEventType eventType,
            Outcome outcome, String errorCategory) {
    }

    @FunctionalInterface
    interface Store { void persist(SetupAuditEventEntity entity); }

    private final Store store;
    private final Supplier<String> ids;
    private final IntSupplier clock;
    private final java.util.function.BiConsumer<AuditEvent, String> lifecycle;

    public SetupAuditService(KeycloakSession session) {
        this.store = new SetupAuditRepository(session)::persist;
        this.ids = KeycloakModelUtils::generateId;
        this.clock = Time::currentTime;
        this.lifecycle = (event, id) -> us.illimite.keycloak.idpsetup.services.integrations.LifecycleOutbox.setup(session, event, id);
    }

    SetupAuditService(Store store, Supplier<String> ids, IntSupplier clock) {
        this(store, ids, clock, event -> {});
    }

    SetupAuditService(Store store, Supplier<String> ids, IntSupplier clock, java.util.function.Consumer<AuditEvent> lifecycle) {
        this.store = store;
        this.ids = ids;
        this.clock = clock;
        this.lifecycle = (event, id) -> lifecycle.accept(event);
    }

    /** Preserve each frozen organization scope in the existing audit and notification schema. */
    public void recordForLink(us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink link,
            SetupAuditEventType type, String actorId, Outcome outcome, String errorCategory) {
        Objects.requireNonNull(link, "link");
        if (link.getOrganizationIds().isEmpty()) {
            record(new AuditEvent(link.getRealmId(), null, link.getId(), link.getTargetProviderInternalId(),
                    actorId, type, outcome, errorCategory));
        } else {
            for (String organizationId : new java.util.TreeSet<>(link.getOrganizationIds())) {
                record(new AuditEvent(link.getRealmId(), organizationId, link.getId(), link.getTargetProviderInternalId(),
                        actorId, type, outcome, errorCategory));
            }
        }
    }

    public void record(AuditEvent event) {
        Objects.requireNonNull(event, "event");
        SetupAuditEventEntity row = new SetupAuditEventEntity();
        row.setId(ids.get());
        row.setRealmId(requireBounded(event.realmId(), 36, "realmId"));
        row.setOrganizationId(optionalBounded(event.organizationId(), 255));
        row.setSetupLinkId(optionalBounded(event.setupLinkId(), 36));
        row.setTargetProviderId(optionalBounded(event.targetProviderId(), 36));
        row.setActorId(optionalBounded(event.actorId(), 255));
        row.setEventType(Objects.requireNonNull(event.eventType(), "eventType").name());
        row.setOutcome(Objects.requireNonNull(event.outcome(), "outcome").name());
        row.setErrorCategory(optionalBounded(event.errorCategory(), 64));
        row.setCreatedAt(clock.getAsInt());
        store.persist(row);
        lifecycle.accept(event, row.getId());
    }

    public static int cleanupBefore(KeycloakSession session, int cutoff, int max) {
        return new SetupAuditRepository(session).cleanupBefore(cutoff, max);
    }

    public static void removeByRealm(KeycloakSession session, String realmId) {
        new SetupAuditRepository(session).removeByRealm(realmId);
    }

    private static String requireBounded(String value, int max, String name) {
        if (value == null || value.isBlank() || value.length() > max) {
            throw new IllegalArgumentException(name + " is missing or too long");
        }
        return value;
    }

    private static String optionalBounded(String value, int max) {
        if (value == null) return null;
        if (value.length() > max) throw new IllegalArgumentException("Audit identifier is too long");
        return value;
    }
}
