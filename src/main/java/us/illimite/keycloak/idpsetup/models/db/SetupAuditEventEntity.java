/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.models.db;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** Bounded audit row containing identifiers and enums only, never request payloads or identity data. */
@Entity
@Table(name = "IDP_SETUP_AUDIT_EVENT")
public class SetupAuditEventEntity {
    @Id @Column(name = "ID", length = 36) private String id;
    @Column(name = "REALM_ID", length = 36, nullable = false) private String realmId;
    @Column(name = "ORGANIZATION_ID", length = 255) private String organizationId;
    @Column(name = "SETUP_LINK_ID", length = 36) private String setupLinkId;
    @Column(name = "TARGET_PROVIDER_ID", length = 36) private String targetProviderId;
    @Column(name = "ACTOR_ID", length = 255) private String actorId;
    @Column(name = "EVENT_TYPE", length = 48, nullable = false) private String eventType;
    @Column(name = "OUTCOME", length = 16, nullable = false) private String outcome;
    @Column(name = "ERROR_CATEGORY", length = 64) private String errorCategory;
    @Column(name = "CREATED_AT", nullable = false) private int createdAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getRealmId() { return realmId; }
    public void setRealmId(String realmId) { this.realmId = realmId; }
    public String getOrganizationId() { return organizationId; }
    public void setOrganizationId(String organizationId) { this.organizationId = organizationId; }
    public String getSetupLinkId() { return setupLinkId; }
    public void setSetupLinkId(String setupLinkId) { this.setupLinkId = setupLinkId; }
    public String getTargetProviderId() { return targetProviderId; }
    public void setTargetProviderId(String targetProviderId) { this.targetProviderId = targetProviderId; }
    public String getActorId() { return actorId; }
    public void setActorId(String actorId) { this.actorId = actorId; }
    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }
    public String getOutcome() { return outcome; }
    public void setOutcome(String outcome) { this.outcome = outcome; }
    public String getErrorCategory() { return errorCategory; }
    public void setErrorCategory(String errorCategory) { this.errorCategory = errorCategory; }
    public int getCreatedAt() { return createdAt; }
    public void setCreatedAt(int createdAt) { this.createdAt = createdAt; }
}
