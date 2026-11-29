package us.illimite.keycloak.idpsetup.models.db;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;

@Entity @Table(name = "IDP_INTEGRATION_EVENT")
public class IntegrationEventEntity {
    @Id @Column(name="ID",length=36) public String id;
    @Column(name="REALM_ID",length=36,nullable=false,updatable=false) public String realmId;
    @Column(name="ORG_ID",length=255,updatable=false) public String organizationId;
    @Column(name="RESOURCE_ID",length=255,nullable=false,updatable=false) public String resourceId;
    @Column(name="CATEGORY",length=32,nullable=false,updatable=false) public String category;
    @Column(name="STATUS",length=32,nullable=false,updatable=false) public String status;
    @Column(name="REVISION",nullable=false,updatable=false) public long revision;
    @Column(name="POLICY_REVISION",nullable=false,updatable=false) public long policyRevision;
    @Column(name="OCCURRED_AT",nullable=false,updatable=false) public long occurredAt;
    public IntegrationEvent toEvent() {
        return new IntegrationEvent(id,realmId,organizationId,resourceId,
                IntegrationEvent.Category.valueOf(category),IntegrationEvent.Status.valueOf(status),
                revision,policyRevision,occurredAt);
    }
}
