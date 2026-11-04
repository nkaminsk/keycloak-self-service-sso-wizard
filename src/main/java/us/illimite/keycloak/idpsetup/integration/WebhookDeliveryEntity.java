package us.illimite.keycloak.idpsetup.integration;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity @Table(name="IDP_WEBHOOK_DELIVERY")
public class WebhookDeliveryEntity {
    @Id @Column(name="ID",length=36) public String id;
    @Column(name="EVENT_ID",length=36,nullable=false,updatable=false) public String eventId;
    @Column(name="WEBHOOK_ID",length=36,nullable=false,updatable=false) public String webhookId;
    @Column(name="REALM_ID",length=36,nullable=false,updatable=false) public String realmId;
    @Column(name="ORG_ID",length=255,updatable=false) public String organizationId;
    @Column(name="STATE",length=16,nullable=false) public String state;
    @Column(name="ATTEMPTS",nullable=false) public int attempts;
    @Column(name="NEXT_ATTEMPT_AT",nullable=false) public long nextAttemptAt;
    @Column(name="LEASE_UNTIL",nullable=false) public long leaseUntil;
    @Column(name="LEASE_TOKEN",length=36) public String leaseToken;
    @Column(name="LAST_HTTP_STATUS") public Integer lastHttpStatus;
    @Column(name="COMPLETED_AT") public Long completedAt;
    @Override public String toString() { return "WebhookDelivery[redacted]"; }
}
