package us.illimite.keycloak.idpsetup.integration;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity @Table(name="IDP_WEBHOOK_TARGET")
public class WebhookTargetEntity {
    @Id @Column(name="ID",length=36) public String id;
    @Column(name="REALM_ID",length=36,nullable=false) public String realmId;
    /** Empty for the realm's own notification target, which is the only kind created today. */
    @Column(name="ORG_ID",length=255) public String organizationId;
    @Column(name="TARGET_URL",length=2048,nullable=false) public String targetUrl;
    @Column(name="APPROVED_ORIGIN",length=512,nullable=false) public String approvedOrigin;
    @Column(name="KEY_CIPHERTEXT",length=512,nullable=false) public String keyCiphertext;
    @Column(name="ENABLED",nullable=false) public boolean enabled;
    @Column(name="REVISION",nullable=false) public long revision;
    @Column(name="DISABLED_AT") public Long disabledAt;
    @Override public String toString() { return "WebhookTarget[redacted]"; }
}
