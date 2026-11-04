package us.illimite.keycloak.idpsetup.integration;

import jakarta.persistence.*;

/** Durable CAS token: retained across disable/history cleanup, removed only with its native realm. */
@Entity @Table(name="IDP_REALM_NOTIFICATION")
public class RealmNotificationEntity {
    @Id @Column(name="REALM_ID",length=36) public String realmId;
    @Column(name="REVISION",nullable=false) public long revision;
    @Column(name="TARGET_ID",length=36) public String targetId;
}
