package us.illimite.keycloak.scim.provisioning;

import jakarta.persistence.*;

/** Stable opaque user/group projection; inactive rows remain to prevent identity reassignment. */
@Entity @Table(name="IDP_PROVISION_RESOURCE",uniqueConstraints={
    @UniqueConstraint(name="UK_PROV_EXTERNAL",columnNames={"CONNECTION_ID","KIND","EXTERNAL_ID_HASH"}),
    @UniqueConstraint(name="UK_PROV_NATIVE",columnNames={"CONNECTION_ID","KIND","NATIVE_ID"})})
public class ProvisionedResourceEntity {
    @Id @Column(name="ID",length=36) public String id;
    @Column(name="REALM_ID",length=36,nullable=false,updatable=false) public String realmId;
    @Column(name="CONNECTION_ID",length=36,nullable=false,updatable=false) public String connectionId;
    @Column(name="KIND",length=8,nullable=false,updatable=false) public String kind;
    @Column(name="NATIVE_ID",length=36,nullable=false,updatable=false) public String nativeId;
    @Column(name="EXTERNAL_ID",length=1024,updatable=false) public String externalId;
    // Non-null sentinel for missing IDs avoids SQL Server's nullable unique-index semantics.
    @Column(name="EXTERNAL_ID_HASH",length=64,nullable=false,updatable=false) public String externalIdHash;
    @Column(name="CREATED_BY_CONNECTOR",nullable=false,updatable=false) public boolean connectorCreated;
    @Column(name="MEMBERSHIP_OWNED",nullable=false,updatable=false) public boolean membershipOwned;
    @Column(name="ACTIVE",nullable=false) public boolean active=true;
    @Column(name="DELETED",nullable=false) public boolean deleted;
    // Set only when this connection disabled the account, so reactivation never overrides an administrator.
    @Column(name="DISABLED_BY_CONNECTOR",nullable=false) public boolean disabledByConnector;
    @Column(name="VERSION",nullable=false) public long version;
    @Version @Column(name="LOCK_VERSION",nullable=false) public long lockVersion;
}
