package us.illimite.keycloak.scim.provisioning;

import jakarta.persistence.*;

@Entity @Table(name="IDP_PROVISION_CREDENTIAL")
public class ProvisioningCredentialEntity {
    @Id @Column(name="ID",length=36) public String id;
    @Column(name="REALM_ID",length=36,nullable=false,updatable=false) public String realmId;
    @Column(name="CONNECTION_ID",length=36,nullable=false,updatable=false) public String connectionId;
    @Column(name="SECRET_HASH",length=64,nullable=false,updatable=false) public String secretHash;
    @Column(name="EXPIRES_AT",nullable=false,updatable=false) public long expiresAt;
    @Column(name="REVOKED",nullable=false) public boolean revoked;
    @Column(name="REVOKED_AT") public Long revokedAt;
    @Version @Column(name="VERSION",nullable=false) public long version;
    @Override public String toString() {return "ProvisioningCredential[redacted]";}
}
