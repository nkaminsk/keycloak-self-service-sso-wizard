package us.illimite.keycloak.scim.models.db;

import jakarta.persistence.*;

import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningScopes;

/** Persistence only. Never serialize entities at the REST boundary. Identity pins are immutable. */
@Entity @Table(name="IDP_PROVISION_CONNECTION", uniqueConstraints={@UniqueConstraint(name="UK_PROV_CLIENT",columnNames={"CLIENT_BINDING_HASH"})})
public class ProvisioningConnectionEntity {
    /** What the connection's tokens may do (Auth0 vocabulary, canonical); the only record of users/groups access. */
    @Column(name="SCOPES",length=160,nullable=false,updatable=false) public String scopes=ProvisioningScopes.format(ProvisioningScopes.ALL);
    public java.util.Set<String> scopeSet(){return ProvisioningScopes.parse(scopes);}
    /** @param method an HTTP method; {@code kind} is {@code USER} or {@code GROUP} */
    public boolean allows(String method,String kind){return ProvisioningScopes.allows(scopeSet(),method,kind);}
    public boolean usersAllowed(){return ProvisioningScopes.allowsKind(scopeSet(),"USER");}
    public boolean groupsAllowed(){return ProvisioningScopes.allowsKind(scopeSet(),"GROUP");}
    @Id @Column(name="ID",length=36) public String id;
    @Column(name="REALM_ID",length=36,nullable=false,updatable=false) public String realmId;
    /** Null for a realm-wide connection; otherwise the one organization it serves. */
    @Column(name="ORG_ID",length=36,updatable=false) public String organizationId;
    @Column(name="CLIENT_ID",length=36,updatable=false) public String clientId;
    @Column(name="CLIENT_BINDING_HASH",length=64,nullable=false,updatable=false) public String clientBindingHash;
    @Column(name="STATE",length=32,nullable=false) public String state="DRAFT";
    @Column(name="TARGET_IDP_ID",length=36,updatable=false) public String targetProviderId;
    @Column(name="EXTERNAL_IS_SUBJECT",nullable=false,updatable=false) public boolean externalIdIsBrokerSubject;
    @Column(name="STATE_CHANGED_AT") public Long stateChangedAt;
    @Column(name="ORPHANED_AT") public Long orphanedAt;
    // Cursor-only maintenance must not invalidate owner lifecycle compare-and-swap revisions.
    @org.hibernate.annotations.OptimisticLock(excluded=true)
    @Column(name="CHECKED_AT",nullable=false) public long checkedAt;
    @Version @Column(name="VERSION",nullable=false) public long version;

    public ProvisioningScope scope() {
        return new ProvisioningScope(realmId, organizationId, id);
    }
}
