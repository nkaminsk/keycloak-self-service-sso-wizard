package us.illimite.keycloak.idpsetup.models.db;

import jakarta.persistence.*;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Immutable validated revision, including exact canonical JSON and digest. */
@Entity
@Table(name = "IDP_SETUP_PROFILE_REV", uniqueConstraints = @UniqueConstraint(name = "UK_SETUP_PROFILE_REV", columnNames = {"PROFILE_ID", "REVISION"}))
public class SetupProfileRevisionEntity {
    @Id @Column(name = "ID", length = 36) private String id;
    @Column(name = "REALM_ID", nullable = false, updatable = false, length = 36) private String realmId;
    @Column(name = "PROFILE_ID", nullable = false, updatable = false, length = 36) private String profileId;
    @Column(name = "REVISION", nullable = false, updatable = false) private int revision;
    @Column(name = "SCHEMA_VERSION", nullable = false, updatable = false) private int schemaVersion;
    @Column(name = "POLICY_JSON", nullable = false, updatable = false, columnDefinition = "TEXT") private String policyJson;
    @Column(name = "POLICY_HASH", nullable = false, updatable = false, length = 64) private String policyHash;
    @Column(name = "CREATED_BY", nullable = false, updatable = false, length = 255) private String createdBy;
    @Column(name = "CREATED_AT", nullable = false, updatable = false) private long createdAt;
    protected SetupProfileRevisionEntity() {}
    public SetupProfileRevisionEntity(String id, String realmId, String profileId, int revision, SetupPolicy policy, String actor, long now) {
        this.id = id; this.realmId = realmId; this.profileId = profileId; this.revision = revision;
        this.schemaVersion = policy.schemaVersion(); this.policyJson = policy.canonicalJson(); this.policyHash = policy.hash();
        this.createdBy = actor; this.createdAt = now;
    }
    public String getId() { return id; }
    public String getRealmId() { return realmId; }
    public String getProfileId() { return profileId; }
    public int getRevision() { return revision; }
    public int getSchemaVersion() { return schemaVersion; }
    public String getPolicyJson() { return policyJson; }
    public String getPolicyHash() { return policyHash; }
    public String getCreatedBy() { return createdBy; }
    public long getCreatedAt() { return createdAt; }
}
