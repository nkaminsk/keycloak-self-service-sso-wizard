package us.illimite.keycloak.idpsetup.models.db;

import jakarta.persistence.*;

/** Mutable owner shell. All writes serialize on this row; revisions are append-only. */
@Entity
@Table(name = "IDP_SETUP_PROFILE", indexes = @Index(name = "IDX_SETUP_PROFILE_REALM", columnList = "REALM_ID"))
public class SetupProfileEntity {
    @Id @Column(name = "ID", length = 36) private String id;
    @Column(name = "REALM_ID", nullable = false, length = 36) private String realmId;
    @Column(name = "INSTANCE_SCOPE", nullable = false, updatable = false) private boolean instanceScope;
    @Column(name = "NAME", nullable = false, length = 80) private String name;
    @Column(name = "ENABLED", nullable = false) private boolean enabled;
    @Column(name = "LATEST_REVISION", nullable = false) private int latestRevision;
    @Version @Column(name = "ROW_VERSION", nullable = false) private long version;
    @Column(name = "CREATED_AT", nullable = false) private long createdAt;
    @Column(name = "UPDATED_AT", nullable = false) private long updatedAt;
    protected SetupProfileEntity() {}
    public SetupProfileEntity(String id, String realmId, String name, long now) {
        this(id, realmId, name, now, false);
    }
    public SetupProfileEntity(String id, String realmId, String name, long now, boolean instanceScope) {
        this.id = id; this.realmId = realmId; this.name = name; this.enabled = true;
        this.instanceScope = instanceScope;
        this.latestRevision = 1; this.createdAt = now; this.updatedAt = now;
    }
    public String getId() { return id; }
    public String getRealmId() { return realmId; }
    public boolean isInstanceScope() { return instanceScope; }
    public String getName() { return name; }
    public boolean isEnabled() { return enabled; }
    public int getLatestRevision() { return latestRevision; }
    public long getVersion() { return version; }
    public long getCreatedAt() { return createdAt; }
    public long getUpdatedAt() { return updatedAt; }
    public void advance(String name, boolean enabled, long now) {
        this.name = name; this.enabled = enabled; this.updatedAt = now; this.latestRevision++;
    }
    // Package scope supports the repository's test double; production versions belong to JPA.
    void setVersion(long version) { this.version = version; }
}
