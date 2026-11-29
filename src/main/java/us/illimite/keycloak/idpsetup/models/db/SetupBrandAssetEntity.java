package us.illimite.keycloak.idpsetup.models.db;

import jakarta.persistence.*;

import us.illimite.keycloak.idpsetup.models.profiles.SetupBrandingPolicy;

/** Safe immutable public branding bytes, never a private path or remote URL. */
@Entity
@Table(name = "IDP_SETUP_BRAND_ASSET", indexes = @Index(name = "IDX_SETUP_ASSET_REALM", columnList = "REALM_ID"))
public class SetupBrandAssetEntity {
    @Id @Column(name = "ID", length = 36) private String id;
    @Column(name = "REALM_ID", nullable = false, updatable = false, length = 36) private String realmId;
    @Column(name = "INSTANCE_SCOPE", nullable = false, updatable = false) private boolean instanceScope;
    @Column(name = "MIME_TYPE", nullable = false, updatable = false, length = 32) private String mimeType;
    @Lob @Column(name = "ASSET_BYTES", nullable = false, updatable = false, length = SetupBrandingPolicy.MAX_BYTES) private byte[] bytes;
    @Column(name = "WIDTH", nullable = false, updatable = false) private int width;
    @Column(name = "HEIGHT", nullable = false, updatable = false) private int height;
    @Column(name = "ASSET_HASH", nullable = false, updatable = false, length = 64) private String hash;
    @Column(name = "CREATED_BY", nullable = false, updatable = false, length = 255) private String createdBy;
    @Column(name = "CREATED_AT", nullable = false, updatable = false) private long createdAt;
    protected SetupBrandAssetEntity() {}
    public SetupBrandAssetEntity(String id, String realmId, SetupBrandingPolicy.Raster raster, String actor, long now) {
        this(id, realmId, raster, actor, now, false);
    }
    public SetupBrandAssetEntity(String id, String realmId, SetupBrandingPolicy.Raster raster, String actor, long now, boolean instanceScope) {
        this.id = id; this.realmId = realmId; this.mimeType = raster.mimeType(); this.bytes = raster.bytes();
        this.instanceScope = instanceScope;
        this.width = raster.width(); this.height = raster.height(); this.hash = raster.hash(); this.createdBy = actor; this.createdAt = now;
    }
    public String getId() { return id; }
    public String getRealmId() { return realmId; }
    public boolean isInstanceScope() { return instanceScope; }
    public String getMimeType() { return mimeType; }
    public byte[] getBytes() { return bytes.clone(); }
    public int getWidth() { return width; }
    public int getHeight() { return height; }
    public String getHash() { return hash; }
    public String getCreatedBy() { return createdBy; }
    public long getCreatedAt() { return createdAt; }
}
