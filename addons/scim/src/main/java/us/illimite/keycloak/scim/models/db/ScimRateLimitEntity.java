/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.scim.models.db;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

/** Fixed-window bucket keyed only by an HMAC; raw addresses and tokens are never persisted. */
@Entity
@Table(name = "SCIM_PROVISION_RATE_LIMIT")
public class ScimRateLimitEntity {
    @Id @Column(name = "BUCKET_KEY", length = 64) private String bucketKey;
    @Column(name = "WINDOW_START", nullable = false) private int windowStart;
    @Column(name = "REQUEST_COUNT", nullable = false) private int requestCount;
    @Version @Column(name = "ROW_VERSION", nullable = false) private long version;

    public String getBucketKey() { return bucketKey; }
    public void setBucketKey(String bucketKey) { this.bucketKey = bucketKey; }
    public int getWindowStart() { return windowStart; }
    public void setWindowStart(int windowStart) { this.windowStart = windowStart; }
    public int getRequestCount() { return requestCount; }
    public void setRequestCount(int requestCount) { this.requestCount = requestCount; }
    public long getVersion() { return version; }
    public void setVersion(long version) { this.version = version; }
}
