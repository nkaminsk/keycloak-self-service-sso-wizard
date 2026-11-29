package us.illimite.keycloak.idpsetup.models.db;

import jakarta.persistence.*;

/** Cluster-wide maintenance revision; native target IDs are globally unique and realm scope is explicit. */
@Entity
@Table(name="IDP_SETUP_TARGET_GUARD")
public class TargetUpdateGuardEntity {
    @Id @Column(name="TARGET_ID",length=36) private String targetId;
    @Column(name="REALM_ID",length=36,nullable=false) private String realmId;
    @Column(name="REVISION",nullable=false) private long revision;
    public String getTargetId(){return targetId;} public void setTargetId(String v){targetId=v;}
    public String getRealmId(){return realmId;} public void setRealmId(String v){realmId=v;}
    public long getRevision(){return revision;} public void setRevision(long v){revision=v;}
}
