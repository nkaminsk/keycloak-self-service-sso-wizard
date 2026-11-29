package us.illimite.keycloak.idpsetup.repositories.profiles;

import java.util.List;

import us.illimite.keycloak.idpsetup.models.db.SetupBrandAssetEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileRevisionEntity;

/** Operations participate in the caller's native Keycloak transaction. No autonomous commits. */
public interface SetupProfileStore {
    SetupProfileEntity find(String realmId, String id, boolean lock);
    SetupProfileRevisionEntity revision(String realmId, String profileId, int revision);
    List<SetupProfileEntity> list(String realmId, boolean includeDisabled, int first, int max);
    void insert(SetupProfileEntity profile, SetupProfileRevisionEntity revision);
    void append(SetupProfileEntity profile, SetupProfileRevisionEntity revision);
    void asset(SetupBrandAssetEntity asset);
    SetupBrandAssetEntity asset(String realmId, String id);
    /** Bounded catalogue combines private realm rows with explicitly shared native-master rows. */
    default List<SetupProfileEntity> catalogue(String realmId, String masterId, boolean instanceOnly,
            boolean includeDisabled, int first, int max, String search, SetupProfileEntity after) {
        if (search != null || after != null) throw new UnsupportedOperationException("Searchable catalogue required");
        if (masterId != null || instanceOnly) throw new UnsupportedOperationException("Scoped catalogue required");
        return list(realmId, includeDisabled, first, max);
    }
}
