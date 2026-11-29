package us.illimite.keycloak.idpsetup.models.db;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import us.illimite.keycloak.idpsetup.repositories.profiles.SetupProfileStore;

public final class InMemoryProfileStore implements SetupProfileStore {
    private final Map<String, SetupProfileEntity> profiles = new HashMap<>();
    private final Map<String, SetupProfileRevisionEntity> revisions = new HashMap<>();
    public boolean isEmpty() { return profiles.isEmpty(); }
    public int revisionCount() { return revisions.size(); }
    public SetupProfileEntity find(String realm, String id, boolean lock) {
        var row = profiles.get(id);
        return row != null && realm.equals(row.getRealmId()) ? row : null;
    }
    public SetupProfileRevisionEntity revision(String realm, String id, int revision) {
        var row = revisions.get(id + ":" + revision);
        return row != null && realm.equals(row.getRealmId()) ? row : null;
    }
    public List<SetupProfileEntity> list(String realm, boolean disabled, int first, int max) {
        return profiles.values().stream().filter(p -> realm.equals(p.getRealmId()) && (disabled || p.isEnabled())).skip(first).limit(max).toList();
    }
    public void insert(SetupProfileEntity row, SetupProfileRevisionEntity revision) { profiles.put(row.getId(), row); revisions.put(row.getId() + ":1", revision); }
    public void append(SetupProfileEntity row, SetupProfileRevisionEntity revision) { row.setVersion(row.getVersion() + 1); revisions.put(row.getId() + ":" + revision.getRevision(), revision); }
    public void asset(SetupBrandAssetEntity asset) { throw new UnsupportedOperationException(); }
    public SetupBrandAssetEntity asset(String realm, String id) { return null; }
}
