package us.illimite.keycloak.scim.provisioning.scim;
import java.util.List;
import org.keycloak.scim.resource.spi.SearchOptions;
/** A scoped transaction boundary, with all candidates validated before paging/count. */
public interface ScopedScimBackend {
    void authorize(String kind,boolean write);
    ScimProjection get(String kind,String id);
    List<ScimProjection> query(String kind,SearchOptions options,ScopedScimProvider<?> provider);
    ScimProjection create(String kind,ScimProjection model);
    ScimProjection update(String kind,ScimProjection model);
    void delete(String kind,ScimProjection model);
    /** Realm-wide connections own top-level realm groups rather than organization groups. */
    default boolean realmWide(){return false;}
}
