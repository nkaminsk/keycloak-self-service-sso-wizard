package us.illimite.keycloak.scim.repositories.directory;

import org.keycloak.scim.resource.spi.ScimResourceTypeProvider;
import java.util.List;
import org.keycloak.scim.resource.spi.SearchOptions;

/** A scoped transaction boundary, with all candidates validated before paging/count. */
public interface ScopedScimBackend {
    enum WriteStatus { COMPLETE, MORE_MEMBERSHIPS, REALM_OWNERSHIP_CONFLICT }
    default WriteStatus writeStatus(){return WriteStatus.COMPLETE;}
    void authorize(String kind,boolean write);
    ScimProjection get(String kind,String id);
    record Page(List<ScimProjection> resources, long total) {
        public Page { resources = List.copyOf(resources); }
    }
    static int offset(SearchOptions options) { return Math.max(1, java.util.Objects.requireNonNullElse(options.getStartIndex(), 1)) - 1; }
    static int limit(SearchOptions options) { return Math.min(100, Math.max(0, java.util.Objects.requireNonNullElse(options.getCount(), 100))); }
    Page query(String kind,SearchOptions options,ScimResourceTypeProvider<?> provider);
    ScimProjection create(String kind,ScimProjection model);
    ScimProjection update(String kind,ScimProjection model);
    void delete(String kind,ScimProjection model);
    /** Realm-wide connections own top-level realm groups rather than organization groups. */
    default boolean realmWide(){return false;}
}
