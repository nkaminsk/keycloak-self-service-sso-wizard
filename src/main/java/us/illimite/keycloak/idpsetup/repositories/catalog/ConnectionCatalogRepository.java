package us.illimite.keycloak.idpsetup.repositories.catalog;

import us.illimite.keycloak.idpsetup.repositories.sql.LikePattern;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.persistence.criteria.Predicate;
import org.keycloak.authorization.fgap.AdminPermissionsSchema;
import org.keycloak.broker.provider.util.IdentityProviderTypeUtil;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.IdentityProviderType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.jpa.JpaIdentityProviderStorageProviderFactory;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.organization.jpa.JpaOrganizationProviderFactory;
import org.keycloak.provider.Provider;

import us.illimite.keycloak.idpsetup.models.catalog.ConnectionCatalogFilter;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.pagination.PageRequest;
import us.illimite.keycloak.idpsetup.models.workspace.WorkspaceModels.Page;

/** Read-only identifier projections over Keycloak's native provider and organization tables. */
public final class ConnectionCatalogRepository {
    private static final String PROVIDERS = " from IdentityProviderEntity p";
    private static final String ORDER = " order by p.alias,p.internalId";
    private static final int MAX_SCOPE_BINDINGS = 500;
    private static final String ASSOCIATIONS = "select 1 from OrganizationIdentityProviderEntity a"
            + " where a.identityProviderId=p.internalId";
    private final KeycloakSession session;
    private final EntityManager em;
    private final List<String> protocols;

    public ConnectionCatalogRepository(KeycloakSession session) {
        this.session = session;
        this.em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        this.protocols = IdentityProviderTypeUtil.listFactoriesByType(session, IdentityProviderType.USER_AUTHENTICATION)
                .stream().filter(ConnectionCatalogFilter::supportedProtocol).distinct().toList();
    }

    /** Stock caches delegate to the factory registered as "jpa", which deployments may also replace. */
    public static boolean supports(KeycloakSession session) {
        var factories = session.getKeycloakSessionFactory();
        return session.identityProviders() == session.getProvider(IdentityProviderStorageProvider.class)
                && nativeStorage(factories, IdentityProviderStorageProvider.class, JpaIdentityProviderStorageProviderFactory.class,
                        "org.keycloak.models.cache.infinispan.idp.InfinispanIdentityProviderStorageProviderFactory")
                && (session.getProvider(OrganizationProvider.class) == null
                        || nativeStorage(factories, OrganizationProvider.class, JpaOrganizationProviderFactory.class,
                                "org.keycloak.models.cache.infinispan.organization.InfinispanOrganizationProviderFactory"));
    }

    private static <T extends Provider> boolean nativeStorage(KeycloakSessionFactory factories, Class<T> spi,
            Class<?> nativeFactory, String cacheFactory) {
        var selected = factories.getProviderFactory(spi);
        if (selected == null) return false;
        if (selected.getClass() == nativeFactory) return true;
        if (!selected.getClass().getName().equals(cacheFactory)) return false;
        var delegate = factories.getProviderFactory(spi, "jpa");
        return delegate != null && delegate.getClass() == nativeFactory;
    }

    private <T> TypedQuery<T> matching(String selectFrom, ConnectionCatalogFilter filter,
            Set<String> managed, String suffix, Class<T> resultType) {
        String hql = selectFrom + " where p.realmId=:realm"
                + " and p.providerId in :protocols"
                + " and not exists (select 1 from IdentityProviderEntity draft join draft.config cfg"
                + " where draft.internalId=p.internalId and key(cfg)=:draft)";
        if (filter.realmOnly()) hql += " and not exists (" + ASSOCIATIONS + ")";
        if (filter.organizationId() != null) hql += " and exists (" + ASSOCIATIONS
                + " and a.organization.id=:organization and a.organization.realmId=p.realmId)";
        if (managed != null) hql += " and exists (" + ASSOCIATIONS
                + " and a.organization.id in :managed and a.organization.realmId=p.realmId)";
        if (filter.search() != null) hql += " and (lower(p.alias) like :search escape '!' or lower(p.displayName) like :search escape '!')";
        var query = em.createQuery(hql + suffix, resultType)
                .setParameter("realm", filter.realmId())
                .setParameter("protocols", protocols)
                .setParameter("draft", IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY);
        if (filter.organizationId() != null) query.setParameter("organization", filter.organizationId());
        if (filter.search() != null) query.setParameter("search", LikePattern.containsPattern(filter.search()));
        if (managed != null) query.setParameter("managed", managed);
        return query;
    }

    public Page<String> find(ConnectionCatalogFilter filter, Set<String> managed, PageRequest page) {
        if (managed != null && managed.size() > MAX_SCOPE_BINDINGS) return findAcrossLargeScope(filter, managed, page);
        long total = matching("select count(p)" + PROVIDERS, filter, managed, "", Long.class).getSingleResult();
        var ids = page.max() == 0 || page.first() >= total ? List.<String>of()
                : matching("select p.internalId" + PROVIDERS, filter, managed, ORDER, String.class)
                        .setFirstResult(page.first()).setMaxResults(page.max()).getResultList();
        return new Page<>(ids, total, page.first(), page.max());
    }

    /** A large delegated scope can exceed the driver's total parameter limit. Seek through matching
     * metadata in database order, checking associations in batches without loading provider models. */
    private Page<String> findAcrossLargeScope(ConnectionCatalogFilter filter, Set<String> managed, PageRequest page) {
        List<String> items = new ArrayList<>();
        long total = 0;
        String afterAlias = null;
        String afterId = null;
        while (true) {
            String suffix = " and exists (" + ASSOCIATIONS + " and a.organization.realmId=p.realmId)";
            if (afterId != null) suffix += " and (p.alias>:alias or (p.alias=:alias and p.internalId>:id))";
            var query = matching("select p.alias,p.internalId" + PROVIDERS, filter, null, suffix + ORDER, Object[].class);
            if (afterId != null) query.setParameter("alias", afterAlias).setParameter("id", afterId);
            var rows = query.setMaxResults(PageRequest.MAX_ALLOWED).getResultList();
            if (rows.isEmpty()) break;
            var ids = rows.stream().map(row -> (String) row[1]).toList();
            Set<String> visible = new HashSet<>();
            em.createQuery("select a.identityProviderId,a.organization.id from OrganizationIdentityProviderEntity a"
                            + " where a.identityProviderId in :ids and a.organization.realmId=:realm", Object[].class)
                    .setParameter("ids", ids).setParameter("realm", filter.realmId()).getResultList()
                    .forEach(row -> { if (managed.contains((String) row[1])) visible.add((String) row[0]); });
            for (String id : ids) {
                if (!visible.contains(id)) continue;
                if (total >= page.first() && items.size() < page.max()) items.add(id);
                total++;
            }
            if (rows.size() < PageRequest.MAX_ALLOWED) break;
            var last = rows.get(rows.size() - 1);
            afterAlias = (String) last[0];
            afterId = (String) last[1];
        }
        return new Page<>(List.copyOf(items), total, page.first(), page.max());
    }

    /** Distinct organizations whose authority can affect this search's total, visited in bounded batches. */
    public List<String> relatedOrganizations(ConnectionCatalogFilter filter, String afterId, int max) {
        String selectFrom = "select distinct link.organization.id" + PROVIDERS
                + " join OrganizationIdentityProviderEntity link on link.identityProviderId=p.internalId"
                + " and link.organization.realmId=p.realmId";
        String suffix = (afterId == null ? "" : " and link.organization.id>:after") + " order by link.organization.id";
        var query = matching(selectFrom, filter, null, suffix, String.class);
        if (afterId != null) query.setParameter("after", afterId);
        return query.setMaxResults(max).getResultList();
    }

    /** Mirror the native organization list's query-level FGAP filter before evaluating canManage. */
    public List<String> queryVisibleOrganizations(Collection<String> ids) {
        var realm = session.getContext().getRealm();
        if (ids.isEmpty() || !realm.isAdminPermissionsEnabled()) return List.copyOf(ids);
        var builder = em.getCriteriaBuilder();
        var query = builder.createQuery(String.class);
        var org = query.from(em.getMetamodel().entity("OrganizationEntity"));
        var id = org.<String>get("id");
        var conditions = new ArrayList<>(AdminPermissionsSchema.SCHEMA.applyAuthorizationFilters(
                session, AdminPermissionsSchema.ORGANIZATIONS, realm, builder, query, org));
        conditions.add(builder.equal(org.get("realmId"), realm.getId()));
        conditions.add(id.in(ids));
        return em.createQuery(query.select(id).distinct(true).where(conditions.toArray(Predicate[]::new))).getResultList();
    }
}
