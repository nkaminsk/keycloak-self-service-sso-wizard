package us.illimite.keycloak.idpsetup.repository;

import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Set;

import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.model.ConnectionCatalogFilter;
import us.illimite.keycloak.idpsetup.model.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.model.WorkspaceModels.Page;
import us.illimite.keycloak.idpsetup.security.PageRequest;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

/** Catalog for replacement Keycloak stores, whose providers and associations may have no JPA rows. */
public final class ModelConnectionCatalogRepository {
    private static final int BATCH = 200;
    private record Key(String alias, String id) {}
    private static final Comparator<Key> ORDER = Comparator.comparing(Key::alias).thenComparing(Key::id);
    private final KeycloakSession session;

    public ModelConnectionCatalogRepository(KeycloakSession session) {
        this.session = session;
    }

    public Set<String> managedOrganizations(SetupLinkActor actor) {
        var provider = session.getProvider(OrganizationProvider.class);
        Set<String> managed = new HashSet<>();
        for (int offset = 0; ; ) {
            List<OrganizationModel> batch;
            try (var orgs = provider.getAllStream("", null, offset, BATCH)) {
                batch = orgs.toList();
            }
            if (batch.isEmpty()) return managed;
            batch.stream().filter(actor::canManage).map(OrganizationModel::getId).forEach(managed::add);
            offset += batch.size();
        }
    }

    public Page<String> find(ConnectionCatalogFilter filter, Set<String> managed, PageRequest page) {
        var storage = session.identityProviders();
        long retain = page.max() == 0 ? 0 : (long) page.first() + page.max();
        var keys = new PriorityQueue<>(ORDER.reversed());
        long total = 0;
        for (int offset = 0; ; ) {
            List<IdentityProviderModel> batch;
            try (var providers = filter.organizationId() == null ? storage.getAllStream(Map.of(), offset, BATCH)
                    : storage.getByOrganization(filter.organizationId(), offset, BATCH)) {
                batch = providers.toList();
            }
            if (batch.isEmpty()) break;
            for (var provider : batch) {
                if (!matches(provider, filter, managed)) continue;
                total++;
                if (retain == 0) continue;
                var key = new Key(provider.getAlias(), provider.getInternalId());
                if (keys.size() < retain) {
                    keys.add(key);
                } else if (ORDER.compare(key, keys.element()) < 0) {
                    keys.remove();
                    keys.add(key);
                }
            }
            offset += batch.size();
        }
        var ids = keys.stream().sorted(ORDER).skip(page.first()).map(Key::id).toList();
        return new Page<>(ids, total, page.first(), page.max());
    }

    public static boolean matches(IdentityProviderModel provider, ConnectionCatalogFilter filter, Set<String> managed) {
        return inScope(provider, filter, managed) && (filter.search() == null || contains(provider.getAlias(), filter.search())
                || contains(provider.getDisplayName(), filter.search()));
    }

    public static boolean inScope(IdentityProviderModel provider, ConnectionCatalogFilter filter, Set<String> managed) {
        Set<String> ids = provider.getOrganizationIds() == null ? Set.of() : provider.getOrganizationIds();
        return ConnectionCatalogFilter.supportedProtocol(provider.getProviderId())
                && (provider.getConfig() == null || !provider.getConfig().containsKey(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY))
                && (!filter.realmOnly() || ids.isEmpty())
                && (filter.organizationId() == null || ids.contains(filter.organizationId()))
                && (managed == null || !Collections.disjoint(ids, managed));
    }

    private static boolean contains(String text, String search) {
        return text != null && text.toLowerCase(Locale.ROOT).contains(search);
    }
}
