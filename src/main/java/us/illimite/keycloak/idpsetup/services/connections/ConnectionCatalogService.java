package us.illimite.keycloak.idpsetup.services.connections;

import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelException;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.models.api.PagedConnections;
import us.illimite.keycloak.idpsetup.models.catalog.ConnectionCatalogFilter;
import us.illimite.keycloak.idpsetup.models.pagination.PageRequest;
import us.illimite.keycloak.idpsetup.repositories.catalog.ConnectionCatalogRepository;
import us.illimite.keycloak.idpsetup.repositories.catalog.ModelConnectionCatalogRepository;
import us.illimite.keycloak.idpsetup.security.OrganizationSupport;
import us.illimite.keycloak.idpsetup.security.ProviderScope;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public final class ConnectionCatalogService {
    private static final int BATCH = 200;
    private final KeycloakSession session;
    private final ConnectionCatalogRepository repository;
    private final ConnectionAccessService connections;

    public ConnectionCatalogService(KeycloakSession session, ConnectionAccessService connections) {
        this.session = session;
        this.repository = ConnectionCatalogRepository.supports(session) ? new ConnectionCatalogRepository(session) : null;
        this.connections = connections;
    }

    public PagedConnections list(ConnectionCatalogFilter filter, PageRequest page, SetupLinkActor actor) {
        Set<String> managed = null;
        if (!actor.platformAdmin() && !OrganizationSupport.available(session)) {
            return new PagedConnections(List.of(), 0, page.first(), page.max());
        }
        if (repository == null) {
            var configured = new ModelConnectionCatalogRepository(session);
            Set<String> visible = actor.platformAdmin() ? null : configured.managedOrganizations(actor);
            if (visible != null && visible.isEmpty()) return new PagedConnections(List.of(), 0, page.first(), page.max());
            var results = configured.find(filter, visible, page);
            var items = results.items().stream().map(session.identityProviders()::getById).filter(Objects::nonNull)
                    .filter(provider -> ModelConnectionCatalogRepository.matches(provider, filter, visible))
                    .map(provider -> connections.summary(provider, actor, visible)).toList();
            return new PagedConnections(items, results.total(), page.first(), page.max());
        }
        if (!actor.platformAdmin()) {
            // The caller already checked manage on the explicit scope. If it is visible to native
            // organization queries, every connection matching this scope is visible, including shared ones.
            boolean explicitScopeVisible = filter.organizationId() != null
                    && !repository.queryVisibleOrganizations(List.of(filter.organizationId())).isEmpty();
            if (!explicitScopeVisible) {
                managed = matchingManagedOrganizations(filter, actor);
                if (managed.isEmpty()) return new PagedConnections(List.of(), 0, page.first(), page.max());
            }
        }
        var results = repository.find(filter, managed, page);
        if (results.items().isEmpty()) return new PagedConnections(List.of(), results.total(), page.first(), page.max());
        var providers = results.items().stream()
                .map(session.identityProviders()::getById).filter(Objects::nonNull).toList();
        Set<String> visible = !actor.platformAdmin() && managed == null ? visiblePageOrganizations(providers, actor) : managed;
        return new PagedConnections(providers.stream()
                .filter(provider -> ProviderScope.visibleInCatalog(provider, filter, visible))
                .map(provider -> connections.summary(provider, actor, visible)).toList(),
                results.total(), page.first(), page.max());
    }

    private Set<String> matchingManagedOrganizations(ConnectionCatalogFilter filter, SetupLinkActor actor) {
        Set<String> managed = new HashSet<>();
        String after = null;
        while (true) {
            List<String> ids = repository.relatedOrganizations(filter, after, BATCH);
            addManagedOrganizations(managed, ids, actor);
            if (ids.size() < BATCH) return managed;
            after = ids.get(ids.size() - 1);
        }
    }

    private Set<String> visiblePageOrganizations(List<IdentityProviderModel> providers, SetupLinkActor actor) {
        var ids = providers.stream().map(IdentityProviderModel::getOrganizationIds).filter(Objects::nonNull)
                .flatMap(Set::stream).distinct().toList();
        Set<String> managed = new HashSet<>();
        for (int first = 0; first < ids.size(); first += BATCH) {
            addManagedOrganizations(managed, ids.subList(first, Math.min(ids.size(), first + BATCH)), actor);
        }
        return managed;
    }

    private void addManagedOrganizations(Set<String> managed, List<String> ids, SetupLinkActor actor) {
        var organizations = session.getProvider(OrganizationProvider.class);
        for (String id : repository.queryVisibleOrganizations(ids)) {
            org.keycloak.models.OrganizationModel organization;
            try {
                organization = organizations.getById(id);
            } catch (ModelException wrongRealm) {
                continue;
            }
            if (organization != null && actor.canManage(organization)) managed.add(id);
        }
    }
}
