package us.illimite.keycloak.idpsetup.workspace;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;

import org.keycloak.authorization.fgap.AdminPermissionsSchema;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.util.JsonSerialization;

import com.fasterxml.jackson.core.type.TypeReference;

import us.illimite.keycloak.idpsetup.audit.SetupAuditEventEntity;
import us.illimite.keycloak.idpsetup.integration.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.jpa.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.model.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupLinkRepresentation;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.representations.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderConnectionSummary;
import us.illimite.keycloak.idpsetup.security.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.workspace.WorkspaceModels.*;

/** Paged SQL reads; metadata enrichment is limited to the identifiers on the returned page. */
public final class WorkspaceRepository {
    private static final List<String> OPEN = List.of("ACTIVE", "DRAFT_CREATED", "TEST_STARTED", "TEST_SUCCEEDED", "ACTIVATING");
    private final EntityManager em;
    private final Predicate<String> organizationsAvailable;
    private final DeploymentPolicy deploymentPolicy;
    private final boolean provisioning;

    public WorkspaceRepository(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager(), realmId -> {
            var realm = session.realms().getRealm(realmId);
            return realm != null && realm.isOrganizationsEnabled()
                    && session.getProvider(org.keycloak.organization.OrganizationProvider.class) != null;
        }, DeploymentPolicy.fromEnvironment(), us.illimite.keycloak.scim.ProvisioningFeature.available(session));
    }
    WorkspaceRepository(EntityManager em) { this(em, realmId -> false, DeploymentPolicy.fromEnvironment()); }
    WorkspaceRepository(EntityManager em, Predicate<String> organizationsAvailable, DeploymentPolicy deploymentPolicy) {
        this(em, organizationsAvailable, deploymentPolicy, false);
    }
    /** Provisioning tables exist only while the feature is on, so they are never queried otherwise. */
    WorkspaceRepository(EntityManager em, Predicate<String> organizationsAvailable, DeploymentPolicy deploymentPolicy,
            boolean provisioning) {
        this.em = em; this.organizationsAvailable = organizationsAvailable; this.deploymentPolicy = deploymentPolicy;
        this.provisioning = provisioning;
    }

    /** Owner-only native catalogue. No provider models or configuration values are materialized. */
    public Page<Connection> connections(Scope scope, String realmId, String organizationId, boolean realmOnly,
            String search, int first, int max) {
        Filter filter = new Filter(scope, "p.realmId");
        filter.equal("p.realmId", "realm", realmId);
        filter.add("p.providerId in ('oidc','saml')");
        // Draft status is the presence of the marker, including an empty marker value.
        filter.add("not exists (select 1 from IdentityProviderEntity draft join draft.config cfg"
                + " where draft.internalId=p.internalId and key(cfg)=:draftKey)");
        filter.params.put("draftKey", IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY);
        if (organizationId != null) {
            filter.add("exists (select 1 from OrganizationIdentityProviderEntity association"
                    + " where association.identityProviderId=p.internalId and association.organization.id=:organization"
                    + " and association.organization.realmId=p.realmId)");
            filter.params.put("organization", organizationId);
        }
        if (realmOnly) filter.add("not exists (select 1 from OrganizationIdentityProviderEntity association"
                + " where association.identityProviderId=p.internalId)");
        filter.search(search, "p.alias", "p.displayName", "p.internalId");
        String from = " from IdentityProviderEntity p join RealmEntity r on r.id=p.realmId";
        var rows = filter.bind(em.createQuery("select p.internalId,p.realmId,p.alias,p.displayName,p.providerId,p.enabled"
                + from + filter.where() + " order by lower(p.alias),p.alias,p.internalId", Object[].class))
                .setFirstResult(first).setMaxResults(limit(max)).getResultList();
        long total = filter.bind(em.createQuery("select count(p)" + from + filter.where(), Long.class)).getSingleResult();
        if (rows.isEmpty()) return new Page<>(List.of(), total, first, limit(max));

        Map<String,String> providerRealms = new LinkedHashMap<>();
        rows.forEach(row -> providerRealms.put((String) row[0], (String) row[1]));
        Set<String> providerIds = providerRealms.keySet();
        Set<String> realmIds = new LinkedHashSet<>(providerRealms.values());
        Map<String, Realm> realms = new HashMap<>(); Map<String, Boolean> availability = new HashMap<>();
        em.createQuery("select r.id,r.name,r.displayName from RealmEntity r where r.id in :ids", Object[].class)
                .setParameter("ids", realmIds).setMaxResults(limit(max)).getResultList()
                .forEach(row -> realms.put((String) row[0], realm(row)));
        realmIds.forEach(id -> availability.put(id, organizationsAvailable.test(id)));
        Map<String, List<Organization>> organizations = new HashMap<>(); Set<String> invalidAssociations = new LinkedHashSet<>();
        // Native associations store the provider internal ID, never its alias. The bound IDs are only this page.
        var associations = em.createQuery("select a.identityProviderId,o.id,o.name,o.alias,o.realmId,p.realmId"
                + " from OrganizationIdentityProviderEntity a join a.organization o"
                + " join IdentityProviderEntity p on p.internalId=a.identityProviderId"
                + " where a.identityProviderId in :ids order by o.id", Object[].class)
                .setParameter("ids", providerIds).getResultList();
        associations.forEach(row -> {
            String provider = (String) row[0]; String orgRealm = (String) row[4];
            if (!Objects.equals(orgRealm, row[5]) || !Objects.equals(orgRealm, providerRealms.get(provider))) {
                invalidAssociations.add(provider);
                return;
            }
            organizations.computeIfAbsent(provider, id -> new ArrayList<>()).add(new Organization(
                    (String) row[1], (String) row[2], (String) row[3], realms.get(orgRealm)));
        });
        Map<String, Provisioning> provisioned = provisioning(providerRealms);
        List<Connection> items = rows.stream().map(row -> {
            String id = (String) row[0]; String providerRealm = (String) row[1];
            List<Organization> orgs = List.copyOf(organizations.getOrDefault(id, List.of()));
            boolean enabled = (boolean) row[5]; boolean orgsEnabled = availability.get(providerRealm);
            boolean allScopesManaged = !invalidAssociations.contains(id) && (orgs.isEmpty() || orgsEnabled);
            Provisioning status = provisioned.get(id);
            boolean blocksSharing = status != null && !"DISABLED".equals(status.state());
            var summary = new IdentityProviderConnectionSummary(id, (String) row[2], (String) row[3], (String) row[4],
                    orgs.stream().map(Organization::id).toList(), orgs.size() > 1,
                    allScopesManaged && (!orgs.isEmpty() || deploymentPolicy.allowRealmWideLinks()),
                    enabled, allScopesManaged && enabled && !blocksSharing,
                    status == null ? null : status.connectionId(), status == null ? null : status.state(), status == null ? null : status.tokenExpiresAt());
            return new Connection(summary, realms.get(providerRealm), orgs, orgsEnabled);
        }).toList();
        return new Page<>(items, total, first, limit(max));
    }

    private record Provisioning(String connectionId, String state, Long tokenExpiresAt) {}

    /** The current provisioning reservation, or the latest disabled record, with its newest live token expiry. */
    private Map<String, Provisioning> provisioning(Map<String, String> providerRealms) {
        Set<String> providerIds = providerRealms.keySet();
        if (!provisioning || providerIds.isEmpty()) return Map.of();
        Map<String, Object[]> latest = new LinkedHashMap<>();
        // A retained directory may refer to an internal ID that was later imported in another realm.
        // Choose a single winning row per live, realm-scoped provider before limiting the results.
        em.createQuery("select ranked.provider,ranked.directory,ranked.state,ranked.realm from ("
                        + "select c.targetProviderId as provider,c.id as directory,c.state as state,c.realmId as realm,"
                        + "row_number() over (partition by c.realmId,c.targetProviderId"
                        + " order by case when c.state='DISABLED' then 1 else 0 end,"
                        + "coalesce(c.stateChangedAt,-1) desc,c.id) as position"
                        + " from ProvisioningConnectionEntity c join IdentityProviderEntity p"
                        + " on p.internalId=c.targetProviderId and p.realmId=c.realmId"
                        + " where p.internalId in :ids) ranked where ranked.position=1", Object[].class)
                .setParameter("ids", providerIds).setMaxResults(providerIds.size()).getResultList()
                .forEach(row -> {
                    String provider = (String) row[0];
                    if (Objects.equals(providerRealms.get(provider), row[3])) latest.put(provider, row);
                });
        if (latest.isEmpty()) return Map.of();
        Map<String, Long> expiry = new HashMap<>();
        em.createQuery("select c.connectionId,max(c.expiresAt) from ProvisioningCredentialEntity c"
                        + " join ProvisioningConnectionEntity directory on directory.id=c.connectionId and directory.realmId=c.realmId"
                        + " where c.connectionId in :ids and c.revoked=false group by c.connectionId", Object[].class)
                .setParameter("ids", latest.values().stream().map(row -> (String) row[1]).toList()).getResultList()
                .forEach(row -> expiry.put((String) row[0], (Long) row[1]));
        Map<String, Provisioning> result = new HashMap<>();
        latest.forEach((provider, row) -> result.put(provider, new Provisioning((String) row[1], (String) row[2], expiry.get((String) row[1]))));
        return result;
    }

    /** SQL filters native scope and setup markers before applying the stable candidate page. */
    public List<String> targetChoices(String realmId, String organizationId, boolean nativeIdpManager,
            String search, int first, int max, String afterAlias, String afterId) {
        var filter = new Filter(new Scope(Set.of(realmId)), "p.realmId");
        filter.add("p.providerId in ('oidc','saml')");
        filter.add("not exists (select 1 from IdentityProviderEntity d join d.config cfg"
                + " where d.internalId=p.internalId and key(cfg)=:draft)");
        filter.params.put("draft", IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY);
        if (!nativeIdpManager) {
            filter.add("exists (select 1 from IdentityProviderEntity d join d.config cfg"
                    + " where d.internalId=p.internalId and key(cfg)=:managed and value(cfg)='true')");
            filter.params.put("managed", IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY);
        }
        String association = "select 1 from OrganizationIdentityProviderEntity a where a.identityProviderId=p.internalId";
        if (organizationId == null) filter.add("not exists (" + association + ")");
        else {
            filter.add("exists (" + association + " and a.organization.id=:org and a.organization.realmId=p.realmId)");
            filter.add("not exists (" + association + " and a.organization.realmId<>p.realmId)");
            filter.params.put("org", organizationId);
        }
        if (afterId != null) {
            filter.add("(p.alias>:afterAlias or (p.alias=:afterAlias and p.internalId>:afterId))");
            filter.params.put("afterAlias", afterAlias);
            filter.params.put("afterId", afterId);
        }
        filter.search(search, "p.alias", "p.displayName", "p.internalId");
        return filter.bind(em.createQuery("select p.internalId from IdentityProviderEntity p" + filter.where()
                + " order by p.alias,p.internalId", String.class)).setFirstResult(first).setMaxResults(max).getResultList();
    }

    public Page<Realm> realms(Scope scope, String search, int first, int max) {
        Filter filter = new Filter(scope, "r.id");
        filter.search(search, "r.name", "r.id", "r.displayName");
        var rows = filter.bind(em.createQuery("select r.id,r.name,r.displayName from RealmEntity r" + filter.where()
                + " order by lower(r.name),r.id", Object[].class)).setFirstResult(first).setMaxResults(limit(max)).getResultList();
        return new Page<>(rows.stream().map(WorkspaceRepository::realm).toList(),
                filter.bind(em.createQuery("select count(r) from RealmEntity r" + filter.where(), Long.class)).getSingleResult(), first, limit(max));
    }

    public Page<Organization> organizations(Scope scope, String realmId, String search, int first, int max) {
        Filter filter = organizationFilter(scope, realmId, search);
        String from = " from OrganizationEntity o join RealmEntity r on r.id=o.realmId";
        return new Page<>(organizationItems(filter, first, limit(max)),
                filter.bind(em.createQuery("select count(o)" + from + filter.where(), Long.class)).getSingleResult(), first, limit(max));
    }

    /** Existing per-realm discovery retains its established 200-item ceiling. */
    public record OrganizationChoice(String id, String name) {}

    public List<OrganizationChoice> organizationChoices(String realmId, String search, int first, int max,
            String afterName, String afterId, KeycloakSession delegatedSession) {
        var builder = em.getCriteriaBuilder();
        var query = builder.createQuery(OrganizationChoice.class);
        var org = query.from(em.getMetamodel().entity("OrganizationEntity"));
        var id = org.<String>get("id");
        var name = org.<String>get("name");
        var sortName = builder.lower(name);
        List<jakarta.persistence.criteria.Predicate> conditions = new ArrayList<>();
        conditions.add(builder.equal(org.get("realmId"), realmId));
        if (delegatedSession != null && delegatedSession.getContext().getRealm().isAdminPermissionsEnabled()) {
            // Apply the same native FGAP query visibility as OrganizationProvider.getAllStream().
            // Per-organization manage permission is still checked before returning each result.
            conditions.addAll(AdminPermissionsSchema.SCHEMA.applyAuthorizationFilters(
                    delegatedSession, AdminPermissionsSchema.ORGANIZATIONS,
                    delegatedSession.getContext().getRealm(), builder, query, org));
        }
        if (search != null) {
            String pattern = likePattern(search);
            conditions.add(builder.or(builder.like(sortName, pattern, '!'),
                    builder.like(builder.lower(org.get("alias")), pattern, '!'), builder.like(builder.lower(id), pattern, '!')));
        }
        if (afterId != null) {
            var previousName = builder.lower(builder.literal(afterName));
            conditions.add(builder.or(builder.greaterThan(sortName, previousName),
                    builder.and(builder.equal(sortName, previousName), builder.greaterThan(id, afterId))));
        }
        query.select(builder.construct(OrganizationChoice.class, id, name))
                .where(conditions.toArray(jakarta.persistence.criteria.Predicate[]::new)).orderBy(builder.asc(sortName), builder.asc(id));
        return em.createQuery(query).setFirstResult(first).setMaxResults(Math.min(200, Math.max(0, max))).getResultList();
    }

    private static Filter organizationFilter(Scope scope, String realmId, String search) {
        Filter filter = new Filter(scope, "o.realmId");
        filter.equal("o.realmId", "realm", realmId); filter.search(search, "o.name", "o.alias", "o.id");
        return filter;
    }

    private List<Organization> organizationItems(Filter filter, int first, int max) {
        String from = " from OrganizationEntity o join RealmEntity r on r.id=o.realmId";
        var rows = filter.bind(em.createQuery("select o.id,o.name,o.alias,r.id,r.name,r.displayName" + from + filter.where()
                + " order by lower(o.name),o.id", Object[].class)).setFirstResult(first).setMaxResults(max).getResultList();
        return rows.stream().map(row -> new Organization((String) row[0], (String) row[1], (String) row[2],
                new Realm((String) row[3], (String) row[4], (String) row[5]))).toList();
    }

    public Page<Link> links(Scope scope, String realmId, String organizationId, boolean realmOnly,
            String status, int first, int max, int now) {
        Filter filter = new Filter(scope, "l.realmId");
        filter.equal("l.realmId", "realm", realmId);
        if (organizationId != null) {
            filter.add("(l.organizationId=:organization or :organization member of l.organizationIds)");
            filter.params.put("organization", organizationId);
        }
        if (realmOnly) filter.add("l.organizationId is null and l.organizationIds is empty");
        if ("OPEN".equals(status) || "ATTENTION".equals(status)) {
            filter.add("l.status in :open and l.expiresAt>:now"); filter.params.put("open", OPEN); filter.params.put("now", now);
            if ("ATTENTION".equals(status)) filter.add("l.lastError like 'probe!_%' escape '!'");
        } else if (status != null && !"ALL".equals(status)) filter.equal("l.status", "status", status);
        String from = " from IdentityProviderSetupLinkEntity l";
        var rows = filter.bind(em.createQuery("select l" + from + filter.where() + " order by l.createdAt desc,l.id desc", IdentityProviderSetupLinkEntity.class))
                .setFirstResult(first).setMaxResults(limit(max)).getResultList();
        Metadata metadata = new Metadata(rows, List.of());
        return new Page<>(rows.stream().map(row -> new Link(redact(row), metadata.realm(row.getRealmId()), metadata.organizations(row))).toList(),
                filter.bind(em.createQuery("select count(l)" + from + filter.where(), Long.class)).getSingleResult(), first, limit(max));
    }

    public Page<Activity> activity(Scope scope, String realmId, String organizationId, String outcome,
            String setupLinkId, int first, int max) {
        Filter filter = new Filter(scope, "a.realmId");
        filter.equal("a.realmId", "realm", realmId); filter.equal("a.organizationId", "organization", organizationId);
        if ("FAILED".equals(outcome)) filter.add("(a.outcome='FAILED' or (a.outcome='SUCCESS' and a.eventType in ('FAILED','TEST_FAILED')))");
        else if ("SUCCESS".equals(outcome)) filter.add("a.outcome='SUCCESS' and a.eventType not in ('FAILED','TEST_FAILED')");
        else filter.equal("a.outcome", "outcome", outcome);
        filter.equal("a.setupLinkId", "link", setupLinkId);
        String from = " from SetupAuditEventEntity a";
        var rows = filter.bind(em.createQuery("select a" + from + filter.where() + " order by a.createdAt desc,a.id desc", SetupAuditEventEntity.class))
                .setFirstResult(first).setMaxResults(limit(max)).getResultList();
        var links = linksFor(rows);
        Metadata metadata = new Metadata(links.values().stream().toList(), rows);
        return new Page<>(rows.stream().map(row -> activity(row, links, metadata)).toList(),
                filter.bind(em.createQuery("select count(a)" + from + filter.where(), Long.class)).getSingleResult(), first, limit(max));
    }

    public ActivityDetail activityDetail(Scope scope, String id) {
        Filter filter = new Filter(scope, "a.realmId"); filter.equal("a.id", "id", id);
        var rows = filter.bind(em.createQuery("select a from SetupAuditEventEntity a" + filter.where(), SetupAuditEventEntity.class))
                .setMaxResults(1).getResultList();
        if (rows.isEmpty()) return null;
        var row = rows.get(0);
        var links = linksFor(rows);
        Activity event = activity(row, links, new Metadata(links.values().stream().toList(), rows));
        Filter correlation = new Filter(new Scope(Set.of(row.getRealmId())), "i.realmId");
        correlation.equal("i.id", "id", id); correlation.equal("i.resourceId", "link", row.getSetupLinkId());
        correlation.add("i.category='SETUP'");
        if (row.getOrganizationId() == null) correlation.add("i.organizationId is null");
        else correlation.equal("i.organizationId", "organization", row.getOrganizationId());
        boolean correlated = row.getSetupLinkId() != null && correlation.bind(em.createQuery(
                "select count(i) from IntegrationEventEntity i" + correlation.where(), Long.class)).getSingleResult() > 0;
        List<Delivery> deliveries = correlated ? em.createQuery("select d, t.targetUrl from WebhookDeliveryEntity d left join WebhookTargetEntity t on t.id=d.webhookId and t.realmId=d.realmId where d.eventId=:event and d.realmId=:realm order by d.id", Object[].class)
                .setParameter("event", id).setParameter("realm", row.getRealmId()).setMaxResults(100).getResultList().stream()
                .map(result -> {
                    var d = (WebhookDeliveryEntity) result[0];
                    return new Delivery(d.id, d.eventId, d.webhookId, d.state, d.attempts,
                            d.lastHttpStatus, d.nextAttemptAt, d.completedAt, (String) result[1]);
                }).toList() : List.of();
        return new ActivityDetail(event, deliveries, correlated);
    }

    private Map<String, IdentityProviderSetupLinkEntity> linksFor(List<SetupAuditEventEntity> rows) {
        Set<String> ids = new LinkedHashSet<>(); Set<String> realmIds = new LinkedHashSet<>();
        rows.forEach(row -> { realmIds.add(row.getRealmId()); if (row.getSetupLinkId() != null) ids.add(row.getSetupLinkId()); });
        Map<String, IdentityProviderSetupLinkEntity> result = new HashMap<>();
        if (!ids.isEmpty()) em.createQuery("select l from IdentityProviderSetupLinkEntity l where l.id in :ids and l.realmId in :realms", IdentityProviderSetupLinkEntity.class)
                .setParameter("ids", ids).setParameter("realms", realmIds).setMaxResults(100).getResultList().forEach(row -> result.put(row.getId(), row));
        return result;
    }

    private Activity activity(SetupAuditEventEntity row, Map<String, IdentityProviderSetupLinkEntity> links, Metadata metadata) {
        var link = links.get(row.getSetupLinkId());
        if (link != null && !Objects.equals(link.getRealmId(), row.getRealmId())) link = null;
        String connection = row.getTargetProviderId();
        if (connection == null && link != null) connection = link.getTargetProviderInternalId() == null ? link.getPendingProviderInternalId() : link.getTargetProviderInternalId();
        String alias = link == null ? null : link.getTargetProviderAliasSnapshot() == null ? link.getPendingIdentityProviderAlias() : link.getTargetProviderAliasSnapshot();
        String outcome = "SUCCESS".equals(row.getOutcome()) && List.of("FAILED", "TEST_FAILED").contains(row.getEventType()) ? "FAILED" : row.getOutcome();
        return new Activity(row.getId(), metadata.realm(row.getRealmId()), metadata.organization(row.getRealmId(), row.getOrganizationId()),
                row.getSetupLinkId(), connection, alias, row.getActorId(), row.getEventType(), outcome, row.getErrorCategory(), row.getCreatedAt(),
                link == null ? null : metadata.organizations(link));
    }

    private static IdentityProviderSetupLinkRepresentation redact(IdentityProviderSetupLinkEntity row) {
        var result = new IdentityProviderSetupLinkRepresentation();
        result.setId(row.getId()); result.setPurpose(SetupLinkPurpose.valueOf(row.getPurpose()));
        result.setRequireTwoSuccessfulTests(row.isRequireTwoSuccessfulTests()); result.setProfileId(row.getProfileId()); result.setProfileRevision(row.getProfileRevision());
        result.setTargetIdentityProviderAlias(row.getTargetProviderAliasSnapshot()); result.setPendingIdentityProviderAlias(row.getPendingIdentityProviderAlias());
        result.setConnectionId("CREATE".equals(row.getPurpose()) ? row.getPendingProviderInternalId() : row.getTargetProviderInternalId());
        result.setOrganizationId(row.getOrganizationId()); result.setOrganizationIds(organizationIds(row).stream().sorted().toList());
        result.setCreatedByUserId(row.getCreatedByUserId()); result.setCreatedAt(row.getCreatedAt()); result.setExpiresAt(row.getExpiresAt());
        result.setUsedAt(row.getUsedAt()); result.setRevokedAt(row.getRevokedAt()); result.setStatus(IdentityProviderSetupStatus.valueOf(row.getStatus()));
        result.setLastError(row.getLastError());
        result.setConnectionDisplayName(row.getConnectionDisplayName());
        result.setShowOnLoginPage(row.isShowOnLogin());
        boolean withdrawn = row.getProvisioningWithdrawnAt() != null;
        result.setProvisioningWithdrawn(withdrawn);
        result.setProvisioningOffered(row.isProvisioningOffered() && !withdrawn);
        result.setProvisioningEnabled(row.getProvisioningConnectionId() != null);
        result.setProvisioningScopes(us.illimite.keycloak.scim.provisioning.ProvisioningScopes.parse(row.getProvisioningScopes())
                .stream().sorted().toList());
        result.setAllowedProviderTypes(readStrings(row.getAllowedProviderTypesJson()));
        return result;
    }

    private static List<String> readStrings(String json) {
        if (json == null) return List.of();
        try { return JsonSerialization.readValue(json, new TypeReference<List<String>>() {}); }
        catch (IOException e) { throw new IllegalStateException("Invalid stored provider types", e); }
    }
    private static Set<String> organizationIds(IdentityProviderSetupLinkEntity row) {
        Set<String> ids = new LinkedHashSet<>(row.getOrganizationIds());
        if (row.getOrganizationId() != null) ids.add(row.getOrganizationId());
        return ids;
    }
    private static Realm realm(Object[] row) { return new Realm((String) row[0], (String) row[1], (String) row[2]); }
    private static int limit(int max) { return Math.min(100, Math.max(1, max)); }

    private final class Metadata {
        final Map<String, Realm> realms = new HashMap<>();
        final Map<String, Organization> organizations = new HashMap<>();
        Metadata(List<IdentityProviderSetupLinkEntity> links, List<SetupAuditEventEntity> events) {
            Set<String> realmIds = new LinkedHashSet<>(); Set<String> orgIds = new LinkedHashSet<>();
            links.forEach(link -> { realmIds.add(link.getRealmId()); orgIds.addAll(organizationIds(link)); });
            events.forEach(event -> { realmIds.add(event.getRealmId()); if (event.getOrganizationId() != null) orgIds.add(event.getOrganizationId()); });
            if (!realmIds.isEmpty()) em.createQuery("select r.id,r.name,r.displayName from RealmEntity r where r.id in :ids", Object[].class)
                    .setParameter("ids", realmIds).setMaxResults(100).getResultList().forEach(row -> realms.put((String) row[0], WorkspaceRepository.realm(row)));
            List<String> ids = new ArrayList<>(orgIds);
            for (int offset = 0; offset < ids.size(); offset += 500) {
                em.createQuery("select o.id,o.name,o.alias,o.realmId from OrganizationEntity o where o.id in :ids", Object[].class)
                        .setParameter("ids", ids.subList(offset, Math.min(offset + 500, ids.size()))).setMaxResults(500).getResultList()
                        .forEach(row -> organizations.put(row[3] + ":" + row[0], new Organization((String) row[0], (String) row[1], (String) row[2], realm((String) row[3]))));
            }
        }
        Realm realm(String id) { return realms.getOrDefault(id, new Realm(id, id, null)); }
        Organization organization(String realmId, String id) {
            return id == null ? null : organizations.getOrDefault(realmId + ":" + id, new Organization(id, null, null, realm(realmId)));
        }
        List<Organization> organizations(IdentityProviderSetupLinkEntity link) {
            return organizationIds(link).stream().sorted().map(id -> organization(link.getRealmId(), id)).toList();
        }
    }

    private static String likePattern(String search) {
        return "%" + search.strip().toLowerCase(Locale.ROOT).replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
    }

    private static final class Filter {
        final List<String> predicates = new ArrayList<>();
        final Map<String, Object> params = new LinkedHashMap<>();
        Filter(Scope scope, String realmField) {
            if (scope.realmIds() == null) return;
            if (scope.realmIds().isEmpty()) { add("1=0"); return; }
            List<String> ids = new ArrayList<>(scope.realmIds()); List<String> chunks = new ArrayList<>();
            for (int offset = 0; offset < ids.size(); offset += 500) {
                String key = "scope" + offset; chunks.add(realmField + " in :" + key);
                params.put(key, ids.subList(offset, Math.min(offset + 500, ids.size())));
            }
            add("(" + String.join(" or ", chunks) + ")");
        }
        void add(String predicate) { predicates.add(predicate); }
        void equal(String field, String key, String value) { if (value != null) { add(field + "=:" + key); params.put(key, value); } }
        void search(String search, String... fields) {
            if (search == null || search.isBlank()) return;
            List<String> clauses = new ArrayList<>();
            for (String field : fields) clauses.add("lower(" + field + ") like :search escape '!'");
            add("(" + String.join(" or ", clauses) + ")");
            params.put("search", likePattern(search));
        }
        String where() { return predicates.isEmpty() ? "" : " where " + String.join(" and ", predicates); }
        <T> TypedQuery<T> bind(TypedQuery<T> query) { params.forEach(query::setParameter); return query; }
    }
}
