package us.illimite.keycloak.scim.repositories.management;

import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import java.util.List;
import java.util.Locale;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.ws.rs.core.Response;

import us.illimite.keycloak.scim.errors.ScimApiException;
import us.illimite.keycloak.scim.models.api.OrganizationSummary;
import us.illimite.keycloak.scim.models.api.ProviderSummary;
import us.illimite.keycloak.scim.security.ProviderScope;

/** The owner list and the write-side validator use the same native scope and provider eligibility. */
public final class ScimOwnerCatalogue {
    private final EntityManager em;
    private final String realm;
    public ScimOwnerCatalogue(EntityManager em, String realm) { this.em = em; this.realm = realm; }

    public List<OrganizationSummary> organizations(String search, int first, int max) {
        String term = term(search);
        String match = term == null ? "" : " and (lower(o.name) like :term escape '!' or lower(o.alias) like :term escape '!' or lower(o.id) like :term escape '!')";
        var query = em.createQuery("select o.id,o.name from OrganizationEntity o where o.realmId=:realm and o.enabled=true"
                + match + " order by o.name,o.id", Object[].class);
        return page(query, term, first, max).stream().map(row -> new OrganizationSummary((String)row[0], (String)row[1])).toList();
    }

    public List<ProviderSummary> providers(String org, String search, int first, int max) {
        String term = term(search);
        String match = term == null ? "" : " and (lower(p.alias) like :term escape '!' or lower(p.displayName) like :term escape '!' or lower(p.internalId) like :term escape '!')";
        String association = "select 1 from OrganizationIdentityProviderEntity a where a.identityProviderId=p.internalId";
        String scope = org == null ? "not exists (" + association + ")" :
                "exists (" + association + " and a.organization.id=:org and a.organization.realmId=p.realmId)"
                + " and not exists (" + association + " and a.organization.id<>:org)";
        var query = em.createQuery("select p.internalId,p.alias,p.displayName from IdentityProviderEntity p"
                + " where p.realmId=:realm and p.enabled=true and p.providerId in :types"
                + " and not exists (select 1 from IdentityProviderEntity d join d.config cfg where d.internalId=p.internalId and key(cfg)=:draft)"
                + " and " + scope + match + " order by p.alias,p.internalId", Object[].class)
                .setParameter("types", ProviderScope.ENTERPRISE_TYPES)
                .setParameter("draft", ProviderScope.SETUP_DRAFT_KEY);
        if (org != null) query.setParameter("org", org);
        return page(query, term, first, max).stream().map(row -> new ProviderSummary((String)row[0], (String)row[1], (String)row[2])).toList();
    }

    private List<Object[]> page(TypedQuery<Object[]> query, String term, int first, int max) {
        if (term != null) query.setParameter("term", term);
        return query.setParameter("realm", realm).setFirstResult(first).setMaxResults(max).getResultList();
    }

    private static String term(String search) {
        if (search == null || search.isBlank()) return null;
        if (search.length() > 255 || search.chars().anyMatch(Character::isISOControl))
            throw new ScimApiException("invalid_request", "Invalid search", Response.Status.BAD_REQUEST.getStatusCode());
        return "%" + search.strip().toLowerCase(Locale.ROOT).replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
    }

    public ScimOwnerCatalogue(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager(), session.getContext().getRealm().getId());
    }
}
