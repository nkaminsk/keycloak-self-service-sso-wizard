package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class AdminLinkListingTest {
    @Test
    public void targetDisplayAliasComesFromTheIssuanceSnapshot() {
        var row = row("rotation", "realm", "org", "ACTIVE");
        row.setPurpose("ROTATE_CREDENTIALS");
        row.setTargetProviderAliasSnapshot("issued-provider-alias");
        var result = service(List.of(row)).listSetupLinks(
                new SetupLinkActor("admin", true, ignored -> true), 0, 50, null);
        assertEquals("issued-provider-alias", result.items().get(0).getTargetIdentityProviderAlias());
    }

    @Test
    public void statusFilterAndCountApplyBeforePaginationWithoutWideningOrganizationScope() {
        var rows = new ArrayList<IdentityProviderSetupLinkEntity>();
        for (int i = 0; i < 120; i++) rows.add(row("active-" + i, "realm", "org", "ACTIVE"));
        rows.add(row("matching", "realm", "org", "FAILED"));
        rows.add(row("other-org", "realm", "other", "FAILED"));
        rows.add(row("other-realm", "other", "org", "FAILED"));
        var service = service(rows);
        var actor = new SetupLinkActor("delegate", false, org -> org.getId().equals("org"));
        var result = service.listSetupLinks(actor, 0, 50, "FAILED");
        assertEquals(1, result.total());
        assertEquals(1, result.items().size());
        assertEquals("matching", result.items().get(0).getId());
    }

    @Test
    public void unknownStatusIsRejectedRatherThanSilentlyListingAllRecords() {
        var failure = assertThrows(IdentityProviderSetupException.class,
                () -> service(List.of()).listSetupLinks(new SetupLinkActor("admin", true, ignored -> true), 0, 50, "NOT_A_STATUS"));
        assertEquals(Status.BAD_REQUEST, failure.getStatus());
    }

    private static IdentityProviderSetupLinkEntity row(String id, String realm, String org, String status) {
        var row = new IdentityProviderSetupLinkEntity();
        row.setId(id); row.setRealmId(realm); row.setOrganizationId(org); row.setStatus(status);
        return row;
    }

    private static IdentityProviderSetupService service(List<IdentityProviderSetupLinkEntity> rows) {
        var em = proxy(EntityManager.class, (p, m, a) -> {
            if (m.getName().equals("createQuery")) return query((String) a[0], rows);
            throw new UnsupportedOperationException(m.getName());
        });
        var jpa = proxy(JpaConnectionProvider.class, (p, m, a) -> em);
        var org = proxy(OrganizationModel.class, (p, m, a) -> "org");
        var orgProvider = proxy(OrganizationProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getAllStream" -> Stream.of(org);
            case "getById" -> org;
            default -> throw new UnsupportedOperationException(m.getName());
        });
        var realm = proxy(RealmModel.class, (p, m, a) -> m.getName().equals("isOrganizationsEnabled") ? true : "realm");
        var context = proxy(KeycloakContext.class, (p, m, a) -> realm);
        var session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "getProvider" -> a[0] == JpaConnectionProvider.class ? jpa : orgProvider;
            default -> throw new UnsupportedOperationException(m.getName());
        });
        return new IdentityProviderSetupService(session, new DeploymentPolicy(false));
    }

    private static TypedQuery<?> query(String jpql, List<IdentityProviderSetupLinkEntity> rows) {
        Map<String, Object> parameters = new HashMap<>();
        int[] pagination = { 0, Integer.MAX_VALUE };
        return proxy(TypedQuery.class, (p, m, a) -> switch (m.getName()) {
            case "setParameter" -> { parameters.put((String) a[0], a[1]); yield p; }
            case "setFirstResult" -> { pagination[0] = (Integer) a[0]; yield p; }
            case "setMaxResults" -> { pagination[1] = (Integer) a[0]; yield p; }
            case "getResultList", "getSingleResult" -> {
                var matching = rows.stream().filter(row -> row.getRealmId().equals(parameters.get("realmId")))
                        .filter(row -> !parameters.containsKey("organizationIds") || !row.getOrganizationIds().isEmpty() && ((Set<?>) parameters.get("organizationIds")).containsAll(row.getOrganizationIds()))
                        .filter(row -> !jpql.contains("l.status = :status") || row.getStatus().equals(parameters.get("status")))
                        .toList();
                yield m.getName().equals("getSingleResult") ? (long) matching.size()
                        : matching.stream().skip(pagination[0]).limit(pagination[1]).toList();
            }
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
