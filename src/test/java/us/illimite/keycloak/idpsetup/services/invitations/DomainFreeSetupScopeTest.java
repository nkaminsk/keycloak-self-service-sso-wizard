package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Set;

import jakarta.ws.rs.core.Response.Status;
import org.junit.Test;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationDomainModel;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

/** Native session doubles cover the authorization boundary before any persistence is possible. */
public class DomainFreeSetupScopeTest {
    @Test public void domainlessScopeStillRequiresOrganizationManagement() {
        var service = service(Set.of());
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> service.createSetupLink(
                request("org", null), new SetupLinkActor("delegate", false, org -> false)));
    }

    @Test public void aForeignOrganizationCannotBeSelectedEvenByAPermissiveDelegate() {
        assertEquals(Status.BAD_REQUEST, assertThrows(IdentityProviderSetupException.class,
                () -> service(Set.of()).createSetupLink(request("foreign", null), delegate())).getStatus());
    }

    @Test public void explicitLegacyDomainsCannotEscapeNativeOrOrganizationScope() {
        for (Set<String> nativeDomains : List.of(Set.<String>of(), Set.of("own.example"))) {
            assertEquals(Status.BAD_REQUEST, assertThrows(IdentityProviderSetupException.class,
                    () -> service(nativeDomains).createSetupLink(request("org", List.of("foreign.example")), delegate())).getStatus());
        }
        assertEquals(Status.BAD_REQUEST, assertThrows(IdentityProviderSetupException.class,
                () -> service(Set.of()).createSetupLink(request(null, List.of("foreign.example")),
                        new SetupLinkActor("owner", true, org -> true))).getStatus());
    }

    private static CreateIdentityProviderSetupLinkRequest request(String organizationId, List<String> allowedDomains) {
        var request = new CreateIdentityProviderSetupLinkRequest();
        request.setOrganizationId(organizationId);
        if (allowedDomains != null) request.captureUnknown("allowedDomains", allowedDomains);
        return request;
    }

    private static SetupLinkActor delegate() { return new SetupLinkActor("delegate", false, org -> true); }

    private static IdentityProviderSetupService service(Set<String> domains) {
        OrganizationModel organization = proxy(OrganizationModel.class, (p, method, args) -> switch (method.getName()) {
            case "getId" -> "org";
            case "isEnabled" -> true;
            case "getDomains" -> domains.stream().map(name -> new OrganizationDomainModel(name));
            default -> throw new AssertionError("Unexpected organization operation: " + method.getName());
        });
        OrganizationProvider organizations = proxy(OrganizationProvider.class, (p, method, args) -> {
            if (method.getName().equals("getById")) return "org".equals(args[0]) ? organization : null;
            throw new AssertionError("Unexpected native organization operation: " + method.getName());
        });
        RealmModel realm = proxy(RealmModel.class, (p, method, args) -> switch (method.getName()) {
            case "getId" -> "realm";
            case "isOrganizationsEnabled" -> true;
            default -> throw new AssertionError("Unexpected realm operation: " + method.getName());
        });
        KeycloakContext context = proxy(KeycloakContext.class, (p, method, args) -> {
            if (method.getName().equals("getRealm")) return realm;
            throw new AssertionError("Unexpected context operation: " + method.getName());
        });
        KeycloakSession session = proxy(KeycloakSession.class, (p, method, args) -> switch (method.getName()) {
            case "getContext" -> context;
            case "getProvider" -> {
                if (args[0] == OrganizationProvider.class) yield organizations;
                throw new AssertionError("Invalid issuance reached persistence or another provider");
            }
            default -> throw new AssertionError("Unexpected session operation: " + method.getName());
        });
        return new IdentityProviderSetupService(session, new DeploymentPolicy(true));
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}
