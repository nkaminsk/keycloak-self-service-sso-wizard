package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.stream.Stream;

import jakarta.persistence.EntityManager;
import org.junit.Test;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupActivationRequest;
import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Old stored drafts must meet the current button-name policy before activation can publish them. */
public class PersistedDraftDisplayNameTest {
    @Test
    public void oldCreateDraftCannotPublishUnsafeOrOversizedButtonText() {
        for (String name : new String[] {"Acme\u202eSSO", "Acme\u200bSSO", "Acme\nSSO", "x".repeat(101)}) {
            var row = storedLink();
            var draft = storedDraft(name);
            var service = new IdentityProviderSetupService(session(row, draft), new DeploymentPolicy(true));

            var failure = assertThrows(name, ProtocolValidationException.class,
                    () -> service.activateForLink("link", new IdentityProviderSetupActivationRequest()));

            assertEquals("invalid_display_name", failure.getCode());
            assertEquals("DRAFT_CREATED", row.getStatus());
            assertEquals("link", draft.getConfig().get("kc.setup.link.id"));
            assertTrue(draft.isHideOnLogin());
            assertEquals(name, draft.getDisplayName());
        }
    }

    private static IdentityProviderSetupLinkEntity storedLink() {
        var row = new IdentityProviderSetupLinkEntity();
        row.setId("link"); row.setRealmId("realm"); row.setPurpose("CREATE");
        row.setStatus("DRAFT_CREATED"); row.setExpiresAt(Time.currentTime() + 3600);
        row.setPendingIdentityProviderAlias("draft"); row.setPendingProviderInternalId("draft-id");
        var policy = SetupPolicy.generic();
        row.setPolicySnapshotJson(policy.canonicalJson()); row.setPolicyHash(policy.hash());
        return row;
    }

    private static IdentityProviderModel storedDraft(String name) {
        var draft = new IdentityProviderModel();
        draft.setAlias("draft"); draft.setInternalId("draft-id"); draft.setProviderId("saml");
        draft.setEnabled(true); draft.setHideOnLogin(true); draft.setDisplayName(name);
        draft.getConfig().put("kc.setup.link.id", "link");
        return draft;
    }

    private static KeycloakSession session(IdentityProviderSetupLinkEntity row, IdentityProviderModel draft) {
        var realm = proxy(RealmModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId", "getName" -> "realm";
            default -> throw new AssertionError("Unexpected realm operation: " + m.getName());
        });
        var context = proxy(KeycloakContext.class, (p, m, a) -> {
            if (m.getName().equals("getRealm")) return realm;
            throw new AssertionError(m.getName());
        });
        var em = proxy(EntityManager.class, (p, m, a) -> {
            if (m.getName().equals("find") && a[0] == IdentityProviderSetupLinkEntity.class && "link".equals(a[1])) return row;
            throw new AssertionError("Unexpected persistence operation: " + m.getName());
        });
        var jpa = proxy(JpaConnectionProvider.class, (p, m, a) -> {
            if (m.getName().equals("getEntityManager")) return em;
            throw new AssertionError(m.getName());
        });
        var providers = proxy(IdentityProviderStorageProvider.class, (p, m, a) -> switch (m.getName()) {
            case "getByAlias" -> "draft".equals(a[0]) ? draft : null;
            case "getMappersByAliasStream" -> Stream.empty();
            default -> throw new AssertionError("Unexpected provider operation: " + m.getName());
        });
        return proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getContext" -> context;
            case "identityProviders" -> providers;
            case "getProvider" -> a[0] == JpaConnectionProvider.class ? jpa : null;
            default -> throw new AssertionError(m.getName());
        });
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler));
    }
}
