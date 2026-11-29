package us.illimite.keycloak.idpsetup.providers.broker;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;

import org.junit.Test;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/** Each setup-managed connection gets its own outbound concurrency partition. */
public class ManagedOidcPartitionTest {

    @Test
    public void partitionsAreStablePerConnectionAndDistinctAcrossConnectionsAndRealms() {
        assertEquals("oidc:realm-1:idp-a", ManagedOidcSession.partition(session("realm-1"), provider("idp-a", "acme")));
        assertNotEquals(ManagedOidcSession.partition(session("realm-1"), provider("idp-a", "acme")),
                ManagedOidcSession.partition(session("realm-1"), provider("idp-b", "globex")));
        assertNotEquals(ManagedOidcSession.partition(session("realm-1"), provider("idp-a", "acme")),
                ManagedOidcSession.partition(session("realm-2"), provider("idp-a", "acme")));
    }

    @Test
    public void connectionsWithoutAnInternalIdFallBackToTheirAlias() {
        assertEquals("oidc:realm-1:alias:acme", ManagedOidcSession.partition(session("realm-1"), provider(null, "acme")));
        assertEquals("oidc:-:alias:acme", ManagedOidcSession.partition(session(null), provider(null, "acme")));
    }

    private static IdentityProviderModel provider(String internalId, String alias) {
        var model = new IdentityProviderModel();
        model.setInternalId(internalId); model.setAlias(alias);
        return model;
    }

    private static KeycloakSession session(String realmId) {
        RealmModel realm = realmId == null ? null : (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(),
                new Class<?>[] {RealmModel.class}, (p, m, a) -> "getId".equals(m.getName()) ? realmId : null);
        KeycloakContext context = (KeycloakContext) Proxy.newProxyInstance(KeycloakContext.class.getClassLoader(),
                new Class<?>[] {KeycloakContext.class}, (p, m, a) -> "getRealm".equals(m.getName()) ? realm : null);
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[] {KeycloakSession.class}, (p, m, a) -> "getContext".equals(m.getName()) ? context : null);
    }
}
