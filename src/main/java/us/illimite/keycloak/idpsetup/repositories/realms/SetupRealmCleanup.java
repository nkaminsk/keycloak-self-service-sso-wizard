package us.illimite.keycloak.idpsetup.repositories.realms;

import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.db.TargetUpdateGuardEntity;

/** Removes only extension metadata as part of the native realm deletion transaction. */
public final class SetupRealmCleanup {
    private SetupRealmCleanup() {}
    public static void remove(KeycloakSession session, String realmId) {
        if (realmId == null || realmId.isBlank()) throw new IllegalArgumentException("Realm required");
        var em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        new us.illimite.keycloak.idpsetup.repositories.integrations.OutboxEventRepository(em).removeByRealm(realmId);
        for (String entity : new String[] {"SetupProfileRevisionEntity",
                "SetupProfileEntity", "SetupBrandAssetEntity", "TargetUpdateGuardEntity"}) {
            em.createQuery("delete from " + entity + " e where e.realmId=:realm")
                    .setParameter("realm", realmId).executeUpdate();
        }
    }
}
