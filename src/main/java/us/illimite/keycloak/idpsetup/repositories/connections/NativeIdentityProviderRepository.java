package us.illimite.keycloak.idpsetup.repositories.connections;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.jpa.entities.IdentityProviderEntity;
import org.keycloak.models.jpa.entities.IdentityProviderMapperEntity;

/** Native target-row serialization for competing extension activations in the current transaction. */
public final class NativeIdentityProviderRepository {
    private final EntityManager em;
    public NativeIdentityProviderRepository(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager());
    }
    NativeIdentityProviderRepository(EntityManager em) { this.em = em; }

    public boolean lockTarget(String realmId, String internalId) {
        var target = em.find(IdentityProviderEntity.class, internalId, LockModeType.PESSIMISTIC_WRITE);
        if (target == null || !realmId.equals(target.getRealmId())) return false;
        em.refresh(target, LockModeType.PESSIMISTIC_WRITE);
        // Include mapper changes committed before the locks in the fresh target fingerprint.
        em.createQuery("select m from IdentityProviderMapperEntity m where m.realmId=:realm and m.identityProviderAlias=:alias",
                IdentityProviderMapperEntity.class)
                .setParameter("realm", realmId).setParameter("alias", target.getAlias())
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList()
                .forEach(mapper -> em.refresh(mapper, LockModeType.PESSIMISTIC_WRITE));
        return true;
    }
}
