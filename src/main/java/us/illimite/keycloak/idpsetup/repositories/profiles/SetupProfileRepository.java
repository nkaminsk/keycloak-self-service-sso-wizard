package us.illimite.keycloak.idpsetup.repositories.profiles;

import java.util.List;
import jakarta.persistence.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.db.SetupBrandAssetEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileRevisionEntity;

/** Realm predicates on every read, row lock plus optimistic version for concurrent owner writes. */
public final class SetupProfileRepository implements SetupProfileStore {
    private final EntityManager em;
    public SetupProfileRepository(KeycloakSession session) {
        this(session.getProvider(JpaConnectionProvider.class).getEntityManager());
    }
    public SetupProfileRepository(EntityManager em) { this.em = em; }

    public SetupProfileEntity find(String realmId, String id, boolean lock) {
        if (id == null) return null;
        var query = em.createQuery("select p from SetupProfileEntity p where p.realmId=:realm and p.id=:id", SetupProfileEntity.class)
                .setParameter("realm", realmId).setParameter("id", id);
        if (lock) query.setLockMode(LockModeType.PESSIMISTIC_WRITE);
        var rows = query.getResultList();
        if (rows.isEmpty()) return null;
        SetupProfileEntity profile = rows.get(0);
        // Query locks can otherwise return an already managed stale instance.
        if (lock) em.refresh(profile, LockModeType.PESSIMISTIC_WRITE);
        return profile;
    }
    public SetupProfileRevisionEntity revision(String realmId, String id, int revision) {
        return em.createQuery("select r from SetupProfileRevisionEntity r where r.realmId=:realm and r.profileId=:id and r.revision=:revision", SetupProfileRevisionEntity.class)
                .setParameter("realm", realmId).setParameter("id", id).setParameter("revision", revision)
                .getResultStream().findFirst().orElse(null);
    }
    public List<SetupProfileEntity> list(String realmId, boolean disabled, int first, int max) {
        return em.createQuery("select p from SetupProfileEntity p where p.realmId=:realm" + (disabled ? "" : " and p.enabled=true") + " order by p.createdAt desc, p.id", SetupProfileEntity.class)
                .setParameter("realm", realmId).setFirstResult(first).setMaxResults(max).getResultList();
    }
    @Override public List<SetupProfileEntity> catalogue(String realmId, String masterId, boolean instanceOnly,
            boolean disabled, int first, int max, String search, SetupProfileEntity after) {
        String local = "(p.realmId=:realm and p.instanceScope=false" + (disabled ? "" : " and p.enabled=true") + ")";
        String shared = "(p.realmId=:master and p.instanceScope=true" + (instanceOnly && disabled ? "" : " and p.enabled=true") + ")";
        String predicate = instanceOnly ? shared : masterId == null ? local : "(" + local + " or " + shared + ")";
        if (search != null) predicate += " and (lower(p.name) like :search escape '!' or lower(p.id) like :search escape '!')";
        if (after != null) predicate += " and (p.createdAt<:created or (p.createdAt=:created and p.id>:id))";
        var query = em.createQuery("select p from SetupProfileEntity p where " + predicate + " order by p.createdAt desc, p.id", SetupProfileEntity.class);
        if (search != null) query.setParameter("search", "%" + search.toLowerCase(java.util.Locale.ROOT)
                .replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%");
        if (after != null) query.setParameter("created", after.getCreatedAt()).setParameter("id", after.getId());
        if (!instanceOnly) query.setParameter("realm", realmId);
        if (masterId != null || instanceOnly) query.setParameter("master", masterId);
        return query.setFirstResult(first).setMaxResults(max).getResultList();
    }
    public void insert(SetupProfileEntity profile, SetupProfileRevisionEntity revision) {
        em.persist(profile); em.persist(revision); em.flush();
    }
    public void append(SetupProfileEntity profile, SetupProfileRevisionEntity revision) {
        em.persist(revision); em.flush();
    }
    public void asset(SetupBrandAssetEntity asset) { em.persist(asset); em.flush(); }
    public SetupBrandAssetEntity asset(String realmId, String id) {
        return em.createQuery("select a from SetupBrandAssetEntity a where a.realmId=:realm and a.id=:id", SetupBrandAssetEntity.class)
                .setParameter("realm", realmId).setParameter("id", id).getResultStream().findFirst().orElse(null);
    }
}
