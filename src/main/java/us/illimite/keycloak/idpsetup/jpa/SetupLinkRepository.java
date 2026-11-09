/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.jpa;

import java.io.IOException;
import java.util.List;
import java.util.Set;

import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.persistence.OptimisticLockException;
import jakarta.persistence.TypedQuery;

import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.util.JsonSerialization;

import com.fasterxml.jackson.core.type.TypeReference;

import us.illimite.keycloak.idpsetup.model.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.representations.SetupLinkPurpose;

/**
 * Plain repository for {@link IdentityProviderSetupLink}s, backed by the entity table contributed via the
 * extension's {@link SetupLinkJpaEntityProvider}. Replaces the former pluggable persistence SPI; the
 * {@link EntityManager} is obtained from the {@link JpaConnectionProvider} so it participates in the
 * surrounding Keycloak transaction.
 */
public class SetupLinkRepository {

    private static final TypeReference<List<String>> STRING_LIST = new TypeReference<>() {};
    private static final List<String> OPEN_STATUSES = List.of(
            IdentityProviderSetupStatus.ACTIVE.name(), IdentityProviderSetupStatus.DRAFT_CREATED.name(),
            IdentityProviderSetupStatus.TEST_STARTED.name(), IdentityProviderSetupStatus.TEST_SUCCEEDED.name(),
            IdentityProviderSetupStatus.ACTIVATING.name());

    private final EntityManager em;

    public SetupLinkRepository(KeycloakSession session) {
        this.em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
    }

    public IdentityProviderSetupLink create(IdentityProviderSetupLink link) {
        if (link.getId() == null) {
            link.setId(KeycloakModelUtils.generateId());
        }
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        entity.setId(link.getId());
        toEntity(link, entity);
        em.persist(entity);
        em.flush();
        link.setVersion(entity.getVersion());
        return link;
    }

    public IdentityProviderSetupLink getById(String id) {
        IdentityProviderSetupLinkEntity entity = em.find(IdentityProviderSetupLinkEntity.class, id);
        return entity == null ? null : toModel(entity);
    }

    public IdentityProviderSetupLink getByTokenHash(String realmId, String tokenHash) {
        try {
            IdentityProviderSetupLinkEntity entity = em.createNamedQuery("findIdpSetupLinkByTokenHash", IdentityProviderSetupLinkEntity.class)
                    .setParameter("realmId", realmId)
                    .setParameter("tokenHash", tokenHash)
                    .getSingleResult();
            return toModel(entity);
        } catch (NoResultException e) {
            return null;
        }
    }

    public IdentityProviderSetupLink getBySessionTokenHash(String realmId, String sessionHash) {
        try {
            var entity = em.createNamedQuery("findIdpSetupLinkBySessionHash", IdentityProviderSetupLinkEntity.class)
                    .setParameter("realmId", realmId)
                    .setParameter("sessionTokenHash", sessionHash)
                    .setLockMode(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
                    .getSingleResult();
            // Keep authorization locked through the operation, including across an idle-session restart.
            em.refresh(entity, jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
            return realmId.equals(entity.getRealmId()) && sessionHash.equals(entity.getSessionTokenHash()) ? toModel(entity) : null;
        } catch (NoResultException e) {
            return null;
        }
    }

    public IdentityProviderSetupLink lockByTokenHash(String realmId, String tokenHash) {
        try {
            // Lock in the initial query so a waiting claim cannot hydrate an obsolete entity version.
            var entity = em.createNamedQuery("findIdpSetupLinkByTokenHash", IdentityProviderSetupLinkEntity.class)
                    .setParameter("realmId", realmId).setParameter("tokenHash", tokenHash)
                    .setLockMode(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE).getSingleResult();
            em.refresh(entity, jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
            return realmId.equals(entity.getRealmId()) && tokenHash.equals(entity.getTokenHash()) ? toModel(entity) : null;
        } catch (NoResultException e) { return null; }
    }

    public IdentityProviderSetupLink renewSessionExpiry(String realmId, String sessionHash, int now, int requestedExpiresAt) {
        var link = getBySessionTokenHash(realmId, sessionHash);
        if (link == null || link.getSessionExpiresAt() == null || link.getSessionExpiresAt() <= now
                || link.getExpiresAt() <= now || link.getStatus() == null
                || link.getStatus() == IdentityProviderSetupStatus.REVOKED
                || link.getStatus() == IdentityProviderSetupStatus.EXPIRED
                || link.getStatus() == IdentityProviderSetupStatus.FAILED) return null;
        link.setSessionExpiresAt(Math.min(link.getExpiresAt(), Math.max(link.getSessionExpiresAt(), requestedExpiresAt)));
        update(link);
        return link;
    }

    /** Installs one session; the invitation hash remains usable after an idle-session reset. */
    public IdentityProviderSetupLink exchangeCapability(String realmId, String capabilityHash,
            String sessionHash, String csrfHash, int now, int requestedExpiresAt) {
        IdentityProviderSetupLink candidate = getByTokenHash(realmId, capabilityHash);
        if (candidate == null) {
            return null;
        }
        int sessionExpiresAt = Math.min(candidate.getExpiresAt(), requestedExpiresAt);
        int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set "
                + "l.sessionTokenHash = :sessionHash, l.csrfTokenHash = :csrfHash, "
                + "l.exchangedAt = :now, l.sessionExpiresAt = :sessionExpiresAt, l.version = l.version + 1 "
                + "where l.id = :id and l.realmId = :realmId and l.tokenHash = :capabilityHash "
                + "and l.exchangedAt is null and l.status = :active and l.expiresAt > :now")
                .setParameter("sessionHash", sessionHash)
                .setParameter("csrfHash", csrfHash)
                .setParameter("now", now)
                .setParameter("sessionExpiresAt", sessionExpiresAt)
                .setParameter("id", candidate.getId())
                .setParameter("realmId", realmId)
                .setParameter("capabilityHash", capabilityHash)
                .setParameter("active", IdentityProviderSetupStatus.ACTIVE.name())
                .executeUpdate();
        em.flush();
        em.clear();
        return changed == 1 ? getById(candidate.getId()) : null;
    }

    /**
     * Returns one authorized page. A {@code null} organization set means all realm links; an empty set returns
     * no links. Delegated callers pass only FGAP-manageable organization IDs, so filtering happens in SQL.
     */
    public List<IdentityProviderSetupLink> getByRealm(
            String realmId, Set<String> organizationIds, int first, int max) {
        return getByRealm(realmId, organizationIds, first, max, null);
    }

    public List<IdentityProviderSetupLink> getByRealm(
            String realmId, Set<String> organizationIds, int first, int max, IdentityProviderSetupStatus status) {
        return getByRealm(realmId, organizationIds, first, max, status, null, false, null);
    }

    /** Requested history filters narrow the authorized organization set before pagination. */
    public List<IdentityProviderSetupLink> getByRealm(
            String realmId, Set<String> organizationIds, int first, int max, IdentityProviderSetupStatus status,
            String organizationId, boolean realmOnly, String connectionId) {
        return getByRealm(realmId, organizationIds, first, max, status, organizationId, realmOnly, connectionId, false, 0);
    }

    public List<IdentityProviderSetupLink> getByRealm(
            String realmId, Set<String> organizationIds, int first, int max, IdentityProviderSetupStatus status,
            String organizationId, boolean realmOnly, String connectionId, boolean activeOnly, int now) {
        if (organizationIds != null && organizationIds.isEmpty()) {
            return List.of();
        }
        TypedQuery<IdentityProviderSetupLinkEntity> query = em.createQuery(
                "select l from IdentityProviderSetupLinkEntity l where l.realmId = :realmId"
                        + historyFilter(organizationIds, status, organizationId, realmOnly, connectionId, activeOnly)
                        + " order by l.createdAt desc, l.id desc",
                IdentityProviderSetupLinkEntity.class)
                .setParameter("realmId", realmId)
                .setFirstResult(first)
                .setMaxResults(max);
        bindHistoryParameters(query, organizationIds, status, organizationId, connectionId, activeOnly, now);
        return query.getResultList().stream().map(SetupLinkRepository::toModel).toList();
    }

    public long countByRealm(String realmId, Set<String> organizationIds) {
        return countByRealm(realmId, organizationIds, null);
    }

    public long countByRealm(String realmId, Set<String> organizationIds, IdentityProviderSetupStatus status) {
        return countByRealm(realmId, organizationIds, status, null, false, null);
    }

    public long countByRealm(String realmId, Set<String> organizationIds, IdentityProviderSetupStatus status,
            String organizationId, boolean realmOnly, String connectionId) {
        return countByRealm(realmId, organizationIds, status, organizationId, realmOnly, connectionId, false, 0);
    }

    public long countByRealm(String realmId, Set<String> organizationIds, IdentityProviderSetupStatus status,
            String organizationId, boolean realmOnly, String connectionId, boolean activeOnly, int now) {
        if (organizationIds != null && organizationIds.isEmpty()) {
            return 0;
        }
        TypedQuery<Long> query = em.createQuery(
                "select count(l) from IdentityProviderSetupLinkEntity l where l.realmId = :realmId"
                        + historyFilter(organizationIds, status, organizationId, realmOnly, connectionId, activeOnly),
                Long.class)
                .setParameter("realmId", realmId);
        bindHistoryParameters(query, organizationIds, status, organizationId, connectionId, activeOnly, now);
        return query.getSingleResult();
    }

    private static String historyFilter(Set<String> organizationIds, IdentityProviderSetupStatus status,
            String organizationId, boolean realmOnly, String connectionId, boolean activeOnly) {
        return (organizationIds == null ? "" : " and l.organizationIds is not empty"
                + " and not exists (select denied from IdentityProviderSetupLinkEntity scope join scope.organizationIds denied"
                + " where scope.id = l.id and denied not in :organizationIds)")
                + (status == null ? "" : " and l.status = :status")
                + (activeOnly ? " and l.status in :openStatuses and l.expiresAt > :now" : "")
                + (organizationId == null ? "" : " and :organizationId member of l.organizationIds")
                + (realmOnly ? " and l.organizationIds is empty" : "")
                + (connectionId == null ? "" : " and ((l.purpose <> :createPurpose and l.targetProviderInternalId = :connectionId)"
                        + " or (l.purpose = :createPurpose and l.pendingProviderInternalId = :connectionId))");
    }

    private static void bindHistoryParameters(TypedQuery<?> query, Set<String> organizationIds,
            IdentityProviderSetupStatus status, String organizationId, String connectionId, boolean activeOnly, int now) {
        if (organizationIds != null) query.setParameter("organizationIds", organizationIds);
        if (status != null) query.setParameter("status", status.name());
        if (organizationId != null) query.setParameter("organizationId", organizationId);
        if (activeOnly) {
            query.setParameter("openStatuses", OPEN_STATUSES);
            query.setParameter("now", now);
        }
        if (connectionId != null) {
            query.setParameter("connectionId", connectionId);
            query.setParameter("createPurpose", SetupLinkPurpose.CREATE.name());
        }
    }

    /**
     * Atomically transitions a link from {@code ACTIVE} to {@code DRAFT_CREATED}, recording the pending provider
     * alias, in a single guarded {@code UPDATE ... WHERE status = ACTIVE}. Used to serialize concurrent draft
     * creation on the same ticket: only the first caller updates a row; later callers update none.
     *
     * @return {@code true} if this call performed the transition, {@code false} if the link was no longer
     * {@code ACTIVE} (a concurrent caller already claimed it).
     */
    public boolean tryStartDraft(String id, String pendingAlias) {
        int updated = em.createNamedQuery("startIdpSetupLinkDraft")
                .setParameter("draft", IdentityProviderSetupStatus.DRAFT_CREATED.name())
                .setParameter("alias", pendingAlias)
                .setParameter("id", id)
                .setParameter("active", IdentityProviderSetupStatus.ACTIVE.name())
                .executeUpdate();
        em.flush();
        em.clear();
        return updated == 1;
    }

    public boolean tryTransition(String id, IdentityProviderSetupStatus expected,
            IdentityProviderSetupStatus next) {
        int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set l.status = :next, "
                + (next.isTerminal() ? "l.tokenHash = null, " : "")
                + "l.version = l.version + 1 "
                + "where l.id = :id and l.status = :expected")
                .setParameter("next", next.name())
                .setParameter("expected", expected.name())
                .setParameter("id", id)
                .executeUpdate();
        em.flush();
        em.clear();
        return changed == 1;
    }

    /** Only one restart can replace the current generation; old callbacks lose their scope. */
    public boolean tryRotateProbeGeneration(String id, long revision, String expectedGeneration,
            String nextGeneration, String providerInternalId, String digest) {
        int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set l.probeGeneration = :next, "
                + "l.status = :started, l.lastError = null, l.version = l.version + 1 where l.id = :id "
                + "and l.draftRevision = :revision and l.probeGeneration = :expected "
                + "and l.pendingProviderInternalId = :provider and l.testConfigurationDigest = :digest "
                + "and l.status in :allowed")
                .setParameter("next", nextGeneration).setParameter("started", IdentityProviderSetupStatus.TEST_STARTED.name())
                .setParameter("id", id).setParameter("revision", revision)
                .setParameter("expected", expectedGeneration).setParameter("provider", providerInternalId)
                .setParameter("digest", digest)
                .setParameter("allowed", List.of(IdentityProviderSetupStatus.DRAFT_CREATED.name(),
                        IdentityProviderSetupStatus.TEST_STARTED.name(), IdentityProviderSetupStatus.TEST_SUCCEEDED.name()))
                .executeUpdate();
        em.flush();
        em.clear();
        return changed == 1;
    }

    /** Claims one exact owned draft revision before its native configuration is changed. */
    public boolean tryCorrectDraft(String id, long revision, String expectedGeneration,
            String providerInternalId, String digest, String nextGeneration) {
        int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set "
                + "l.draftRevision = :nextRevision, l.probeGeneration = :nextGeneration, "
                + "l.testConfigurationDigest = null, l.status = :draft, l.lastError = null, l.version = l.version + 1 "
                + "where l.id = :id and l.draftRevision = :revision and l.probeGeneration = :generation "
                + "and l.pendingProviderInternalId = :provider and l.testConfigurationDigest = :digest "
                + "and l.status in :allowed")
                .setParameter("nextRevision", revision + 1).setParameter("nextGeneration", nextGeneration)
                .setParameter("draft", IdentityProviderSetupStatus.DRAFT_CREATED.name())
                .setParameter("id", id).setParameter("revision", revision)
                .setParameter("generation", expectedGeneration).setParameter("provider", providerInternalId)
                .setParameter("digest", digest)
                .setParameter("allowed", List.of(IdentityProviderSetupStatus.DRAFT_CREATED.name(),
                        IdentityProviderSetupStatus.TEST_STARTED.name(), IdentityProviderSetupStatus.TEST_SUCCEEDED.name()))
                .executeUpdate();
        em.flush();
        em.clear();
        return changed == 1;
    }

    /** A callback may mark success only while its entire tested scope remains current. */
    public boolean tryMarkProbeSucceeded(us.illimite.keycloak.idpsetup.probe.ProbeScope scope) {
        int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set l.status = :succeeded, l.lastError = null, "
                + "l.version = l.version + 1 where l.id = :id and l.realmId = :realm "
                + "and l.status = :started and l.draftRevision = :revision and l.probeGeneration = :generation "
                + "and l.pendingProviderInternalId = :provider and l.testConfigurationDigest = :digest")
                .setParameter("succeeded", IdentityProviderSetupStatus.TEST_SUCCEEDED.name())
                .setParameter("started", IdentityProviderSetupStatus.TEST_STARTED.name())
                .setParameter("id", scope.linkId()).setParameter("realm", scope.realmId())
                .setParameter("revision", scope.draftRevision()).setParameter("generation", scope.generation())
                .setParameter("provider", scope.providerInternalId()).setParameter("digest", scope.configurationDigest())
                .executeUpdate();
        em.flush();
        em.clear();
        return changed == 1;
    }

    /** Feedback may change presentation only while the consumed callback's complete scope is current. */
    public boolean tryRecordProbeFeedback(us.illimite.keycloak.idpsetup.probe.ProbeScope scope, String error) {
        int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set l.lastError=:error,l.version=l.version+1 "
                + "where l.id=:id and l.realmId=:realm and l.draftRevision=:revision and l.probeGeneration=:generation "
                + "and l.pendingProviderInternalId=:provider and l.testConfigurationDigest=:digest "
                + "and l.status in :states and l.expiresAt>:now")
                .setParameter("error", error).setParameter("id", scope.linkId()).setParameter("realm", scope.realmId())
                .setParameter("revision", scope.draftRevision()).setParameter("generation", scope.generation())
                .setParameter("provider", scope.providerInternalId()).setParameter("digest", scope.configurationDigest())
                .setParameter("states", List.of(IdentityProviderSetupStatus.TEST_STARTED.name(), IdentityProviderSetupStatus.TEST_SUCCEEDED.name()))
                .setParameter("now", org.keycloak.common.util.Time.currentTime()).executeUpdate();
        em.flush(); em.clear();
        return changed == 1;
    }

    /** Claims activation with a compare-and-swap while preserving the safe state for reconciliation. */
    public boolean tryClaimActivation(String id, Set<IdentityProviderSetupStatus> allowedPredecessors, int now,
            us.illimite.keycloak.idpsetup.probe.ProbeScope scope) {
        for (IdentityProviderSetupStatus predecessor : allowedPredecessors) {
            int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set l.status = :activating, "
                    + "l.activationPredecessor = :predecessor, l.activatingAt = :now, "
                    + "l.version = l.version + 1 "
                    + "where l.id = :id and l.status = :predecessor and l.realmId = :realm "
                    + "and l.draftRevision = :revision and l.probeGeneration = :generation "
                    + "and l.pendingProviderInternalId = :provider and l.testConfigurationDigest = :digest")
                    .setParameter("activating", IdentityProviderSetupStatus.ACTIVATING.name())
                    .setParameter("predecessor", predecessor.name())
                    .setParameter("now", now)
                    .setParameter("id", id)
                    .setParameter("realm", scope.realmId())
                    .setParameter("revision", scope.draftRevision())
                    .setParameter("generation", scope.generation())
                    .setParameter("provider", scope.providerInternalId())
                    .setParameter("digest", scope.configurationDigest())
                    .executeUpdate();
            if (changed == 1) {
                em.flush();
                em.clear();
                return true;
            }
        }
        em.flush();
        em.clear();
        return false;
    }

    /** Stores the bounded retry result and final state only for the request that owns ACTIVATING. */
    public boolean tryCompleteActivation(String id, String completionJson, int usedAt) {
        if (completionJson == null || completionJson.length() > 1024) {
            throw new IllegalArgumentException("Completion result is missing or too large");
        }
        int changed = em.createQuery("update IdentityProviderSetupLinkEntity l set l.status = :activated, "
                + "l.tokenHash = null, l.completionResult = :completion, l.usedAt = :usedAt, l.version = l.version + 1 "
                + "where l.id = :id and l.status = :activating")
                .setParameter("activated", IdentityProviderSetupStatus.ACTIVATED.name())
                .setParameter("completion", completionJson)
                .setParameter("usedAt", usedAt)
                .setParameter("activating", IdentityProviderSetupStatus.ACTIVATING.name())
                .setParameter("id", id)
                .executeUpdate();
        em.flush();
        em.clear();
        return changed == 1;
    }

    public List<IdentityProviderSetupLink> getActivatingBefore(String realmId, int cutoff, int max) {
        return em.createQuery("select l from IdentityProviderSetupLinkEntity l where l.realmId = :realmId "
                + "and l.status = :activating and l.activatingAt < :cutoff order by l.activatingAt, l.id",
                IdentityProviderSetupLinkEntity.class)
                .setParameter("realmId", realmId)
                .setParameter("activating", IdentityProviderSetupStatus.ACTIVATING.name())
                .setParameter("cutoff", cutoff)
                .setMaxResults(Math.min(100, Math.max(1, max)))
                .getResultList().stream().map(SetupLinkRepository::toModel).toList();
    }

    public void update(IdentityProviderSetupLink link) {
        IdentityProviderSetupLinkEntity entity = em.find(IdentityProviderSetupLinkEntity.class, link.getId());
        if (entity == null) {
            return;
        }
        requireCurrentVersion(link, entity);
        toEntity(link, entity);
        em.flush();
        link.setVersion(entity.getVersion());
    }

    public void removeByRealm(String realmId) {
        em.createNamedQuery("deleteIdpSetupLinksByRealm")
                .setParameter("realmId", realmId)
                .executeUpdate();
    }

    public IdentityProviderSetupLink lockById(String id) {
        var entity = em.find(IdentityProviderSetupLinkEntity.class, id, jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
        if (entity == null) return null;
        em.refresh(entity, jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
        return toModel(entity);
    }

    public List<IdentityProviderSetupLink> getExpiringBefore(String realmId, int cutoff, int max) {
        return em.createQuery("select l from IdentityProviderSetupLinkEntity l where l.realmId=:realm "
                + "and l.expiresAt < :cutoff and l.status in :states order by l.expiresAt,l.id", IdentityProviderSetupLinkEntity.class)
                .setParameter("realm",realmId).setParameter("cutoff",cutoff)
                .setParameter("states",List.of("ACTIVE","DRAFT_CREATED","TEST_STARTED","TEST_SUCCEEDED"))
                .setMaxResults(Math.min(100,Math.max(1,max))).getResultList().stream().map(SetupLinkRepository::toModel).toList();
    }

    public List<IdentityProviderSetupLink> getExpiredBefore(String realmId, int cutoff, int max) {
        return em.createQuery("select l from IdentityProviderSetupLinkEntity l where l.realmId=:realm "
                + "and l.status=:expired and l.expiresAt < :cutoff order by l.expiresAt,l.id", IdentityProviderSetupLinkEntity.class)
                .setParameter("realm",realmId).setParameter("expired",IdentityProviderSetupStatus.EXPIRED.name())
                .setParameter("cutoff",cutoff).setMaxResults(Math.min(100,Math.max(1,max)))
                .getResultList().stream().map(SetupLinkRepository::toModel).toList();
    }

    public boolean removeExpired(String id,int cutoff) {
        int count=em.createQuery("delete from IdentityProviderSetupLinkEntity l where l.id=:id "
                + "and l.status=:expired and l.expiresAt < :cutoff")
                .setParameter("id",id).setParameter("expired",IdentityProviderSetupStatus.EXPIRED.name())
                .setParameter("cutoff",cutoff).executeUpdate();
        em.flush(); return count==1;
    }

    /** Deletes only terminal links whose terminal timestamp is older than the cutoff, in a bounded batch. */
    public int removeTerminalBefore(int cutoff, int max) {
        List<String> ids = em.createQuery("select l.id from IdentityProviderSetupLinkEntity l where "
                + "l.status in :terminal and coalesce(l.usedAt, l.revokedAt, l.expiresAt) < :cutoff "
                + "order by coalesce(l.usedAt, l.revokedAt, l.expiresAt), l.id", String.class)
                .setParameter("terminal", List.of(
                        IdentityProviderSetupStatus.ACTIVATED.name(),
                        IdentityProviderSetupStatus.REVOKED.name(),
                        IdentityProviderSetupStatus.FAILED.name()))
                .setParameter("cutoff", cutoff)
                .setMaxResults(Math.min(500, Math.max(1, max)))
                .getResultList();
        return ids.isEmpty() ? 0 : em.createQuery(
                "delete from IdentityProviderSetupLinkEntity l where l.id in :ids")
                .setParameter("ids", ids).executeUpdate();
    }

    static void toEntity(IdentityProviderSetupLink link, IdentityProviderSetupLinkEntity entity) {
        entity.setRealmId(link.getRealmId());
        entity.setTokenHash(link.getStatus() != null && link.getStatus().isTerminal() ? null : link.getTokenHash());
        entity.setSessionTokenHash(link.getSessionTokenHash());
        entity.setCsrfTokenHash(link.getCsrfTokenHash());
        entity.setExchangedAt(link.getExchangedAt());
        entity.setSessionExpiresAt(link.getSessionExpiresAt());
        entity.setPurpose(link.getPurpose() == null ? null : link.getPurpose().name());
        entity.setRequireTwoSuccessfulTests(link.isRequireTwoSuccessfulTests());
        entity.setProvisioningOffered(link.isProvisioningOffered());
        entity.setProvisioningWithdrawnAt(link.getProvisioningWithdrawnAt());
        entity.setProvisioningScopes(link.getProvisioningScopes());
        entity.setConnectionDisplayName(link.getConnectionDisplayName());
        entity.setShowOnLogin(link.isShowOnLogin());
        entity.setProvisioningTokenDays(link.getProvisioningTokenDays());
        entity.setProvisioningConnectionId(link.getProvisioningConnectionId());
        entity.setProfileId(link.getProfileId());
        entity.setProfileRevision(link.getProfileRevision());
        entity.setPolicySnapshotJson(link.getPolicySnapshotJson());
        entity.setMaintenancePlanJson(link.getMaintenancePlanJson());
        entity.setTargetUpdateRevision(link.getTargetUpdateRevision());
        entity.setPolicyHash(link.getPolicyHash());
        entity.setActivationPolicyJson(link.getActivationPolicyJson());
        entity.setTargetProviderInternalId(link.getTargetProviderInternalId());
        entity.setTargetProviderAliasSnapshot(link.getTargetProviderAliasSnapshot());
        entity.setTargetProviderFingerprint(link.getTargetProviderFingerprint());
        entity.setTargetProviderOrganizationId(link.getTargetProviderOrganizationId());
        entity.setOrganizationId(link.getOrganizationId());
        entity.setOrganizationIds(link.getOrganizationIds());
        entity.setAllowedProviderTypesJson(writeList(link.getAllowedProviderTypes()));
        entity.setAllowedDomainsJson(writeList(link.getAllowedDomains()));
        entity.setPendingIdentityProviderAlias(link.getPendingIdentityProviderAlias());
        entity.setPendingProviderInternalId(link.getPendingProviderInternalId());
        entity.setDraftRevision(link.getDraftRevision());
        entity.setProbeGeneration(link.getProbeGeneration());
        entity.setTestConfigurationDigest(link.getTestConfigurationDigest());
        entity.setCreatedByUserId(link.getCreatedByUserId());
        entity.setCreatedAt(link.getCreatedAt());
        entity.setExpiresAt(link.getExpiresAt());
        entity.setUsedAt(link.getUsedAt());
        entity.setRevokedAt(link.getRevokedAt());
        entity.setStatus(link.getStatus() == null ? null : link.getStatus().name());
        entity.setLastError(link.getLastError());
        entity.setCompletionResult(link.getCompletionResult());
        entity.setActivationPredecessor(link.getActivationPredecessor() == null
                ? null : link.getActivationPredecessor().name());
        entity.setActivatingAt(link.getActivatingAt());
    }

    static void requireCurrentVersion(
            IdentityProviderSetupLink link, IdentityProviderSetupLinkEntity entity) {
        if (link.getVersion() != entity.getVersion()) {
            throw new OptimisticLockException("Setup link was modified concurrently");
        }
    }

    static IdentityProviderSetupLink toModel(IdentityProviderSetupLinkEntity entity) {
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setId(entity.getId());
        link.setRealmId(entity.getRealmId());
        link.setTokenHash(entity.getTokenHash());
        link.setSessionTokenHash(entity.getSessionTokenHash());
        link.setCsrfTokenHash(entity.getCsrfTokenHash());
        link.setExchangedAt(entity.getExchangedAt());
        link.setSessionExpiresAt(entity.getSessionExpiresAt());
        link.setPurpose(SetupLinkPurpose.valueOf(entity.getPurpose()));
        link.setRequireTwoSuccessfulTests(entity.isRequireTwoSuccessfulTests());
        link.setProvisioningOffered(entity.isProvisioningOffered());
        link.setProvisioningWithdrawnAt(entity.getProvisioningWithdrawnAt());
        link.setProvisioningScopes(entity.getProvisioningScopes());
        link.setConnectionDisplayName(entity.getConnectionDisplayName());
        link.setShowOnLogin(entity.isShowOnLogin());
        link.setProvisioningTokenDays(entity.getProvisioningTokenDays());
        link.setProvisioningConnectionId(entity.getProvisioningConnectionId());
        link.setProfileId(entity.getProfileId());
        link.setProfileRevision(entity.getProfileRevision());
        link.setPolicySnapshotJson(entity.getPolicySnapshotJson());
        link.setMaintenancePlanJson(entity.getMaintenancePlanJson());
        link.setTargetUpdateRevision(entity.getTargetUpdateRevision());
        link.setPolicyHash(entity.getPolicyHash());
        link.setActivationPolicyJson(entity.getActivationPolicyJson());
        link.setTargetProviderInternalId(entity.getTargetProviderInternalId());
        link.setTargetProviderAliasSnapshot(entity.getTargetProviderAliasSnapshot());
        link.setTargetProviderFingerprint(entity.getTargetProviderFingerprint());
        link.setTargetProviderOrganizationId(entity.getTargetProviderOrganizationId());
        link.setVersion(entity.getVersion());
        link.setOrganizationId(entity.getOrganizationId());
        if (!entity.getOrganizationIds().isEmpty()) link.setOrganizationIds(entity.getOrganizationIds());
        link.setAllowedProviderTypes(readList(entity.getAllowedProviderTypesJson()));
        link.setAllowedDomains(readList(entity.getAllowedDomainsJson()));
        link.setPendingIdentityProviderAlias(entity.getPendingIdentityProviderAlias());
        link.setPendingProviderInternalId(entity.getPendingProviderInternalId());
        link.setDraftRevision(entity.getDraftRevision());
        link.setProbeGeneration(entity.getProbeGeneration());
        link.setTestConfigurationDigest(entity.getTestConfigurationDigest());
        link.setCreatedByUserId(entity.getCreatedByUserId());
        link.setCreatedAt(entity.getCreatedAt());
        link.setExpiresAt(entity.getExpiresAt());
        link.setUsedAt(entity.getUsedAt());
        link.setRevokedAt(entity.getRevokedAt());
        link.setStatus(entity.getStatus() == null ? null : IdentityProviderSetupStatus.valueOf(entity.getStatus()));
        link.setLastError(entity.getLastError());
        link.setCompletionResult(entity.getCompletionResult());
        link.setActivationPredecessor(entity.getActivationPredecessor() == null
                ? null : IdentityProviderSetupStatus.valueOf(entity.getActivationPredecessor()));
        link.setActivatingAt(entity.getActivatingAt());
        return link;
    }

    private static String writeList(List<String> values) {
        if (values == null) {
            return null;
        }
        try {
            return JsonSerialization.writeValueAsString(values);
        } catch (IOException e) {
            throw new RuntimeException("Failed to serialize setup link list", e);
        }
    }

    private static List<String> readList(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        try {
            return JsonSerialization.readValue(json, STRING_LIST);
        } catch (IOException e) {
            throw new RuntimeException("Failed to deserialize setup link list", e);
        }
    }
}
