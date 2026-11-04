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
package us.illimite.keycloak.idpsetup.maintenance;

import java.util.List;
import java.util.stream.Collectors;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.timer.ScheduledTask;
import org.keycloak.common.util.Time;

import us.illimite.keycloak.idpsetup.audit.SetupAuditService;
import us.illimite.keycloak.idpsetup.jpa.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.security.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupService;

/**
 * Periodically marks expired, not-yet-activated setup links as expired and removes their hidden draft identity
 * providers. Without this, a link that is generated and then abandoned (its ticket never reopened) would leave a
 * draft provider and a database row behind forever, since expiry is otherwise only applied lazily when a ticket
 * is accessed.
 * <p>
 * The work is idempotent (re-running over an already-cleaned link is a no-op), so it is safe to run on every
 * node without cluster coordination.
 */
public class ExpiredSetupLinkCleanupTask implements ScheduledTask {

    @Override
    public void run(KeycloakSession session) {
        DeploymentPolicy policy = DeploymentPolicy.fromEnvironment();
        int now = Time.currentTime();
        // Snapshot the realm ids first so we are not iterating the realm stream while mutating providers within it.
        List<String> realmIds = session.realms().getRealmsStream()
                .map(RealmModel::getId)
                .collect(Collectors.toList());

        for (String realmId : realmIds) {
            RealmModel realm = session.realms().getRealm(realmId);
            if (realm == null) {
                continue;
            }
            session.getContext().setRealm(realm);
            IdentityProviderSetupService lifecycle = new IdentityProviderSetupService(session);
            lifecycle.cleanupExpiredDrafts(realm);
            lifecycle.cleanupExpiredMetadata(realm, now - policy.expiredRetentionDays() * 24 * 60 * 60, 100);
        }
        new SetupLinkRepository(session).removeTerminalBefore(
                now - policy.terminalRetentionDays() * 24 * 60 * 60, 500);
        SetupAuditService.cleanupBefore(session,
                now - policy.auditRetentionDays() * 24 * 60 * 60, 500);
    }
}
