/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.maintenance;

import java.util.List;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.timer.ScheduledTask;

import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupService;

/** Bounded, fail-closed repair of activation claims left stale by abnormal process termination. */
public final class SetupReconciliationTask implements ScheduledTask {

    public enum Decision { RESET, FINALIZE, FAIL }

    public static Decision decide(boolean ownedDraftExists, boolean completionPresent) {
        if (completionPresent) {
            return Decision.FINALIZE;
        }
        return ownedDraftExists ? Decision.RESET : Decision.FAIL;
    }

    @Override
    public void run(KeycloakSession session) {
        List<String> realmIds = session.realms().getRealmsStream().map(RealmModel::getId).toList();
        for (String realmId : realmIds) {
            RealmModel realm = session.realms().getRealm(realmId);
            if (realm != null) {
                session.getContext().setRealm(realm);
                new IdentityProviderSetupService(session).reconcileActivating(realm);
            }
        }
    }
}
