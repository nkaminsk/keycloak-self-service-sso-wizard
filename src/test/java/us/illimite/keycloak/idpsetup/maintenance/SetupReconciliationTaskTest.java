/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.maintenance;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class SetupReconciliationTaskTest {

    @Test
    public void ownedDraftCanBeSafelyResetForRetry() {
        assertEquals(SetupReconciliationTask.Decision.RESET,
                SetupReconciliationTask.decide(true, false));
    }

    @Test
    public void completionCanBeFinalizedButAmbiguousMissingDraftFailsClosed() {
        assertEquals(SetupReconciliationTask.Decision.FINALIZE,
                SetupReconciliationTask.decide(false, true));
        assertEquals(SetupReconciliationTask.Decision.FAIL,
                SetupReconciliationTask.decide(false, false));
    }
}
