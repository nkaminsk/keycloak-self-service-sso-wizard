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
        assertEquals(SetupMaintenance.Decision.RESET,
                SetupMaintenance.decide(true, false));
    }

    @Test
    public void completionCanBeFinalizedButAmbiguousMissingDraftFailsClosed() {
        assertEquals(SetupMaintenance.Decision.FINALIZE,
                SetupMaintenance.decide(false, true));
        assertEquals(SetupMaintenance.Decision.FAIL,
                SetupMaintenance.decide(false, false));
    }
}
