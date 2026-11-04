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
package us.illimite.keycloak.idpsetup.representations;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class IdentityProviderSetupStatusTest {

    @Test
    public void terminalStatesCannotProgress() {
        assertTrue(IdentityProviderSetupStatus.ACTIVATED.isTerminal());
        assertTrue(IdentityProviderSetupStatus.REVOKED.isTerminal());
        assertTrue(IdentityProviderSetupStatus.EXPIRED.isTerminal());
        assertTrue(IdentityProviderSetupStatus.FAILED.isTerminal());
    }

    @Test
    public void inFlightStatesAreNotTerminal() {
        assertFalse(IdentityProviderSetupStatus.ACTIVE.isTerminal());
        assertFalse(IdentityProviderSetupStatus.DRAFT_CREATED.isTerminal());
        assertFalse(IdentityProviderSetupStatus.TEST_STARTED.isTerminal());
        assertFalse(IdentityProviderSetupStatus.ACTIVATING.isTerminal());
        assertFalse(IdentityProviderSetupStatus.TEST_SUCCEEDED.isTerminal());
    }
}
