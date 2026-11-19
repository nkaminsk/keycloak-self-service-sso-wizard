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

/**
 * Lifecycle status of a self-service identity provider setup link.
 */
public enum IdentityProviderSetupStatus {

    /** The link has been created and may be used to create a draft identity provider. */
    ACTIVE,
    /** A hidden/disabled draft identity provider has been created for this link. */
    DRAFT_CREATED,
    /** A test login against the draft provider has been initiated. */
    TEST_STARTED,
    /** A probe completed with a stable identifier verdict. */
    TEST_SUCCEEDED,
    /** One request owns the activation mutation; other callers must wait or retry. */
    ACTIVATING,
    /** The draft provider has been activated (and optionally linked to an organization). */
    ACTIVATED,
    /** The link has been revoked/cancelled and its draft provider (if any) removed. */
    REVOKED,
    /** The link expired before activation; its draft provider (if any) was removed. */
    EXPIRED,
    /**
     * Activation reconciliation could not determine whether the native mutation completed safely.
     * The accompanying {@code lastError} identifies the ambiguous state for operator inspection.
     */
    FAILED;

    public boolean acceptsProbe() {
        return this == TEST_STARTED || this == TEST_SUCCEEDED;
    }

    /**
     * @return {@code true} if the link can no longer be used to progress the setup flow.
     */
    public boolean isTerminal() {
        return this == ACTIVATED || this == REVOKED || this == EXPIRED || this == FAILED;
    }
}
