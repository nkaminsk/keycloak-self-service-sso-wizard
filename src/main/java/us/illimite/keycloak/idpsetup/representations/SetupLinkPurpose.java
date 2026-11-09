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
 * What a self-service setup link lets the external user do. A link's purpose is fixed at creation and, like
 * every other link attribute, immutable thereafter.
 */
public enum SetupLinkPurpose {

    /** Configure and activate a brand-new identity provider (the original, default behaviour). */
    CREATE,

    /** Rotate only the client secret or IdP verification certificates of one existing provider. */
    ROTATE_CREDENTIALS,

    /** Frozen, explicitly scoped structural maintenance of an existing organization connection. */
    MAINTAIN,

    /** Add provisioning to an existing, active connection; single sign-on settings are never offered. */
    PROVISION;

    /**
     * Parses the admin request's optional purpose. Stored rows always carry an explicit enum value.
     * @return the purpose named by {@code value}, or {@link #CREATE} when {@code value} is {@code null}/blank.
     */
    public static SetupLinkPurpose fromString(String value) {
        if (value == null || value.isBlank()) {
            return CREATE;
        }
        return valueOf(value);
    }
}
