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
 * Ticket-scoped response returned after the draft identity provider is activated.
 */
public class IdentityProviderSetupActivationResponse {

    private boolean activated;
    private boolean linkedToOrganization;
    private IdentityProviderSetupStatus status;

    public boolean isActivated() {
        return activated;
    }

    public void setActivated(boolean activated) {
        this.activated = activated;
    }

    public boolean isLinkedToOrganization() {
        return linkedToOrganization;
    }

    public void setLinkedToOrganization(boolean linkedToOrganization) {
        this.linkedToOrganization = linkedToOrganization;
    }

    public IdentityProviderSetupStatus getStatus() {
        return status;
    }

    public void setStatus(IdentityProviderSetupStatus status) {
        this.status = status;
    }
}
