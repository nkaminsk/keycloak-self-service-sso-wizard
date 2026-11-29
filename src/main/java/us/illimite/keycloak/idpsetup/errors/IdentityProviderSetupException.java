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
package us.illimite.keycloak.idpsetup.errors;

import jakarta.ws.rs.core.Response;

import us.illimite.keycloak.idpsetup.services.invitations.IdentityProviderSetupService;

/**
 * Domain exception raised by {@link IdentityProviderSetupService}. It deliberately does <b>not</b> extend
 * {@code WebApplicationException} so the service stays decoupled from the JAX-RS runtime and remains usable
 * (and unit-testable) outside an HTTP request. The desired HTTP status is carried as a plain enum and mapped
 * to a response by the REST resources at the boundary (they catch this and build the {@link Response}).
 */
public class IdentityProviderSetupException extends RuntimeException {

    private final String error;
    private final Response.Status status;

    public IdentityProviderSetupException(String error, String message, Response.Status status) {
        super(message);
        this.error = error;
        this.status = status;
    }

    public String getError() {
        return error;
    }

    public Response.Status getStatus() {
        return status;
    }

    /** Only emitted after expiry cleanup has completed; the 410 response must commit those writes. */
    public static final class ExpiredAfterCleanup extends IdentityProviderSetupException {
        public ExpiredAfterCleanup() {
            super("gone", "Setup link has expired", Response.Status.GONE);
        }
    }
}
