/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.network;

import jakarta.ws.rs.core.Response.Status;

import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

/** Stable, non-reflective outbound endpoint validation error. */
public final class NetworkPolicyException extends IdentityProviderSetupException {

    private final String code;

    NetworkPolicyException(String code) {
        super(code, "An identity-provider endpoint is not permitted", Status.BAD_REQUEST);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
