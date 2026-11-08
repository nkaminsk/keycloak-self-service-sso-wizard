/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.protocol;

import java.util.Set;

import jakarta.ws.rs.core.Response.Status;

import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

/** A stable, non-secret protocol validation failure mapped to HTTP 400 at the REST boundary. */
public final class ProtocolValidationException extends IdentityProviderSetupException {

    private final String code;

    private ProtocolValidationException(String code, String message) {
        super(code, message, Status.BAD_REQUEST);
        this.code = code;
    }

    public String getCode() {
        return code;
    }

    public static ProtocolValidationException invalid(String field) {
        String safeField = field == null ? "request" : field.replaceAll("[^A-Za-z0-9]+", "_")
                .replaceAll("([a-z])([A-Z])", "$1_$2").toLowerCase(java.util.Locale.ROOT);
        return new ProtocolValidationException("invalid_" + safeField, "A protocol configuration field is invalid");
    }

    public static ProtocolValidationException code(String code, String message) {
        return new ProtocolValidationException(code, message);
    }

    public static ProtocolValidationException unknownFields(Set<String> ignoredNames) {
        return new ProtocolValidationException("unknown_fields", "Request contains unsupported fields");
    }
}
