/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.representations;

/** Anti-CSRF material, expiry and a nonsecret selector for the link-specific HttpOnly cookie. */
public record SetupExchangeResponse(String csrfToken, int expiresAt, String contextId) {
}
