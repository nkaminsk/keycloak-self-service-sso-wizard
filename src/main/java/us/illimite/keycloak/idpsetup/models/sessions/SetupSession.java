/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.models.sessions;

/** Safe, resolved browser-session context. Raw cookie and CSRF values are never retained here. */
public record SetupSession(String linkId, String csrfHash, int expiresAt) {
}
