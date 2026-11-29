/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.models.probes;

/** Minimum ephemeral material required for equality-only stability comparison. */
public record ProbePayload(String subject, String email, String actualNameIdFormat, boolean forcedReauthentication,
        boolean samlNameIdPrincipal) {
    public ProbePayload(String subject, String email, String actualNameIdFormat, boolean forcedReauthentication) {
        this(subject, email, actualNameIdFormat, forcedReauthentication, true);
    }
    public ProbePayload(String subject, String email) {
        this(subject, email, null, false);
    }
}
