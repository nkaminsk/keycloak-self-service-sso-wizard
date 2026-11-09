/*
 * Copyright 2026 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.representations;

/** One-time reveal of the SCIM endpoint and bearer token created from a setup session. */
public record ProvisioningIssuedRepresentation(String connectionId, String scimBaseUrl, String token, long expiresAt) {
    @Override public String toString() {
        return "ProvisioningIssuedRepresentation[connectionId=" + connectionId + ", token=redacted]";
    }
}
