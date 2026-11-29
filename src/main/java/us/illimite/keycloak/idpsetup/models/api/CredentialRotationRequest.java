/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.models.api;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAnySetter;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;

/** Credential-only maintenance input. Structural protocol and routing fields are intentionally absent. */
public final class CredentialRotationRequest {

    private String clientSecret;
    private List<String> signingCertificates;
    private String metadataXml;
    private final Map<String, Object> unknown = new LinkedHashMap<>();

    @JsonAnySetter
    public void captureUnknown(String name, Object value) {
        unknown.put(name, value);
    }

    public void validateNoUnknownFields() {
        if (!unknown.isEmpty()) {
            throw ProtocolValidationException.unknownFields(unknown.keySet());
        }
    }

    public String getClientSecret() { return clientSecret; }
    public void setClientSecret(String clientSecret) { this.clientSecret = clientSecret; }
    public List<String> getSigningCertificates() { return signingCertificates; }
    public void setSigningCertificates(List<String> signingCertificates) {
        this.signingCertificates = signingCertificates;
    }
    public String getMetadataXml() { return metadataXml; }
    public void setMetadataXml(String metadataXml) { this.metadataXml = metadataXml; }
}
