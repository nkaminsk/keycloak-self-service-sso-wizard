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

/** Explicit SAML create fields. Service-provider keys and arbitrary Keycloak flags are intentionally absent. */
public final class SamlConfigurationRequest {

    private String entityId;
    private String singleSignOnServiceUrl;
    private String singleLogoutServiceUrl;
    private String nameIdPolicyFormat;
    private String principalType;
    private String principalAttribute;
    private Boolean signAuthnRequests;
    private String requestBinding;
    private List<String> signingCertificates;
    private String metadataXml;
    private final Map<String, Object> unknown = new LinkedHashMap<>();

    public SamlConfigurationRequest() { }

    public SamlConfigurationRequest(SamlConfigurationRequest original) {
        this.entityId = original.entityId;
        this.singleSignOnServiceUrl = original.singleSignOnServiceUrl;
        this.singleLogoutServiceUrl = original.singleLogoutServiceUrl;
        this.nameIdPolicyFormat = original.nameIdPolicyFormat;
        this.principalType = original.principalType;
        this.principalAttribute = original.principalAttribute;
        this.signAuthnRequests = original.signAuthnRequests;
        this.requestBinding = original.requestBinding;
        this.metadataXml = original.metadataXml;
        this.signingCertificates = original.signingCertificates == null ? null : new java.util.ArrayList<>(original.signingCertificates);
        this.unknown.putAll(original.unknown);
    }

    @JsonAnySetter
    public void captureUnknown(String name, Object value) {
        unknown.put(name, value);
    }

    public void validateNoUnknownFields() {
        if (!unknown.isEmpty()) {
            throw ProtocolValidationException.unknownFields(unknown.keySet());
        }
    }

    public String getEntityId() { return entityId; }
    public void setEntityId(String entityId) { this.entityId = entityId; }
    public String getSingleSignOnServiceUrl() { return singleSignOnServiceUrl; }
    public void setSingleSignOnServiceUrl(String value) { this.singleSignOnServiceUrl = value; }
    public String getSingleLogoutServiceUrl() { return singleLogoutServiceUrl; }
    public void setSingleLogoutServiceUrl(String value) { this.singleLogoutServiceUrl = value; }
    public String getNameIdPolicyFormat() { return nameIdPolicyFormat; }
    public void setNameIdPolicyFormat(String value) { this.nameIdPolicyFormat = value; }
    public String getPrincipalType() { return principalType; }
    public void setPrincipalType(String principalType) { this.principalType = principalType; }
    public String getPrincipalAttribute() { return principalAttribute; }
    public void setPrincipalAttribute(String value) { this.principalAttribute = value; }
    public String getRequestBinding() { return requestBinding; }
    public void setRequestBinding(String value) { requestBinding = value; }
    public Boolean getSignAuthnRequests() { return signAuthnRequests; }
    public void setSignAuthnRequests(Boolean value) { this.signAuthnRequests = value; }
    public List<String> getSigningCertificates() { return signingCertificates; }
    public void setSigningCertificates(List<String> value) { this.signingCertificates = value; }
    public String getMetadataXml() { return metadataXml; }
    public void setMetadataXml(String metadataXml) { this.metadataXml = metadataXml; }
}
