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
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAnySetter;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;

/** Explicit OIDC create fields. No arbitrary Keycloak config keys cross the public boundary. */
public final class OidcConfigurationRequest {

    private String issuer;
    private String authorizationUrl;
    private String tokenUrl;
    private String userInfoUrl;
    private String jwksUrl;
    private String clientId;
    private String clientSecret;
    private String clientAuthMethod;
    private String jwtAudience;
    private String discoveryJson;
    private final Map<String, Object> unknown = new LinkedHashMap<>();

    public OidcConfigurationRequest() { }

    public OidcConfigurationRequest(OidcConfigurationRequest original) {
        this.issuer = original.issuer;
        this.authorizationUrl = original.authorizationUrl;
        this.tokenUrl = original.tokenUrl;
        this.userInfoUrl = original.userInfoUrl;
        this.jwksUrl = original.jwksUrl;
        this.clientId = original.clientId;
        this.clientSecret = original.clientSecret;
        this.clientAuthMethod = original.clientAuthMethod;
        this.jwtAudience = original.jwtAudience;
        this.discoveryJson = original.discoveryJson;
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

    public String getIssuer() { return issuer; }
    public void setIssuer(String issuer) { this.issuer = issuer; }
    public String getAuthorizationUrl() { return authorizationUrl; }
    public void setAuthorizationUrl(String authorizationUrl) { this.authorizationUrl = authorizationUrl; }
    public String getTokenUrl() { return tokenUrl; }
    public void setTokenUrl(String tokenUrl) { this.tokenUrl = tokenUrl; }
    public String getUserInfoUrl() { return userInfoUrl; }
    public void setUserInfoUrl(String userInfoUrl) { this.userInfoUrl = userInfoUrl; }
    public String getJwksUrl() { return jwksUrl; }
    public void setJwksUrl(String jwksUrl) { this.jwksUrl = jwksUrl; }
    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }
    public String getClientSecret() { return clientSecret; }
    public void setClientSecret(String clientSecret) { this.clientSecret = clientSecret; }
    public String getClientAuthMethod() { return clientAuthMethod; }
    public void setClientAuthMethod(String clientAuthMethod) { this.clientAuthMethod = clientAuthMethod; }
    public String getJwtAudience() { return jwtAudience; }
    public void setJwtAudience(String value) { jwtAudience = value; }
    public String getDiscoveryJson() { return discoveryJson; }
    public void setDiscoveryJson(String discoveryJson) { this.discoveryJson = discoveryJson; }
}
