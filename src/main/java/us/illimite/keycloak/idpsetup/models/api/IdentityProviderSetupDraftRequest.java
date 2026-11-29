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
package us.illimite.keycloak.idpsetup.models.api;

import java.util.List;

import java.util.LinkedHashMap;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAnySetter;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;

/**
 * Ticket-scoped request to create a hidden/disabled draft identity provider. The external setup user never
 * supplies an alias or organization id - those are derived server-side from the setup link.
 */
public class IdentityProviderSetupDraftRequest {

    /** The provider type to configure, e.g. {@code saml}. Must be one of the link's allowed provider types. */
    private String providerType;

    /** Optional human-friendly display name for the provider. */
    private String displayName;

    /** Typed SAML fields, present only when {@code providerType=saml}. */
    private SamlConfigurationRequest saml;

    /** Typed OIDC fields, present only when {@code providerType=oidc}. */
    private OidcConfigurationRequest oidc;

    /** Credential-only fields, present only for a rotation link. */
    private CredentialRotationRequest rotation;
    private us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest maintenance;
    public us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest getMaintenance() { return maintenance; }
    public void setMaintenance(us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest value) { maintenance = value; }

    /** Attribute mappers to create alongside the draft provider. */
    private List<SetupMapper> mappers;

    private final Map<String, Object> unknown = new LinkedHashMap<>();

    public String getProviderType() {
        return providerType;
    }

    public void setProviderType(String providerType) {
        this.providerType = providerType;
    }

    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        this.displayName = displayName;
    }

    public SamlConfigurationRequest getSaml() {
        return saml;
    }

    public void setSaml(SamlConfigurationRequest saml) {
        this.saml = saml;
    }

    public OidcConfigurationRequest getOidc() {
        return oidc;
    }

    public void setOidc(OidcConfigurationRequest oidc) {
        this.oidc = oidc;
    }

    public CredentialRotationRequest getRotation() {
        return rotation;
    }

    public void setRotation(CredentialRotationRequest rotation) {
        this.rotation = rotation;
    }

    @JsonAnySetter
    public void captureUnknown(String name, Object value) {
        unknown.put(name, value);
    }

    public void validateNoUnknownFields() {
        if (!unknown.isEmpty()) {
            throw ProtocolValidationException.unknownFields(unknown.keySet());
        }
        if (displayName != null) {
            requireDisplayName(displayName);
        }
        if (mappers != null) {
            for (SetupMapper mapper : mappers) {
                if (mapper == null) {
                    throw ProtocolValidationException.invalid("mappers");
                }
                mapper.validateNoUnknownFields();
            }
        }
        if (maintenance != null) maintenance.validate();
        if (rotation != null) {
            rotation.validateNoUnknownFields();
        }
    }

    public List<SetupMapper> getMappers() {
        return mappers;
    }

    public void setMappers(List<SetupMapper> mappers) {
        this.mappers = mappers;
    }

    private static final int MAX_DISPLAY_NAME_LENGTH = 100;

    /**
     * Recipient-chosen login button text. Control and invisible formatting characters (including bidirectional
     * overrides and zero-width characters) are rejected so the rendered name cannot disguise its real text.
     */
    public static String requireDisplayName(String value) {
        if (value == null || value.isBlank() || value.length() > MAX_DISPLAY_NAME_LENGTH
                || value.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT)) {
            throw ProtocolValidationException.invalid("displayName");
        }
        return value;
    }

    /**
     * A simple attribute mapper definition. Restricted, by design, to attribute-importer style mappers so
     * the setup user cannot select arbitrary mapper types.
     */
    public static class SetupMapper {

        private String name;
        private String attributeName;
        private String userAttribute;
        private us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy.SourceKind sourceKind;
        public us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy.SourceKind getSourceKind() { return sourceKind; }
        public void setSourceKind(us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy.SourceKind value) { sourceKind = value; }
        private final Map<String, Object> unknown = new LinkedHashMap<>();

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getAttributeName() {
            return attributeName;
        }

        public void setAttributeName(String attributeName) {
            this.attributeName = attributeName;
        }

        public String getUserAttribute() {
            return userAttribute;
        }

        public void setUserAttribute(String userAttribute) {
            this.userAttribute = userAttribute;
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
    }
}
