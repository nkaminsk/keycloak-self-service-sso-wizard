package us.illimite.keycloak.idpsetup.models.api;

import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;

public record UpdateSetupProfileSettingsRequest(Set<String> completionOrigins, String defaultProfileId, Integer defaultProfileRevision,
        JsonNode supportUrl, JsonNode returnUrl, Set<String> approvedMappingFields) {}
