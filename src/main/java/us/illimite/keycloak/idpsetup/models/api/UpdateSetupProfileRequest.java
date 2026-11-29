package us.illimite.keycloak.idpsetup.models.api;

import com.fasterxml.jackson.databind.JsonNode;

public record UpdateSetupProfileRequest(String name, JsonNode policy, Long expectedVersion, Boolean enabled) {}
