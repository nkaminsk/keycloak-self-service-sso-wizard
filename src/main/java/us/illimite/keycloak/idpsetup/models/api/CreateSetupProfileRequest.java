package us.illimite.keycloak.idpsetup.models.api;

import com.fasterxml.jackson.databind.JsonNode;

public record CreateSetupProfileRequest(String name, JsonNode policy) {}
