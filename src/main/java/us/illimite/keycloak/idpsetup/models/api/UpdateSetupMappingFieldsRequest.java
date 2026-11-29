package us.illimite.keycloak.idpsetup.models.api;

import java.util.Set;

public record UpdateSetupMappingFieldsRequest(Set<String> approvedMappingFields) {}
