package us.illimite.keycloak.idpsetup.models.api;

import java.util.List;

public record AddConnectionOrganizationsRequest(List<String> organizationIds) {}
