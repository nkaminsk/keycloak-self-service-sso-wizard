package us.illimite.keycloak.scim.models.api;

public record CreateConnection(String organizationId, String clientInternalId, String targetProviderInternalId,
                               Boolean externalIdIsBrokerSubject, Boolean usersAllowed, Boolean groupsAllowed) {}
