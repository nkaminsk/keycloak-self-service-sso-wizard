package us.illimite.keycloak.scim.models.api;

import java.util.List;

public record ConnectionView(String id, String organizationId, String targetProviderId,
        String clientId, String state, boolean usersAllowed, boolean groupsAllowed,
        boolean externalIdIsBrokerSubject, long version, List<String> scopes) {}
