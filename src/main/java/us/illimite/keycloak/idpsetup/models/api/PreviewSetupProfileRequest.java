package us.illimite.keycloak.idpsetup.models.api;

import java.util.List;
import java.util.Set;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public record PreviewSetupProfileRequest(
        String organizationId,
        List<String> organizationIds,
        Integer revision,
        Set<SetupPolicy.Protocol> protocols,
        Integer ttlSeconds,
        Boolean requireTwoSuccessfulTests,
        SetupLinkPurpose purpose) {}
