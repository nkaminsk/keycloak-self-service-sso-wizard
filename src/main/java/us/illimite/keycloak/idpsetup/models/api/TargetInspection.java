package us.illimite.keycloak.idpsetup.models.api;

import java.util.*;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Passive state only. Certificate DER, secrets, claims and internal proof digests are never serialized. */
public record TargetInspection(String providerType, String displayName, boolean enabled, String status,
        boolean drift, boolean clientSecretRotationSupported, boolean certificateChangesSupported, boolean backchannelLogoutOwnerManaged,
        Map<String,Boolean> credentialPresent, List<Certificate> certificates,
        Map<String,String> endpoints, List<IdentityProviderSetupDraftRequest.SetupMapper> mappers,
        Set<SetupPolicy.MaintenanceCapability> maintenanceCapabilities) {
    public record Certificate(String fingerprint,long notBefore,long notAfter,String status) {}
}
