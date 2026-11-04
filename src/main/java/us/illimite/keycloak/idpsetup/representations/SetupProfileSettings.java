package us.illimite.keycloak.idpsetup.representations;

import java.util.Set;

/** Shared owner-settings value for profile read/write and the deployment configuration summary. */
@com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.ALWAYS)
public record SetupProfileSettings(Set<String> completionOrigins, String defaultProfileId, Integer defaultProfileRevision,
        Set<String> effectiveCompletionOrigins, String inheritedDefaultProfileId, Integer inheritedDefaultProfileRevision,
        String inheritedDefaultProfileName, String supportUrl, String returnUrl,
        String inheritedSupportUrl, String inheritedReturnUrl,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL) Set<String> approvedMappingFields,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL) Set<String> availableMappingFields) {
    public SetupProfileSettings(Set<String> completionOrigins, String defaultProfileId, Integer defaultProfileRevision,
            Set<String> effectiveCompletionOrigins, String inheritedDefaultProfileId, Integer inheritedDefaultProfileRevision,
            String inheritedDefaultProfileName, String supportUrl, String returnUrl, String inheritedSupportUrl, String inheritedReturnUrl) {
        this(completionOrigins, defaultProfileId, defaultProfileRevision, effectiveCompletionOrigins, inheritedDefaultProfileId,
                inheritedDefaultProfileRevision, inheritedDefaultProfileName, supportUrl, returnUrl, inheritedSupportUrl, inheritedReturnUrl, null, null);
    }
    public SetupProfileSettings(Set<String> completionOrigins, String defaultProfileId, Integer defaultProfileRevision,
            Set<String> effectiveCompletionOrigins, String inheritedDefaultProfileId, Integer inheritedDefaultProfileRevision,
            String inheritedDefaultProfileName) {
        this(completionOrigins, defaultProfileId, defaultProfileRevision, effectiveCompletionOrigins,
                inheritedDefaultProfileId, inheritedDefaultProfileRevision, inheritedDefaultProfileName, null, null, null, null);
    }
    public SetupProfileSettings(Set<String> completionOrigins, String defaultProfileId, Integer defaultProfileRevision) {
        this(completionOrigins, defaultProfileId, defaultProfileRevision, completionOrigins, null, null, null);
    }
}
