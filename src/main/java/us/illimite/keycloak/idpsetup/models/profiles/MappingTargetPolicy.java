package us.illimite.keycloak.idpsetup.models.profiles;

import java.util.Locale;
import java.util.Set;

/** Native profile metadata is necessary, but never sufficient, to authorize privileged targets. */
public final class MappingTargetPolicy {
    private static final Set<String> BUILTINS = Set.of("email", "firstName", "lastName", "username");
    private static final Set<String> RESERVED = Set.of("id", "enabled", "emailverified", "usernameverified", "password", "otp", "totp", "requiredactions", "notbefore", "createdtimestamp", "federationlink", "serviceaccountclientid", "ldapid", "entryuuid", "externalid", "active");
    private MappingTargetPolicy() {}

    public static void requireSafeName(String target) {
        if (target == null || !target.matches("[A-Za-z][A-Za-z0-9_.-]{0,127}")) throw SetupPolicy.invalid();
        String lower = target.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        if (RESERVED.contains(lower) || lower.contains("credential") || lower.contains("role")
                || lower.contains("group") || lower.contains("organization") || lower.contains("broker")
                || lower.contains("federatedidentity") || lower.startsWith("kc") || lower.startsWith("keycloak")
                || lower.startsWith("illimite") || lower.startsWith("unified") || lower.startsWith("internal")
                || lower.startsWith("managedidentity") || lower.startsWith("attributes")) throw SetupPolicy.invalid();
    }

    public static void validate(String target, Set<String> nativeAttributes, boolean explicitOwnerProfile) {
        requireSafeName(target);
        if (!BUILTINS.contains(target) && (!explicitOwnerProfile || nativeAttributes == null || !nativeAttributes.contains(target))) throw SetupPolicy.invalid();
    }
}
