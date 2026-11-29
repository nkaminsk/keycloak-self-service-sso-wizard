package us.illimite.keycloak.idpsetup.services.profiles;

import java.util.*;
import org.keycloak.models.RealmModel;

import us.illimite.keycloak.idpsetup.models.profiles.MappingTargetPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Realm approval controls delegation; native user-profile definitions remain owned by Keycloak. */
public final class RealmMappingFields {
    public static final String ATTRIBUTE = "idpSetup.approvedMappingFields";
    private RealmMappingFields() {}

    public static Set<String> available(Set<String> nativeFields) {
        var result = new TreeSet<String>();
        for (String field : nativeFields) {
            try { MappingTargetPolicy.requireSafeName(field); }
            catch (IllegalArgumentException unsafe) { continue; }
            if (List.of("email", "username", "firstName", "lastName").stream().noneMatch(field::equalsIgnoreCase)) result.add(field);
        }
        return Collections.unmodifiableSet(result);
    }
    public static Set<String> configured(RealmModel realm) {
        if (realm == null) return Set.of();
        String value = realm.getAttribute(ATTRIBUTE);
        if (value == null || value.isEmpty()) return Set.of();
        var result = new TreeSet<>(Arrays.asList(value.split("\n", -1)));
        if (result.size() > 32) throw SetupPolicy.invalid();
        result.forEach(MappingTargetPolicy::requireSafeName);
        return Collections.unmodifiableSet(result);
    }
    public static Set<String> validate(Set<String> selected, Set<String> nativeFields) {
        if (selected == null || selected.size() > 32 || selected.stream().anyMatch(Objects::isNull)
                || !available(nativeFields).containsAll(selected)) throw SetupPolicy.invalid();
        return Collections.unmodifiableSet(new TreeSet<>(selected));
    }
    public static SetupPolicy apply(SetupPolicy profile, Set<String> approved, Set<String> nativeFields) {
        var allowed = new TreeSet<>(available(nativeFields)); allowed.retainAll(approved);
        var defaults = new ArrayList<SetupPolicy.MappingRule>();
        var occupiedIds = new HashSet<String>();
        var profileTargets = new HashSet<String>();
        for (var rule : profile.mappings()) {
            profileTargets.add(rule.target()); occupiedIds.add(rule.id());
            boolean custom = !Set.of("email", "username", "firstName", "lastName").contains(rule.target());
            if (!custom || allowed.contains(rule.target())) defaults.add(rule);
            else if (rule.required()) throw new RequiredFieldUnavailable(rule.target());
        }
        var additional = new ArrayList<SetupPolicy.MappingRule>();
        for (String target : allowed) {
            if (profileTargets.contains(target)) continue;
            String id = "extra_" + SetupPolicy.sha256(target.getBytes(java.nio.charset.StandardCharsets.UTF_8)).substring(0, 24);
            while (!occupiedIds.add(id)) id += "x";
            var sources = new EnumMap<SetupPolicy.Protocol, SetupPolicy.MappingSource>(SetupPolicy.Protocol.class);
            for (var protocol : profile.allowedProtocols()) sources.put(protocol, new SetupPolicy.MappingSource(
                    protocol == SetupPolicy.Protocol.oidc ? SetupPolicy.SourceKind.OIDC_CLAIM : SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, target));
            String label = target.length() <= 80 ? target : target.substring(0, 60) + "…" + target.substring(target.length() - 19);
            additional.add(new SetupPolicy.MappingRule(id, label, target, false, true, sources));
        }
        return new SetupPolicy(additional.isEmpty() ? 1 : 2, profile.allowedProtocols(), profile.allowedProviderIds(), profile.allowedOidcAuthMethods(),
                profile.defaultTtlSeconds(), profile.maxTtlSeconds(), profile.requireTwoSuccessfulTests(), profile.allowDraftCorrections(), defaults,
                profile.branding(), profile.completion(), profile.maintenanceCapabilities(), profile.domains(), additional);
    }
    public static final class RequiredFieldUnavailable extends IllegalArgumentException {
        public RequiredFieldUnavailable(String field) { super("Required mapping field '" + field + "' must exist in Keycloak User Profile and be approved in this realm's settings."); }
    }
}
