package us.illimite.keycloak.idpsetup.services.profiles;

import java.util.*;

import us.illimite.keycloak.idpsetup.models.profiles.RequiredClaimResult;
import us.illimite.keycloak.idpsetup.models.profiles.RequiredClaimResult.Diagnostic;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Presence/cardinality checks on verified broker material. Results contain only owner labels and codes. */
public final class RequiredClaimEvaluator {
    private RequiredClaimEvaluator() {}
    public record SamlAttribute(String name, String friendlyName, List<?> values) {}

    public static RequiredClaimResult evaluate(List<SetupMappingSelection.Selection> selections,
            Map<String, ?> oidcClaims, List<SamlAttribute> samlAttributes) {
        List<Diagnostic> diagnostics = new ArrayList<>();
        boolean passed = true;
        for (var selection : selections) {
            Object value = null;
            int matches = 0;
            var source = selection.source();
            if (source.kind() == SetupPolicy.SourceKind.OIDC_CLAIM && oidcClaims != null) {
                if (oidcClaims.containsKey(source.name())) { matches = 1; value = oidcClaims.get(source.name()); }
            } else if (source.kind() != SetupPolicy.SourceKind.OIDC_CLAIM && samlAttributes != null) {
                for (var attribute : samlAttributes) {
                    // Keycloak's native SAML UserAttributeMapper matches either field, even when the
                    // owner selected one field in mapper configuration. Count each attribute once.
                    if (source.name().equals(attribute.name()) || source.name().equals(attribute.friendlyName())) {
                        matches++; value = attribute.values();
                    }
                }
            }
            boolean present = matches == 1 && singleNonBlank(value);
            if (selection.required() && !present) passed = false;
            diagnostics.add(new Diagnostic(selection.id(), selection.label(), selection.required(), present,
                    present ? "present" : matches > 1 ? "ambiguous" : "missing_or_empty"));
        }
        return new RequiredClaimResult(passed, List.copyOf(diagnostics));
    }

    private static boolean singleNonBlank(Object value) {
        if (value instanceof Collection<?> list) return list.size() == 1 && singleNonBlank(list.iterator().next());
        if (value == null || value instanceof Map<?, ?>) return false;
        return !value.toString().isBlank();
    }
}
