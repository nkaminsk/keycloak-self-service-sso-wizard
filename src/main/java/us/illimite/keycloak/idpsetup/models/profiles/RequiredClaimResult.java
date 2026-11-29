package us.illimite.keycloak.idpsetup.models.profiles;

import java.util.List;

/** Recipient-safe outcome of checking the profile's required claims. */
public record RequiredClaimResult(boolean passed, List<Diagnostic> diagnostics) {
    public record Diagnostic(String id, String label, boolean required, boolean present, String code) {}
}
