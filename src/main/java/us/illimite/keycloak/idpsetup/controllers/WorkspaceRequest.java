package us.illimite.keycloak.idpsetup.controllers;

import jakarta.ws.rs.core.Response.Status;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService.Outcome;

public final class WorkspaceRequest {
    private WorkspaceRequest() {}
    public record Window(int first, int max) {}

    public static Window page(Integer first, Integer max) {
        int offset = first == null ? 0 : first; int size = max == null ? 20 : max;
        if (offset < 0 || size < 1 || size > 100) throw invalid();
        return new Window(offset, size);
    }
    public static String search(String search) {
        if (search == null) return null;
        if (search.length() > 200 || search.chars().anyMatch(Character::isISOControl)) throw invalid();
        return search.trim().isEmpty() ? null : search.trim();
    }
    public static String id(String id, int max) {
        if (id != null && (id.isBlank() || id.length() > max
                || id.chars().anyMatch(c -> Character.isWhitespace(c) || Character.isISOControl(c)))) throw invalid();
        return id;
    }
    public static String status(String status) {
        if (status == null || status.isBlank()) return "OPEN";
        if ("OPEN".equals(status) || "ALL".equals(status) || "ATTENTION".equals(status)) return status;
        try { return IdentityProviderSetupStatus.valueOf(status).name(); }
        catch (IllegalArgumentException e) { throw invalid(); }
    }
    public static String outcome(String outcome) {
        if (outcome == null || outcome.isBlank()) return null;
        try { return Outcome.valueOf(outcome).name(); }
        catch (IllegalArgumentException e) { throw invalid(); }
    }
    public static void linkScope(String organizationId, boolean realmOnly) {
        if (organizationId != null && realmOnly) throw invalid();
    }
    private static IdentityProviderSetupException invalid() {
        return new IdentityProviderSetupException("invalid_workspace_request", "Invalid workspace filters or pagination", Status.BAD_REQUEST);
    }
}
