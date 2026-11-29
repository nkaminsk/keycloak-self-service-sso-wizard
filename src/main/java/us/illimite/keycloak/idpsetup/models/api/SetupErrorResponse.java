package us.illimite.keycloak.idpsetup.models.api;

/** JSON error body shared by the recipient and administrator APIs. */
public final class SetupErrorResponse {
    public String error;
    public String errorDescription;
    public String correlationId;

    public SetupErrorResponse() {
    }

    public SetupErrorResponse(String error, String errorDescription) {
        this(error, errorDescription, null);
    }

    public SetupErrorResponse(String error, String errorDescription, String correlationId) {
        this.error = error;
        this.errorDescription = errorDescription;
        this.correlationId = correlationId;
    }
}
