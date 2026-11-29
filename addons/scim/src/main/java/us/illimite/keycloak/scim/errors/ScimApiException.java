package us.illimite.keycloak.scim.errors;

public final class ScimApiException extends RuntimeException {
    private final String error;
    private final int status;

    public ScimApiException(String error, String message, int status) {
        super(message);
        this.error = error;
        this.status = status;
    }

    public String getError() { return error; }
    public int getStatus() { return status; }
}
