package us.illimite.keycloak.scim.management;

/** Closed management error code; callers must never attach request bodies or credentials. */
public final class ManagementException extends RuntimeException {
    private final String code;
    public ManagementException(String code) { super(code); this.code=code; }
    public String code() { return code; }
}
