package us.illimite.keycloak.scim.provisioning;

/** Closed support codes only: never include submitted identity or credential values. */
public final class ProvisioningException extends RuntimeException {
    public ProvisioningException(String code) { super(code); }
}
