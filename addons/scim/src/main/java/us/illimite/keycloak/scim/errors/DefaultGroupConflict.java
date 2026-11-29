package us.illimite.keycloak.scim.errors;

import org.keycloak.models.ModelDuplicateException;

/** Native duplicate failure distinguished by the SCIM resource provider during group creation. */
public final class DefaultGroupConflict extends ModelDuplicateException {
    public DefaultGroupConflict() { super("default_group_policy_conflict"); }
}
