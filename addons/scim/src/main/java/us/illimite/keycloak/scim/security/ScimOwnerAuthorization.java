package us.illimite.keycloak.scim.security;

import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import jakarta.ws.rs.core.Response;

import us.illimite.keycloak.scim.errors.ScimApiException;

/** Native realm and user-management authority are independently required on every operation. */
public final class ScimOwnerAuthorization {
 private ScimOwnerAuthorization(){}
 public static void require(AdminPermissionEvaluator auth){
  if(auth==null||auth.realm()==null||auth.users()==null||!auth.realm().canManageRealm()||!auth.users().canManage())
   throw new ScimApiException("access_denied","Native realm and user management permission is required",Response.Status.FORBIDDEN.getStatusCode());
 }
}
