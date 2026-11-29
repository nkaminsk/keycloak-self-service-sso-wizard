package us.illimite.keycloak.scim.models;

import us.illimite.keycloak.scim.errors.ManagementException;

/**
 * Current native owner scope, rebuilt from the authenticated request and organization. A null organization is the
 * realm's realm-wide connections.
 */
public record ManagementScope(String realmId,String organizationId,String providerId) {
 public static ManagementScope owner(String realm,String org,boolean enabled) {
  if(realm==null||realm.isBlank()||org==null||org.isBlank()||!enabled)throw new ManagementException("access_denied");
  return new ManagementScope(realm,org,null);
 }
 /** Owner scope for the realm's realm-wide connections (no organization). */
 public static ManagementScope realmOwner(String realm) {
  if(realm==null||realm.isBlank())throw new ManagementException("access_denied");
  return new ManagementScope(realm,null,null);
 }
 public boolean realmWide(){return organizationId==null;}
}
