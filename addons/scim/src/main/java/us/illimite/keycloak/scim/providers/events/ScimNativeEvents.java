package us.illimite.keycloak.scim.providers.events;

import org.keycloak.models.KeycloakSession;
import org.keycloak.events.admin.*;

import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;

/** Only opaque ownership metadata enters the native audit trail, never profiles or secrets. */
public final class ScimNativeEvents {
 private ScimNativeEvents(){}
 private static void resource(KeycloakSession session,ProvisionedResourceEntity row){
  new ProvisioningScopedEvents(session,row.connectionId).resource(ResourceType.CUSTOM).operation(OperationType.UPDATE)
   .resourcePath("scim-provisioning","connections",row.connectionId,"resources",row.id)
   .detail("kind",row.kind).detail("state",row.deleted?"DELETED":row.active?"ACTIVE":"INACTIVE")
   .detail("revision",Long.toString(row.version)).success();
 }

 public static java.util.function.Consumer<ProvisionedResourceEntity> forSession(KeycloakSession session) {
  return row -> resource(session, row);
 }
}
