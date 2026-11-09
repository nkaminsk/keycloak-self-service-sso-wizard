package us.illimite.keycloak.scim.maintenance;
import java.time.Duration;
import java.util.function.BooleanSupplier;
import org.keycloak.Config;
import org.keycloak.events.*;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.timer.TimerProvider;
import us.illimite.keycloak.scim.ProvisioningFeature;
import us.illimite.keycloak.scim.provisioning.*;
import us.illimite.keycloak.scim.security.ScimDeploymentPolicy;
/**
 * Bounded maintenance, independent of notification or SSO factories. Built in when the flag is on during kc.sh build;
 * timers and the rate-limit key are needed only while the flag is still on at run time.
 */
public final class ScimMaintenanceFactory implements EventListenerProviderFactory,org.keycloak.provider.EnvironmentDependentProviderFactory {
 public boolean isSupported(Config.Scope config){return ProvisioningFeature.enabled();}
 public static final String ID="scim-provisioning-maintenance";
 private final ProvisioningPolicy policy=ProvisioningPolicy.fromEnvironment();
 private final BooleanSupplier enabled;
 public ScimMaintenanceFactory(){this(ProvisioningFeature::enabled);}
 public ScimMaintenanceFactory(BooleanSupplier enabled){this.enabled=enabled;}
 public ProvisioningPolicy provisioningPolicy(){return policy;}
 public void postInit(KeycloakSessionFactory factory){
  // Retained rows belong to their realm even while provisioning is turned off.
  factory.register(event->{if(event instanceof RealmModel.RealmRemovedEvent removed){
   var em=removed.getKeycloakSession().getProvider(JpaConnectionProvider.class).getEntityManager();
   for(String entity:new String[]{"ProvisioningCredentialEntity","ProvisionedResourceEntity","ProvisioningConnectionEntity"})
    em.createQuery("delete from "+entity+" e where e.realmId=:realm").setParameter("realm",removed.getRealm().getId()).executeUpdate();
  }});
  if(!enabled.getAsBoolean())return;
  ScimDeploymentPolicy.fromEnvironment().rateLimitHmacKey();
  try(var session=factory.create()){
   var timer=session.getProvider(TimerProvider.class);
   timer.scheduleTask(new ProvisioningCleanupTask(policy),Duration.ofSeconds(policy.cleanupIntervalSeconds()).toMillis(),"scim-provisioning-cleanup");
   timer.scheduleTask(new ScimRateLimitCleanupTask(),Duration.ofMinutes(1).toMillis(),"scim-provisioning-rate-cleanup");
  }
 }
 public EventListenerProvider create(KeycloakSession session){return new EventListenerProvider(){public void onEvent(Event event){}public void onEvent(AdminEvent event,boolean includeRepresentation){}public void close(){}};}
 public void init(Config.Scope config){}public String getId(){return ID;}public void close(){}
}
