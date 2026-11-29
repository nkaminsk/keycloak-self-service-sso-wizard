package us.illimite.keycloak.scim.providers.events;

import java.time.Duration;
import java.util.function.BooleanSupplier;
import org.keycloak.Config;
import org.keycloak.events.*;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.*;
import org.keycloak.timer.TimerProvider;

import us.illimite.keycloak.scim.config.ProvisioningFeature;
import us.illimite.keycloak.scim.config.ProvisioningPolicy;
import us.illimite.keycloak.scim.config.ScimDeploymentPolicy;
import us.illimite.keycloak.scim.jobs.ProvisioningCleanupTask;
import us.illimite.keycloak.scim.jobs.ScimRateLimitCleanupTask;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningCleanup;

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
   ProvisioningCleanup.removeRealm(removed.getKeycloakSession(), removed.getRealm().getId());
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
