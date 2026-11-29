package us.illimite.keycloak.scim.providers.adminresource;

import java.util.function.BooleanSupplier;
import org.keycloak.Config;
import org.keycloak.models.*;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.services.resources.admin.ext.*;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;

import us.illimite.keycloak.scim.config.ProvisioningFeature;
import us.illimite.keycloak.scim.controllers.ScimAdminResource;

/** Registered during kc.sh build when the flag is on; answers only while the flag is still on at run time (else 404). */
public final class ScimAdminResourceProvider implements AdminRealmResourceProvider,AdminRealmResourceProviderFactory,org.keycloak.provider.EnvironmentDependentProviderFactory {
 public boolean isSupported(Config.Scope config){return ProvisioningFeature.enabled();}
 public static final String ID="scim-provisioning";
 private final BooleanSupplier enabled;
 public ScimAdminResourceProvider(){this(ProvisioningFeature::enabled);}
 public ScimAdminResourceProvider(BooleanSupplier enabled){this.enabled=enabled;}
 public Object getResource(KeycloakSession session,RealmModel realm,AdminPermissionEvaluator auth,AdminEventBuilder events){return enabled.getAsBoolean()?new ScimAdminResource(session,auth,events):null;}
 public AdminRealmResourceProvider create(KeycloakSession session){return this;}
 public String getId(){return ID;}public void init(Config.Scope config){}public void postInit(KeycloakSessionFactory factory){}public void close(){}
}
