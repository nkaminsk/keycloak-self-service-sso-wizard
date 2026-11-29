package us.illimite.keycloak.scim.providers.realmresource;

import java.util.function.BooleanSupplier;
import org.keycloak.Config;
import org.keycloak.models.*;
import org.keycloak.services.resource.*;

import us.illimite.keycloak.scim.config.ProvisioningFeature;
import us.illimite.keycloak.scim.controllers.ScimRealmResource;

/** Registered during kc.sh build when the flag is on; answers only while the flag is still on at run time (else 404). */
public final class ScimRealmResourceProvider implements RealmResourceProvider,RealmResourceProviderFactory,org.keycloak.provider.EnvironmentDependentProviderFactory {
 public boolean isSupported(Config.Scope config){return ProvisioningFeature.enabled();}
 public static final String ID="scim-provisioning";private final KeycloakSession session;private final BooleanSupplier enabled;
 public ScimRealmResourceProvider(){this(ProvisioningFeature::enabled);}
 public ScimRealmResourceProvider(BooleanSupplier enabled){this(null,enabled);}
 private ScimRealmResourceProvider(KeycloakSession session,BooleanSupplier enabled){this.session=session;this.enabled=enabled;}
 public Object getResource(){return enabled.getAsBoolean()?new ScimRealmResource(session):null;}public RealmResourceProvider create(KeycloakSession session){return new ScimRealmResourceProvider(session,enabled);}
 public String getId(){return ID;}public void init(Config.Scope config){}public void postInit(KeycloakSessionFactory factory){}public void close(){}
}
