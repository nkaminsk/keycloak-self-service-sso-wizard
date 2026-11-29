package us.illimite.keycloak.scim.providers.jpa;

import org.keycloak.Config;
import org.keycloak.models.*;
import org.keycloak.connections.jpa.entityprovider.*;

public final class ScimJpaEntityProviderFactory implements JpaEntityProviderFactory,org.keycloak.provider.EnvironmentDependentProviderFactory {
 public boolean isSupported(Config.Scope config){return us.illimite.keycloak.scim.config.ProvisioningFeature.enabled();}
 public static final String ID="scim-provisioning-jpa";
 public JpaEntityProvider create(KeycloakSession session){return new ScimJpaEntityProvider();}
 public String getId(){return ID;}
 public void init(Config.Scope config){} public void postInit(KeycloakSessionFactory factory){} public void close(){}
}
