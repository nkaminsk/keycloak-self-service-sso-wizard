package us.illimite.keycloak.scim.providers.jpa;

import java.util.List;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;

import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.models.db.ScimRateLimitEntity;

public final class ScimJpaEntityProvider implements JpaEntityProvider {
 public List<Class<?>> getEntities(){return List.of(ProvisioningConnectionEntity.class,ProvisioningCredentialEntity.class,ProvisionedResourceEntity.class,ScimRateLimitEntity.class);}
 public String getChangelogLocation(){return "META-INF/scim-provisioning-changelog.xml";}
 public String getFactoryId(){return ScimJpaEntityProviderFactory.ID;}
 public void close(){}
}
