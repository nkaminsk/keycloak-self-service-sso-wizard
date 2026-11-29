package us.illimite.keycloak.scim.config;

import static org.junit.Assert.*;

import java.util.Map;
import org.junit.Test;

public class ScimDeploymentPolicyTest {
 @Test public void productionRequiresIndependentStrongSecret(){assertThrows(IllegalStateException.class,()->ScimDeploymentPolicy.from(Map.of()).rateLimitHmacKey());assertThrows(IllegalStateException.class,()->ScimDeploymentPolicy.from(Map.of("KC_SCIM_PROVISIONING_RATE_LIMIT_HMAC_KEY","short")).rateLimitHmacKey());assertEquals(32,ScimDeploymentPolicy.from(Map.of("KC_SCIM_PROVISIONING_RATE_LIMIT_HMAC_KEY","01234567890123456789012345678901")).rateLimitHmacKey().length);}
 @Test public void developmentMustBeExplicitAndDoesNotReadCoreEnvironment(){assertEquals(32,ScimDeploymentPolicy.from(Map.of("KC_SCIM_PROVISIONING_DEVELOPMENT_MODE","true")).rateLimitHmacKey().length);assertThrows(IllegalArgumentException.class,()->ScimDeploymentPolicy.from(Map.of("KC_SCIM_PROVISIONING_DEVELOPMENT_MODE","yes")));assertThrows(IllegalStateException.class,()->ScimDeploymentPolicy.from(Map.of("KC_IDP_SETUP_DEVELOPMENT_MODE","true")).rateLimitHmacKey());}
}
