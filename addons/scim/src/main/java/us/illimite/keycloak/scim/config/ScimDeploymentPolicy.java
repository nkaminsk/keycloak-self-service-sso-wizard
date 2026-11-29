package us.illimite.keycloak.scim.config;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/** Independent deployment secrets; raw addresses are never stored by the rate limiter. */
public record ScimDeploymentPolicy(boolean developmentMode,String configuredHmacKey) {
 private static final byte[] DEVELOPMENT_KEY=developmentKey();
 public static ScimDeploymentPolicy fromEnvironment(){return from(System.getenv());}
 public static ScimDeploymentPolicy from(Map<String,String> values){
  String mode=values.getOrDefault("KC_SCIM_PROVISIONING_DEVELOPMENT_MODE","false");
  if(!"true".equals(mode)&&!"false".equals(mode))throw new IllegalArgumentException("Invalid KC_SCIM_PROVISIONING_DEVELOPMENT_MODE");
  return new ScimDeploymentPolicy(Boolean.parseBoolean(mode),values.get("KC_SCIM_PROVISIONING_RATE_LIMIT_HMAC_KEY"));
 }
 public byte[] rateLimitHmacKey(){
  if(configuredHmacKey!=null&&configuredHmacKey.getBytes(StandardCharsets.UTF_8).length>=32)return configuredHmacKey.getBytes(StandardCharsets.UTF_8);
  if(developmentMode)return DEVELOPMENT_KEY.clone();
  throw new IllegalStateException("KC_SCIM_PROVISIONING_RATE_LIMIT_HMAC_KEY must contain at least 32 random bytes in production");
 }
 private static byte[] developmentKey(){byte[] key=new byte[32];new java.security.SecureRandom().nextBytes(key);return key;}
 @Override public String toString(){return "ScimDeploymentPolicy[redacted]";}
}
