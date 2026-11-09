package us.illimite.keycloak.scim.provisioning;

import java.util.Map;
import org.junit.Test;
import static org.junit.Assert.*;

public class ProvisioningPolicyTest {
    @Test public void invalidDeploymentSettingsFailInsteadOfWeakeningBounds() {
        for(String key:new String[]{"OWNER_RATE_LIMIT","SCIM_RATE_LIMIT","CONNECTION_LIMIT","ACTIVE_CREDENTIAL_LIMIT","TOTAL_CREDENTIAL_LIMIT","METADATA_RETENTION_DAYS","CLEANUP_BATCH","CLEANUP_INTERVAL_SECONDS"})
            for(String invalid:new String[]{"0","-1","10001"," ","secret-value"}) {
                var failure=assertThrows(IllegalArgumentException.class,()->ProvisioningPolicy.from(Map.of("KC_SCIM_PROVISIONING_"+key,invalid)));
                assertFalse("settings errors never echo the value",failure.getMessage().contains("secret-value"));
            }
        assertThrows(IllegalArgumentException.class,()->ProvisioningPolicy.from(Map.of(
                "KC_SCIM_PROVISIONING_ACTIVE_CREDENTIAL_LIMIT","3","KC_SCIM_PROVISIONING_TOTAL_CREDENTIAL_LIMIT","2")));
    }
}
