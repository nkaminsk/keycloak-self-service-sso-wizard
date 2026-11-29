package us.illimite.keycloak.scim.config;

import java.util.Map;
import org.keycloak.models.KeycloakSession;
import org.keycloak.events.EventListenerProvider;

import us.illimite.keycloak.scim.providers.events.ScimMaintenanceFactory;

/** Immutable deployment ceilings, validated once by the shared maintenance factory. */
public record ProvisioningPolicy(int ownerRateLimit,int scimRateLimit,int connectionLimit,int activeCredentialLimit,
        int totalCredentialLimit,int metadataRetentionDays,int cleanupBatch,int cleanupIntervalSeconds) {
    private static final String PREFIX="KC_SCIM_PROVISIONING_";
    public ProvisioningPolicy {
        bounded("OWNER_RATE_LIMIT",ownerRateLimit,1,10000);bounded("SCIM_RATE_LIMIT",scimRateLimit,1,10000);
        bounded("CONNECTION_LIMIT",connectionLimit,1,100);bounded("ACTIVE_CREDENTIAL_LIMIT",activeCredentialLimit,1,10);
        bounded("TOTAL_CREDENTIAL_LIMIT",totalCredentialLimit,1,100);bounded("METADATA_RETENTION_DAYS",metadataRetentionDays,1,365);
        bounded("CLEANUP_BATCH",cleanupBatch,1,1000);bounded("CLEANUP_INTERVAL_SECONDS",cleanupIntervalSeconds,5,3600);
        if(totalCredentialLimit<activeCredentialLimit)throw new IllegalArgumentException("Total credential limit must cover active credentials");
    }
    public static ProvisioningPolicy defaults(){return from(Map.of());}
    public static ProvisioningPolicy fromEnvironment(){return from(System.getenv());}
    public static ProvisioningPolicy from(Map<String,String> values){return new ProvisioningPolicy(
        value(values,"OWNER_RATE_LIMIT",60),value(values,"SCIM_RATE_LIMIT",120),value(values,"CONNECTION_LIMIT",10),
        value(values,"ACTIVE_CREDENTIAL_LIMIT",2),value(values,"TOTAL_CREDENTIAL_LIMIT",20),value(values,"METADATA_RETENTION_DAYS",30),
        value(values,"CLEANUP_BATCH",100),value(values,"CLEANUP_INTERVAL_SECONDS",60));}
    public static ProvisioningPolicy forSession(KeycloakSession session){
        var factory=session.getKeycloakSessionFactory().getProviderFactory(EventListenerProvider.class,ScimMaintenanceFactory.ID);
        if(!(factory instanceof ScimMaintenanceFactory maintenance))throw new IllegalStateException("Provisioning maintenance provider is unavailable");
        return maintenance.provisioningPolicy();
    }
    public long retentionSeconds(){return metadataRetentionDays*86400L;}
    private static int value(Map<String,String> values,String name,int fallback){
        String value=values.get(PREFIX+name);if(value==null)return fallback;
        if(!value.matches("[0-9]{1,9}"))throw new IllegalArgumentException("Invalid "+PREFIX+name);return Integer.parseInt(value);
    }
    private static void bounded(String name,int value,int min,int max){if(value<min||value>max)throw new IllegalArgumentException(PREFIX+name+" must be between "+min+" and "+max);}
}
