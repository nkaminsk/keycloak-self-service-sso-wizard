package us.illimite.keycloak.scim.management;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;
import us.illimite.keycloak.scim.provisioning.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.provisioning.ProvisioningOAuthBindingService;

/** Scoped connection state transitions. The Store must join the caller's native transaction. */
public final class ProvisioningConnectionManager {
    public interface Store {
        ProvisioningConnectionEntity find(ManagementScope scope,String id,boolean lock);
        void insert(ProvisioningConnectionEntity row);
        void flush();
        void admit(ManagementScope scope,int limit);
        default boolean bindingPresent(ProvisioningConnectionEntity row) {return true;}
        void deactivateAccess(us.illimite.keycloak.scim.provisioning.ProvisioningScope scope);
    }
    public record View(String id,String organizationId,String targetProviderId,
            String clientId,String state,boolean usersAllowed,boolean groupsAllowed,
            boolean externalIdIsBrokerSubject,long version,java.util.List<String> scopes) {}
    private final Store store;
    private final us.illimite.keycloak.scim.provisioning.ProvisioningPolicy policy;
    public ProvisioningConnectionManager(Store store) {this(store,us.illimite.keycloak.scim.provisioning.ProvisioningPolicy.defaults());}
    public ProvisioningConnectionManager(Store store,us.illimite.keycloak.scim.provisioning.ProvisioningPolicy policy) {this.store=Objects.requireNonNull(store);this.policy=Objects.requireNonNull(policy);}
    public View create(ManagementScope scope,String requestedOrganizationId,String clientId,
            boolean brokerSubject,boolean usersAllowed,boolean groupsAllowed) {
        if(groupsAllowed && !usersAllowed) throw new ManagementException("users_required_for_groups");
        if(!usersAllowed) throw new ManagementException("invalid_request");
        java.util.Set<String> scopes=new java.util.HashSet<>(us.illimite.keycloak.scim.provisioning.ProvisioningScopes.DEFAULT);
        if(groupsAllowed)scopes.addAll(us.illimite.keycloak.scim.provisioning.ProvisioningScopes.ALL);
        return create(scope,requestedOrganizationId,clientId,brokerSubject,scopes);
    }
    /** Creates a draft whose tokens may perform exactly these Auth0-style operations. */
    public View create(ManagementScope scope,String requestedOrganizationId,String clientId,
            boolean brokerSubject,java.util.Set<String> requestedScopes) {
        java.util.Set<String> scopes;
        try{scopes=us.illimite.keycloak.scim.provisioning.ProvisioningScopes.validate(requestedScopes);}
        catch(us.illimite.keycloak.scim.provisioning.ProvisioningException invalid){throw new ManagementException(invalid.getMessage());}
        if(scope==null || !Objects.equals(scope.organizationId(),requestedOrganizationId)
                || (clientId!=null && (clientId.isBlank() || clientId.length()>36))) throw new ManagementException("invalid_request");
        store.admit(scope,policy.connectionLimit());
        var row=new ProvisioningConnectionEntity();row.id=UUID.randomUUID().toString();
        row.realmId=scope.realmId();row.organizationId=scope.organizationId();
        row.targetProviderId=scope.providerId();row.clientId=clientId;
        row.clientBindingHash=clientId==null?hash("static:"+row.id):ProvisioningOAuthBindingService.bindingHash(scope.realmId(),clientId);
        row.externalIdIsBrokerSubject=brokerSubject;
        row.scopes=us.illimite.keycloak.scim.provisioning.ProvisioningScopes.format(scopes);
        if(!store.bindingPresent(row))throw new ManagementException("provisioning_recovery_required");
        row.state="DRAFT";row.stateChangedAt=java.time.Instant.now().getEpochSecond();store.insert(row);store.flush();return view(row);
    }
    public View get(ManagementScope scope,String id) {return view(required(scope,id,false));}
    public View activate(ManagementScope scope,String id,long expectedVersion) {return state(scope,id,expectedVersion,"ACTIVE");}
    public View disable(ManagementScope scope,String id,long expectedVersion) {return state(scope,id,expectedVersion,"DISABLED");}
    private View state(ManagementScope scope,String id,long expectedVersion,String next) {
        var row=required(scope,id,true);
        if(row.version!=expectedVersion) throw new ManagementException("version_conflict");
        if("RECOVERY_REQUIRED".equals(row.state)&&!"DISABLED".equals(next))throw new ManagementException("provisioning_recovery_required");
        if(!row.state.equals(next)){
            if("DISABLED".equals(next))store.deactivateAccess(us.illimite.keycloak.scim.provisioning.ProvisioningScope.of(row));
            row.state=next;row.stateChangedAt=java.time.Instant.now().getEpochSecond();store.flush();
        }
        return view(row);
    }
    public ProvisioningConnectionEntity required(ManagementScope scope,String id,boolean lock) {
        if(scope==null || id==null || id.length()>64) throw new ManagementException("not_found");
        var row=store.find(scope,id,true);
        if(row==null || !scope.realmId().equals(row.realmId) || !Objects.equals(scope.organizationId(),row.organizationId))
            throw new ManagementException("not_found");
        if(!"DISABLED".equals(row.state)&&!"RECOVERY_REQUIRED".equals(row.state)&&!store.bindingPresent(row)) {
            row.state="RECOVERY_REQUIRED";row.stateChangedAt=java.time.Instant.now().getEpochSecond();store.flush();
        }
        return row;
    }
    private static View view(ProvisioningConnectionEntity row) {
        return new View(row.id,row.organizationId,row.targetProviderId,row.clientId,row.state,
                row.usersAllowed(),row.groupsAllowed(),row.externalIdIsBrokerSubject,row.version,
                java.util.List.copyOf(new java.util.TreeSet<>(row.scopeSet())));
    }
    public static String hash(String value) {
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8)));}
        catch(Exception unavailable){throw new IllegalStateException(unavailable);}
    }
}
