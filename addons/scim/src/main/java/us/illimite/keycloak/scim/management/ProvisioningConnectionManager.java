package us.illimite.keycloak.scim.management;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;
import us.illimite.keycloak.scim.provisioning.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.provisioning.ProvisioningOAuthBindingService;
import us.illimite.keycloak.scim.provisioning.ProvisioningScope;

/** Scoped connection state transitions. The Store must join the caller's native transaction. */
public final class ProvisioningConnectionManager {
    public interface Store {
        ProvisioningConnectionEntity find(ManagementScope scope,String id,boolean lock);
        void insert(ProvisioningConnectionEntity row);
        void flush();
        /** Locks the owner scope before checking its quota and the provider reservation. */
        void admit(ManagementScope scope,int limit);
        void lockProvider(String realmId, String providerId);
        void lockProviderForActivation(ProvisioningScope scope);
        void requireUnreservedProvider(String realmId, String providerId, String exceptConnection);
        default boolean bindingPresent(ProvisioningConnectionEntity row) {return true;}
        boolean hasActiveResources(ProvisioningScope scope);
        boolean deactivateAccess(ProvisioningScope scope);
        void advanceRevision(ProvisioningConnectionEntity row);
        void retireCredentials(ProvisioningScope scope, long now);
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
        if (scope.providerId() != null) store.lockProvider(scope.realmId(), scope.providerId());
        store.admit(scope,policy.connectionLimit());
        var row=new ProvisioningConnectionEntity();row.id=UUID.randomUUID().toString();
        row.realmId=scope.realmId();row.organizationId=scope.organizationId();
        row.targetProviderId=scope.providerId();row.clientId=clientId;
        row.clientBindingHash=clientId==null?hash("static:"+row.id):ProvisioningOAuthBindingService.bindingHash(scope.realmId(),clientId);
        row.externalIdIsBrokerSubject=brokerSubject;
        row.scopes=us.illimite.keycloak.scim.provisioning.ProvisioningScopes.format(scopes);
        if(!store.bindingPresent(row))throw new ManagementException("provisioning_recovery_required");
        row.state="DRAFT";row.stateChangedAt=Instant.now().getEpochSecond();store.insert(row);store.flush();return view(row);
    }
    public View get(ManagementScope scope,String id) {return view(required(scope,id,false));}
    public View activate(ManagementScope scope, String id, long expectedVersion) {
        return activate(scope, id, expectedVersion, ignored -> { throw new ManagementException("invalid_client"); });
    }
    public View activate(ManagementScope scope, String id, long expectedVersion, Consumer<String> validateClient) {
        requireScope(scope, id);
        store.lockProviderForActivation(new ProvisioningScope(scope.realmId(), scope.organizationId(), id));
        var row = required(scope, id, true);
        requireVersion(row, expectedVersion);
        if ("DISABLED".equals(row.state) || "DISABLING".equals(row.state)) throw new ManagementException("provisioning_disabled");
        if ("RECOVERY_REQUIRED".equals(row.state)) throw new ManagementException("provisioning_recovery_required");
        if (row.clientId != null) validateClient.accept(row.clientId);
        if ("DRAFT".equals(row.state)) {
            if (row.targetProviderId != null) store.requireUnreservedProvider(row.realmId, row.targetProviderId, row.id);
            transition(row, "ACTIVE", Instant.now().getEpochSecond());
        }
        return view(row);
    }
    public View disable(ManagementScope scope, String id, long expectedVersion) {
        var row = required(scope, id, true);
        requireVersion(row, expectedVersion);
        if ("DISABLED".equals(row.state)) return view(row);
        var connection = ProvisioningScope.of(row);
        long now = Instant.now().getEpochSecond();
        if ("DISABLING".equals(row.state)) {
            if (store.deactivateAccess(connection)) transition(row, "DISABLED", now);
            else store.advanceRevision(row);
        } else {
            // Commit the access fence before any fallible native cleanup. Live connections keep their reservation.
            store.retireCredentials(connection, now);
            transition(row, store.hasActiveResources(connection) ? "DISABLING" : "DISABLED", now);
        }
        return view(row);
    }
    private void transition(ProvisioningConnectionEntity row, String state, long now) {
        row.state = state;
        row.stateChangedAt = now;
        store.flush();
    }
    private static void requireVersion(ProvisioningConnectionEntity row, long expectedVersion) {
        if (row.version != expectedVersion) throw new ManagementException("version_conflict");
    }
    private static void requireScope(ManagementScope scope, String id) {
        if (scope == null || id == null || id.length() > 64) throw new ManagementException("not_found");
    }
    public ProvisioningConnectionEntity required(ManagementScope scope,String id,boolean lock) {
        requireScope(scope, id);
        var row=store.find(scope,id,true);
        if(row==null || !scope.realmId().equals(row.realmId) || !Objects.equals(scope.organizationId(),row.organizationId))
            throw new ManagementException("not_found");
        if(("DRAFT".equals(row.state)||"ACTIVE".equals(row.state))&&!store.bindingPresent(row)) {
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
