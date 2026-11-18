package us.illimite.keycloak.scim.rest;

import java.io.InputStream;
import java.time.Clock;
import java.util.List;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import us.illimite.keycloak.scim.management.*;
import us.illimite.keycloak.scim.provisioning.*;

/** Typed, bounded input and safe output for native owner management. */
final class ProvisioningManagementOperations {
    record CreateConnection(String organizationId,String clientInternalId,String targetProviderInternalId,Boolean externalIdIsBrokerSubject,
                            Boolean usersAllowed,Boolean groupsAllowed) {}
    record Version(Long expectedVersion) {}
    record CredentialExpiry(Long expiresAt) {}
    record CredentialView(String id,long expiresAt,boolean revoked) {}
    private final KeycloakSession session;
    private final org.keycloak.services.resources.admin.AdminEventBuilder events;
    private final JpaManagementStore rows;
    private final ProvisioningConnectionManager manager;
    ProvisioningManagementOperations(KeycloakSession session,org.keycloak.services.resources.admin.AdminEventBuilder events) {
        this.session=session;this.events=events;
        var em=session.getProvider(JpaConnectionProvider.class).getEntityManager();
        var nativeAccess=new KeycloakProvisioningNativeAccess(session);
        this.rows=new JpaManagementStore(em,scope->new ProvisioningService(new JpaProvisioningStore(session),
                new KeycloakProvisioningNativeAccess(session,events.clone(session)))
                .deactivateConnectionAccess(scope),nativeAccess::lockOrganization,nativeAccess::bindingPresent);this.manager=new ProvisioningConnectionManager(rows,ProvisioningPolicy.forSession(session));
    }
    ProvisioningConnectionManager.View create(ManagementScope authority,InputStream input) {
        var request=StrictSetupRequest.read(input,4096,CreateConnection.class);
        if((request.externalIdIsBrokerSubject()==null||request.usersAllowed()==null||request.groupsAllowed()==null))
            throw new ManagementException("invalid_request");
        String organization=requestedOrganization(authority,request);
        if(request.clientInternalId()!=null)requireClient(request.clientInternalId());
        ManagementScope pinned=authority;
        if(request.targetProviderInternalId()!=null) {
            requireProvider(authority,request.targetProviderInternalId());
            pinned=new ManagementScope(authority.realmId(),authority.organizationId(),request.targetProviderInternalId());
        }
        if(Boolean.TRUE.equals(request.externalIdIsBrokerSubject())&&pinned.providerId()==null)
            throw new ManagementException("invalid_request");
        var created=manager.create(pinned,organization,request.clientInternalId(),
                Boolean.TRUE.equals(request.externalIdIsBrokerSubject()),Boolean.TRUE.equals(request.usersAllowed()),Boolean.TRUE.equals(request.groupsAllowed()));
        event(authority,created.id(),"DRAFT",created.version());
        return created;
    }
    List<ProvisioningConnectionManager.View> list(ManagementScope authority,int first,int max) {
        var page = rows.list(authority, first, max);
        rows.lockProvidersForPage(authority, page);
        return page.stream().map(row -> manager.get(authority, row.id)).toList();
    }
    ProvisioningConnectionManager.View get(ManagementScope authority,String id){return manager.get(authority,id);}
    ProvisioningConnectionManager.View activate(ManagementScope authority,String id,InputStream input) {
        var request=StrictSetupRequest.read(input,1024,Version.class);
        var updated=manager.activate(authority,id,version(request.expectedVersion()),this::requireClient);
        event(authority,id,"ACTIVE",updated.version());
        return updated;
    }
    ProvisioningConnectionManager.View disable(ManagementScope authority,String id,InputStream input) {
        manager.required(authority,id,true);
        var request=StrictSetupRequest.read(input,1024,Version.class);
        var updated=manager.disable(authority,id,version(request.expectedVersion()));
        event(authority,id,updated.state(),updated.version());
        return updated;
    }
    ProvisioningCredentialService.RevealedCredential issue(ManagementScope authority,String id,InputStream input) {
        var service=credentials(authority,id);
        var request=StrictSetupRequest.read(input,1024,CredentialExpiry.class);
        var revealed=service.issue(scope(authority,id),expiry(request.expiresAt()));
        var connection=manager.get(authority,id);
        event(authority,id,state(connection.state()),connection.version());
        return revealed;
    }
    ProvisioningCredentialService.RevealedCredential rotate(ManagementScope authority,String id,String old,InputStream input) {
        var service=credentials(authority,id);
        var request=StrictSetupRequest.read(input,1024,CredentialExpiry.class);
        var revealed=service.rotate(scope(authority,id),old,expiry(request.expiresAt()));
        var connection=manager.get(authority,id);
        event(authority,id,state(connection.state()),connection.version());
        return revealed;
    }
    void revoke(ManagementScope authority,String id,String credentialId) {
        credentials(authority,id).revoke(scope(authority,id),credentialId);
        event(authority,id,"REVOKED",manager.get(authority,id).version());
    }
    List<CredentialView> credentialList(ManagementScope authority,String id) {
        manager.required(authority,id,false);
        return rows.credentials(authority,id).stream().map(row->new CredentialView(row.id,row.expiresAt,row.revoked)).toList();
    }
    private ProvisioningCredentialService credentials(ManagementScope authority,String id) {
        manager.required(authority,id,true);
        var store=new JpaProvisioningStore(session);
        return new ProvisioningCredentialService(store,new KeycloakProvisioningNativeAccess(session),Clock.systemUTC(),ProvisioningPolicy.forSession(session));
    }
    private ProvisioningScope scope(ManagementScope authority,String id) {
        return new ProvisioningScope(authority.realmId(),authority.organizationId(),id);
    }
    private static long version(Long value){if(value==null||value<0)throw new ManagementException("invalid_request");return value;}
    private static long expiry(Long value){if(value==null)throw new ManagementException("invalid_request");return value;}
    private void event(ManagementScope authority,String id,String state,long revision) {
        events.clone(session).resource(org.keycloak.events.admin.ResourceType.CUSTOM)
            .operation(org.keycloak.events.admin.OperationType.ACTION)
            .resourcePath(authority.realmWide()?new String[]{"scim-provisioning","realm","connections",id}
                    :new String[]{"scim-provisioning","organizations",authority.organizationId(),"connections",id})
            .detail("state",state).detail("revision",Long.toString(revision)).success();
    }
    private static String state(String value){return value;}
    private void requireClient(String id) {
        var realm=session.getContext().getRealm();var client=session.clients().getClientById(realm,id);
        if(client==null||!client.isEnabled()||client.isPublicClient()||!client.isServiceAccountsEnabled())
            throw new ManagementException("invalid_client");
        var service=session.users().getServiceAccount(client);
        if(service==null||!service.isEnabled()||!client.getId().equals(service.getServiceAccountClientLink()))
            throw new ManagementException("invalid_client");
        var admin=session.clients().getClientByClientId(realm,"realm-management");
        if(admin!=null&&admin.getRolesStream().anyMatch(service::hasRole))
            throw new ManagementException("invalid_client");
    }
    private void requireProvider(ManagementScope authority,String providerId) {
        rows.lockProvider(authority.realmId(), providerId);
        var nativeProviders = session.getProvider(IdentityProviderStorageProvider.class, "jpa");
        if (!providerInScope(authority, nativeProviders.getById(providerId))) throw new ManagementException("invalid_provider");
    }
    /** The organization a new connection binds; realm-wide connections take none and always pin a provider. */
    static String requestedOrganization(ManagementScope authority,CreateConnection request) {
        if(!authority.realmWide())return request.organizationId();
        if(request.organizationId()!=null||request.targetProviderInternalId()==null)throw new ManagementException("invalid_request");
        return null;
    }
    private static final java.util.Set<String> ENTERPRISE_TYPES=java.util.Set.of("oidc","keycloak-oidc","saml");
    /** The SSO wizard marks providers it has not finished; they are never provisioning targets. */
    private static final String SETUP_DRAFT_KEY="kc.setup.link.id";
    /** An enabled, finished OIDC or SAML connection. Social providers have no directory to provision from. */
    static boolean selectable(IdentityProviderModel provider) {
        return provider!=null&&provider.isEnabled()&&ENTERPRISE_TYPES.contains(provider.getProviderId())
            &&(provider.getConfig()==null||!provider.getConfig().containsKey(SETUP_DRAFT_KEY));
    }
    /** Selectable, and bound to exactly this organization, or to none for realm-wide connections. */
    static boolean providerInScope(ManagementScope authority,IdentityProviderModel provider) {
        if(!selectable(provider))return false;
        java.util.Set<String> ids=provider.getOrganizationIds()==null?java.util.Set.of():provider.getOrganizationIds();
        return authority.realmWide()?ids.isEmpty():ids.equals(java.util.Set.of(authority.organizationId()));
    }
}
