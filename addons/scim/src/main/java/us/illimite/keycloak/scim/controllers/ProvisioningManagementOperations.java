package us.illimite.keycloak.scim.controllers;

import java.io.InputStream;
import java.time.Clock;
import java.util.List;
import org.keycloak.models.*;

import us.illimite.keycloak.scim.config.ProvisioningPolicy;
import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.models.ManagementScope;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.api.ConnectionView;
import us.illimite.keycloak.scim.models.api.CreateConnection;
import us.illimite.keycloak.scim.models.api.CredentialExpiry;
import us.illimite.keycloak.scim.models.api.CredentialView;
import us.illimite.keycloak.scim.models.api.RevealedCredential;
import us.illimite.keycloak.scim.models.api.VersionRequest;
import us.illimite.keycloak.scim.providers.events.ScimNativeEvents;
import us.illimite.keycloak.scim.repositories.management.JpaManagementStore;
import us.illimite.keycloak.scim.repositories.provisioning.JpaProvisioningStore;
import us.illimite.keycloak.scim.repositories.provisioning.KeycloakProvisioningNativeAccess;
import us.illimite.keycloak.scim.security.ProviderScope;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;
import us.illimite.keycloak.scim.services.ProvisioningConnectionManager;
import us.illimite.keycloak.scim.services.ProvisioningService;

/** Typed, bounded input and safe output for native owner management. */
final class ProvisioningManagementOperations {
    private final KeycloakSession session;
    private final org.keycloak.services.resources.admin.AdminEventBuilder events;
    private final JpaManagementStore rows;
    private final ProvisioningConnectionManager manager;
    ProvisioningManagementOperations(KeycloakSession session,org.keycloak.services.resources.admin.AdminEventBuilder events) {
        this.session=session;this.events=events;
        var nativeAccess=new KeycloakProvisioningNativeAccess(session);
        this.rows=new JpaManagementStore(session,scope->new ProvisioningService(new JpaProvisioningStore(session, null, ScimNativeEvents.forSession(session)),
                new KeycloakProvisioningNativeAccess(session,events.clone(session)))
                .deactivateConnectionAccess(scope),nativeAccess::lockOrganization,nativeAccess::bindingPresent);this.manager=new ProvisioningConnectionManager(rows,ProvisioningPolicy.forSession(session));
    }
    ConnectionView create(ManagementScope authority,InputStream input) {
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
    List<ConnectionView> list(ManagementScope authority,int first,int max) {
        var page = rows.list(authority, first, max);
        rows.lockProvidersForPage(authority, page);
        return page.stream().map(row -> manager.get(authority, row.id)).toList();
    }
    ConnectionView get(ManagementScope authority,String id){return manager.get(authority,id);}
    ConnectionView activate(ManagementScope authority,String id,InputStream input) {
        var request=StrictSetupRequest.read(input,1024,VersionRequest.class);
        var updated=manager.activate(authority,id,version(request.expectedVersion()),this::requireClient);
        event(authority,id,"ACTIVE",updated.version());
        return updated;
    }
    ConnectionView disable(ManagementScope authority,String id,InputStream input) {
        manager.required(authority,id,true);
        var request=StrictSetupRequest.read(input,1024,VersionRequest.class);
        var updated=manager.disable(authority,id,version(request.expectedVersion()));
        event(authority,id,updated.state(),updated.version());
        return updated;
    }
    RevealedCredential issue(ManagementScope authority,String id,InputStream input) {
        var service=credentials(authority,id);
        var request=StrictSetupRequest.read(input,1024,CredentialExpiry.class);
        var revealed=service.issue(scope(authority,id),expiry(request.expiresAt()));
        var connection=manager.get(authority,id);
        event(authority,id,state(connection.state()),connection.version());
        return revealed;
    }
    RevealedCredential rotate(ManagementScope authority,String id,String old,InputStream input) {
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
        var store=new JpaProvisioningStore(session, null, ScimNativeEvents.forSession(session));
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
        if (!ProviderScope.providerInScope(authority, nativeProviders.getById(providerId))) throw new ManagementException("invalid_provider");
    }
    /** The organization a new connection binds; realm-wide connections take none and always pin a provider. */
    static String requestedOrganization(ManagementScope authority,CreateConnection request) {
        if(!authority.realmWide())return request.organizationId();
        if(request.organizationId()!=null||request.targetProviderInternalId()==null)throw new ManagementException("invalid_request");
        return null;
    }

}
